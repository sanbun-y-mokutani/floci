package io.github.hectorvent.floci.services.s3;

import io.github.hectorvent.floci.core.common.AwsException;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.jboss.logging.Logger;

/**
 * Handles validation and signature generation for S3 Presigned POST (browser-based uploads).
 * <p>
 * AWS Presigned POST uses a policy document (JSON, base64-encoded) that specifies:
 * - Expiration timestamp
 * - Conditions (bucket, key, content-type, size limits, etc.)
 * <p>
 * The signature is HMAC-SHA256 of the base64-encoded policy string.
 */
@ApplicationScoped
public class PresignedPostPolicy {

    private static final Logger LOG = Logger.getLogger(PresignedPostPolicy.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final DateTimeFormatter AMZ_DATE_FORMAT =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);

    private final String secret;
    private final boolean validateSignatures;
    private final String defaultRegion;

    @Inject
    public PresignedPostPolicy(io.github.hectorvent.floci.config.EmulatorConfig config) {
        this.secret = config.auth().presignSecret();
        this.validateSignatures = config.auth().validateSignatures();
        this.defaultRegion = config.defaultRegion();
    }

    /** Package-private constructor for testing. */
    PresignedPostPolicy(String secret, boolean validateSignatures, String defaultRegion) {
        this.secret = secret;
        this.validateSignatures = validateSignatures;
        this.defaultRegion = defaultRegion;
    }

    /**
     * Validate a presigned POST request.
     *
     * @param fields the form fields from the multipart request
     * @param bucket the target bucket
     * @throws AwsException if validation fails
     */
    public void validate(Map<String, String> fields, String bucket) {
        String policyB64 = fields.get("policy");
        if (policyB64 == null) {
            policyB64 = fields.get("Policy");
        }
        if (policyB64 == null) {
            // No policy means no presigned POST constraints — allow for anonymous/public uploads
            LOG.debugv("No policy field in POST form for bucket {0}, skipping validation", bucket);
            return;
        }

        // Parse and validate expiration
        try {
            String policyJson = new String(Base64.getDecoder().decode(policyB64), StandardCharsets.UTF_8);
            JsonNode policy = MAPPER.readTree(policyJson);

            // Check expiration
            JsonNode expirationNode = policy.get("expiration");
            if (expirationNode != null) {
                Instant expiration = Instant.parse(expirationNode.asText());
                if (Instant.now().isAfter(expiration)) {
                    throw new AwsException("AccessDenied",
                            "Invalid according to Policy: Policy expired.", 403);
                }
            }

            // Validate conditions
            JsonNode conditions = policy.get("conditions");
            if (conditions != null && conditions.isArray()) {
                validateConditions(conditions, fields, bucket);
            }

        } catch (AwsException e) {
            throw e;
        } catch (Exception e) {
            LOG.debugv("Failed to parse policy: {0}", e.getMessage());
            throw new AwsException("InvalidArgument",
                    "Invalid policy document: " + e.getMessage(), 400);
        }

        // Validate signature if enabled
        if (validateSignatures) {
            String signature = fields.get("x-amz-signature");
            if (signature == null) {
                signature = fields.get("X-Amz-Signature");
            }
            if (signature != null) {
                String expected = computeSignature(policyB64, fields);
                if (!expected.equals(signature)) {
                    throw new AwsException("SignatureDoesNotMatch",
                            "The request signature we calculated does not match the signature you provided.",
                            403);
                }
            }
        }
    }

    /**
     * Generate a presigned POST policy and signature for testing/client use.
     *
     * @param policyB64 the base64-encoded policy JSON
     * @param credential the x-amz-credential value
     * @return the computed signature
     */
    public String sign(String policyB64, String credential) {
        // AWS Signature Version 4 for POST:
        // 1. Derive signing key from secret, date, region, service
        // 2. HMAC-SHA256(signingKey, policyB64)
        String dateStr = extractDateFromCredential(credential);
        byte[] signingKey = deriveSigningKey(dateStr);
        return hexEncode(hmacSha256(signingKey, policyB64.getBytes(StandardCharsets.UTF_8)));
    }

    private void validateConditions(JsonNode conditions, Map<String, String> fields, String bucket) {
        for (JsonNode condition : conditions) {
            if (condition.isObject()) {
                // Exact match: {"bucket": "my-bucket"} or {"key": "uploads/file.txt"}
                var fieldNames = condition.fieldNames();
                while (fieldNames.hasNext()) {
                    String fieldName = fieldNames.next();
                    String expectedValue = condition.get(fieldName).asText();
                    String actualValue;
                    if ("bucket".equals(fieldName)) {
                        actualValue = bucket;
                    } else {
                        actualValue = fields.get(fieldName);
                    }
                    if (actualValue == null || !actualValue.equals(expectedValue)) {
                        throw new AwsException("AccessDenied",
                                "Invalid according to Policy: Policy Condition failed: " +
                                        "[\"eq\", \"$" + fieldName + "\", \"" + expectedValue + "\"]",
                                403);
                    }
                }
            } else if (condition.isArray() && condition.size() == 3) {
                // Array condition: ["starts-with", "$key", "uploads/"] or ["eq", "$Content-Type", "image/png"]
                // or ["content-length-range", min, max]
                String operator = condition.get(0).asText();

                if ("content-length-range".equals(operator)) {
                    // Content length range validation is done at upload time
                    // We don't validate here since we may not have file content yet
                    continue;
                }

                String fieldRef = condition.get(1).asText();
                String condValue = condition.get(2).asText();

                // Strip leading $ from field reference
                String fieldName = fieldRef.startsWith("$") ? fieldRef.substring(1) : fieldRef;
                String actualValue;
                if ("bucket".equals(fieldName)) {
                    actualValue = bucket;
                } else {
                    actualValue = fields.get(fieldName);
                    if (actualValue == null) {
                        // Try case-insensitive lookup
                        for (Map.Entry<String, String> entry : fields.entrySet()) {
                            if (entry.getKey().equalsIgnoreCase(fieldName)) {
                                actualValue = entry.getValue();
                                break;
                            }
                        }
                    }
                }

                if ("eq".equals(operator)) {
                    if (actualValue == null || !actualValue.equals(condValue)) {
                        throw new AwsException("AccessDenied",
                                "Invalid according to Policy: Policy Condition failed: " +
                                        "[\"eq\", \"$" + fieldName + "\", \"" + condValue + "\"]",
                                403);
                    }
                } else if ("starts-with".equals(operator)) {
                    if (condValue.isEmpty()) {
                        // starts-with "" matches anything (including null)
                        continue;
                    }
                    if (actualValue == null || !actualValue.startsWith(condValue)) {
                        throw new AwsException("AccessDenied",
                                "Invalid according to Policy: Policy Condition failed: " +
                                        "[\"starts-with\", \"$" + fieldName + "\", \"" + condValue + "\"]",
                                403);
                    }
                }
            }
        }
    }

    private String computeSignature(String policyB64, Map<String, String> fields) {
        String credential = fields.get("x-amz-credential");
        if (credential == null) {
            credential = fields.get("X-Amz-Credential");
        }
        if (credential == null) {
            return "";
        }
        String dateStr = extractDateFromCredential(credential);
        byte[] signingKey = deriveSigningKey(dateStr);
        return hexEncode(hmacSha256(signingKey, policyB64.getBytes(StandardCharsets.UTF_8)));
    }

    private String extractDateFromCredential(String credential) {
        // Format: AKID/20240320/region/s3/aws4_request
        String[] parts = credential.split("/");
        return parts.length >= 2 ? parts[1] : "";
    }

    private byte[] deriveSigningKey(String dateStr) {
        // AWS Signature Version 4 key derivation
        byte[] kDate = hmacSha256(("AWS4" + secret).getBytes(StandardCharsets.UTF_8),
                dateStr.getBytes(StandardCharsets.UTF_8));
        byte[] kRegion = hmacSha256(kDate, defaultRegion.getBytes(StandardCharsets.UTF_8));
        byte[] kService = hmacSha256(kRegion, "s3".getBytes(StandardCharsets.UTF_8));
        return hmacSha256(kService, "aws4_request".getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new RuntimeException("Failed to compute HMAC-SHA256", e);
        }
    }

    private static String hexEncode(byte[] bytes) {
        var sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
