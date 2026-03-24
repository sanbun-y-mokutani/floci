package io.github.hectorvent.floci.services.s3;

import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;

@QuarkusTest
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class PresignedPostIntegrationTest {

    private static final String BUCKET = "presigned-post-test-bucket";

    @Inject
    PresignedPostPolicy presignedPostPolicy;

    @Test
    @Order(1)
    void createBucket() {
        given().when().put("/" + BUCKET).then().statusCode(200);
    }

    @Test
    @Order(2)
    void presignedPostUploadWithPolicy() {
        String expiration = Instant.now().plus(1, ChronoUnit.HOURS)
                .truncatedTo(ChronoUnit.SECONDS).toString();
        String policyJson = """
                {
                  "expiration": "%s",
                  "conditions": [
                    {"bucket": "%s"},
                    ["starts-with", "$key", "uploads/"],
                    ["starts-with", "$Content-Type", "text/"],
                    ["content-length-range", 1, 10485760]
                  ]
                }
                """.formatted(expiration, BUCKET);
        String policyB64 = Base64.getEncoder().encodeToString(
                policyJson.getBytes(StandardCharsets.UTF_8));

        String credential = "AKIAIOSFODNN7EXAMPLE/" +
                java.time.LocalDate.now().format(
                        java.time.format.DateTimeFormatter.ofPattern("yyyyMMdd")) +
                "/us-east-1/s3/aws4_request";
        String signature = presignedPostPolicy.sign(policyB64, credential);

        given()
            .multiPart("key", "uploads/test-file.txt")
            .multiPart("policy", policyB64)
            .multiPart("x-amz-algorithm", "AWS4-HMAC-SHA256")
            .multiPart("x-amz-credential", credential)
            .multiPart("x-amz-date",
                    java.time.LocalDate.now().format(
                            java.time.format.DateTimeFormatter.ofPattern("yyyyMMdd")) + "T000000Z")
            .multiPart("x-amz-signature", signature)
            .multiPart("Content-Type", "text/plain")
            .multiPart("file", "test-file.txt", "Hello from presigned POST!".getBytes(),
                    "text/plain")
        .when()
            .post("/" + BUCKET)
        .then()
            .statusCode(204)
            .header("ETag", notNullValue());
    }

    @Test
    @Order(3)
    void uploadedObjectIsAccessible() {
        given()
        .when()
            .get("/" + BUCKET + "/uploads/test-file.txt")
        .then()
            .statusCode(200)
            .body(equalTo("Hello from presigned POST!"));
    }

    @Test
    @Order(4)
    void presignedPostWithStatus201ReturnsXml() {
        String expiration = Instant.now().plus(1, ChronoUnit.HOURS)
                .truncatedTo(ChronoUnit.SECONDS).toString();
        String policyJson = """
                {
                  "expiration": "%s",
                  "conditions": [
                    {"bucket": "%s"},
                    ["starts-with", "$key", ""]
                  ]
                }
                """.formatted(expiration, BUCKET);
        String policyB64 = Base64.getEncoder().encodeToString(
                policyJson.getBytes(StandardCharsets.UTF_8));

        given()
            .multiPart("key", "uploads/status201.txt")
            .multiPart("policy", policyB64)
            .multiPart("success_action_status", "201")
            .multiPart("file", "status201.txt", "content 201".getBytes(), "text/plain")
        .when()
            .post("/" + BUCKET)
        .then()
            .statusCode(201)
            .body(containsString("<Key>uploads/status201.txt</Key>"))
            .body(containsString("<Bucket>" + BUCKET + "</Bucket>"));
    }

    @Test
    @Order(5)
    void presignedPostWithStatus200ReturnsEmpty() {
        String expiration = Instant.now().plus(1, ChronoUnit.HOURS)
                .truncatedTo(ChronoUnit.SECONDS).toString();
        String policyJson = """
                {
                  "expiration": "%s",
                  "conditions": [
                    {"bucket": "%s"},
                    ["starts-with", "$key", ""]
                  ]
                }
                """.formatted(expiration, BUCKET);
        String policyB64 = Base64.getEncoder().encodeToString(
                policyJson.getBytes(StandardCharsets.UTF_8));

        given()
            .multiPart("key", "uploads/status200.txt")
            .multiPart("policy", policyB64)
            .multiPart("success_action_status", "200")
            .multiPart("file", "status200.txt", "content 200".getBytes(), "text/plain")
        .when()
            .post("/" + BUCKET)
        .then()
            .statusCode(200);
    }

    @Test
    @Order(6)
    void expiredPolicyIsRejected() {
        String expiredTime = Instant.now().minus(1, ChronoUnit.HOURS)
                .truncatedTo(ChronoUnit.SECONDS).toString();
        String policyJson = """
                {
                  "expiration": "%s",
                  "conditions": [
                    {"bucket": "%s"},
                    ["starts-with", "$key", ""]
                  ]
                }
                """.formatted(expiredTime, BUCKET);
        String policyB64 = Base64.getEncoder().encodeToString(
                policyJson.getBytes(StandardCharsets.UTF_8));

        given()
            .multiPart("key", "uploads/expired.txt")
            .multiPart("policy", policyB64)
            .multiPart("file", "expired.txt", "should fail".getBytes(), "text/plain")
        .when()
            .post("/" + BUCKET)
        .then()
            .statusCode(403)
            .body(containsString("Policy expired"));
    }

    @Test
    @Order(7)
    void policyConditionMismatchIsRejected() {
        String expiration = Instant.now().plus(1, ChronoUnit.HOURS)
                .truncatedTo(ChronoUnit.SECONDS).toString();
        String policyJson = """
                {
                  "expiration": "%s",
                  "conditions": [
                    {"bucket": "%s"},
                    ["starts-with", "$key", "restricted/"]
                  ]
                }
                """.formatted(expiration, BUCKET);
        String policyB64 = Base64.getEncoder().encodeToString(
                policyJson.getBytes(StandardCharsets.UTF_8));

        given()
            .multiPart("key", "wrong-prefix/file.txt")
            .multiPart("policy", policyB64)
            .multiPart("file", "file.txt", "should fail".getBytes(), "text/plain")
        .when()
            .post("/" + BUCKET)
        .then()
            .statusCode(403)
            .body(containsString("Policy Condition failed"));
    }

    @Test
    @Order(8)
    void contentLengthRangeViolationIsRejected() {
        String expiration = Instant.now().plus(1, ChronoUnit.HOURS)
                .truncatedTo(ChronoUnit.SECONDS).toString();
        String policyJson = """
                {
                  "expiration": "%s",
                  "conditions": [
                    {"bucket": "%s"},
                    ["starts-with", "$key", ""],
                    ["content-length-range", 100, 200]
                  ]
                }
                """.formatted(expiration, BUCKET);
        String policyB64 = Base64.getEncoder().encodeToString(
                policyJson.getBytes(StandardCharsets.UTF_8));

        given()
            .multiPart("key", "uploads/too-small.txt")
            .multiPart("policy", policyB64)
            .multiPart("file", "too-small.txt", "tiny".getBytes(), "text/plain")
        .when()
            .post("/" + BUCKET)
        .then()
            .statusCode(400)
            .body(containsString("EntityTooLarge"));
    }

    @Test
    @Order(9)
    void postWithoutKeyFieldIsRejected() {
        given()
            .multiPart("file", "no-key.txt", "data".getBytes(), "text/plain")
        .when()
            .post("/" + BUCKET)
        .then()
            .statusCode(400)
            .body(containsString("field named"));
    }

    @Test
    @Order(10)
    void postWithoutPolicyWorksForPublicBucket() {
        // Without policy, upload should still work (for public/anonymous uploads)
        given()
            .multiPart("key", "uploads/no-policy.txt")
            .multiPart("file", "no-policy.txt", "public upload".getBytes(), "text/plain")
        .when()
            .post("/" + BUCKET)
        .then()
            .statusCode(204);

        // Verify the file was uploaded
        given()
        .when()
            .get("/" + BUCKET + "/uploads/no-policy.txt")
        .then()
            .statusCode(200)
            .body(equalTo("public upload"));
    }

    @Test
    @Order(99)
    void cleanUp() {
        given().when().delete("/" + BUCKET + "/uploads/test-file.txt").then().statusCode(204);
        given().when().delete("/" + BUCKET + "/uploads/status201.txt").then().statusCode(204);
        given().when().delete("/" + BUCKET + "/uploads/status200.txt").then().statusCode(204);
        given().when().delete("/" + BUCKET + "/uploads/no-policy.txt").then().statusCode(204);
        given().when().delete("/" + BUCKET).then().statusCode(204);
    }
}
