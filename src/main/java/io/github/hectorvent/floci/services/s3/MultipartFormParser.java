package io.github.hectorvent.floci.services.s3;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Parses multipart/form-data request bodies (RFC 2046) used by S3 Presigned POST uploads.
 * <p>
 * The browser sends a POST with Content-Type: multipart/form-data; boundary=...
 * containing form fields (key, policy, x-amz-credential, etc.) followed by the file field.
 */
public class MultipartFormParser {

    private final Map<String, String> fields;
    private final byte[] fileContent;
    private final String fileName;
    private final String fileContentType;

    private MultipartFormParser(Map<String, String> fields, byte[] fileContent,
                                String fileName, String fileContentType) {
        this.fields = fields;
        this.fileContent = fileContent;
        this.fileName = fileName;
        this.fileContentType = fileContentType;
    }

    public Map<String, String> getFields() {
        return fields;
    }

    public byte[] getFileContent() {
        return fileContent;
    }

    public String getFileName() {
        return fileName;
    }

    public String getFileContentType() {
        return fileContentType;
    }

    /**
     * Parse a multipart/form-data body.
     *
     * @param body        the raw request body bytes
     * @param contentType the Content-Type header value (must contain boundary)
     * @return parsed result with fields and file content
     * @throws IllegalArgumentException if parsing fails
     */
    public static MultipartFormParser parse(byte[] body, String contentType) {
        String boundary = extractBoundary(contentType);
        if (boundary == null) {
            throw new IllegalArgumentException("Missing boundary in Content-Type header");
        }

        byte[] boundaryBytes = ("--" + boundary).getBytes(StandardCharsets.ISO_8859_1);
        Map<String, String> fields = new LinkedHashMap<>();
        byte[] fileContent = null;
        String fileName = null;
        String fileContentType = null;

        int pos = indexOf(body, boundaryBytes, 0);
        if (pos < 0) {
            throw new IllegalArgumentException("No boundary found in body");
        }

        while (pos >= 0) {
            // Move past the boundary line
            pos += boundaryBytes.length;
            // Check for closing boundary (--)
            if (pos + 1 < body.length && body[pos] == '-' && body[pos + 1] == '-') {
                break;
            }
            // Skip \r\n after boundary
            pos = skipCrlf(body, pos);

            // Parse headers until empty line
            StringBuilder headerBlock = new StringBuilder();
            while (pos < body.length) {
                int lineEnd = findLineEnd(body, pos);
                if (lineEnd < 0) break;
                String line = new String(body, pos, lineEnd - pos, StandardCharsets.ISO_8859_1);
                pos = skipCrlf(body, lineEnd);
                if (line.isEmpty()) {
                    break;
                }
                headerBlock.append(line).append("\n");
            }

            String headers = headerBlock.toString();
            String disposition = extractHeaderValue(headers, "Content-Disposition");
            String partContentType = extractHeaderValue(headers, "Content-Type");

            // Find next boundary to determine part content end
            int nextBoundary = indexOf(body, boundaryBytes, pos);
            if (nextBoundary < 0) {
                break;
            }

            // Part content is between current pos and nextBoundary (minus trailing \r\n)
            int contentEnd = nextBoundary;
            if (contentEnd >= 2 && body[contentEnd - 1] == '\n' && body[contentEnd - 2] == '\r') {
                contentEnd -= 2;
            }

            if (disposition != null) {
                String name = extractDispositionParam(disposition, "name");
                String fnameParam = extractDispositionParam(disposition, "filename");

                if (fnameParam != null) {
                    // This is the file field
                    fileContent = new byte[contentEnd - pos];
                    System.arraycopy(body, pos, fileContent, 0, fileContent.length);
                    fileName = fnameParam;
                    fileContentType = partContentType;
                } else if (name != null) {
                    // Regular form field
                    String value = new String(body, pos, contentEnd - pos, StandardCharsets.UTF_8);
                    fields.put(name, value);
                }
            }

            pos = nextBoundary;
        }

        return new MultipartFormParser(fields, fileContent != null ? fileContent : new byte[0],
                fileName, fileContentType);
    }

    private static String extractBoundary(String contentType) {
        if (contentType == null) return null;
        for (String part : contentType.split(";")) {
            String trimmed = part.trim();
            if (trimmed.toLowerCase().startsWith("boundary=")) {
                String boundary = trimmed.substring("boundary=".length()).trim();
                // Remove surrounding quotes if present
                if (boundary.startsWith("\"") && boundary.endsWith("\"")) {
                    boundary = boundary.substring(1, boundary.length() - 1);
                }
                return boundary;
            }
        }
        return null;
    }

    private static String extractHeaderValue(String headers, String headerName) {
        String lowerName = headerName.toLowerCase();
        for (String line : headers.split("\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim().toLowerCase().equals(lowerName)) {
                return line.substring(colon + 1).trim();
            }
        }
        return null;
    }

    private static String extractDispositionParam(String disposition, String paramName) {
        String search = paramName + "=";
        int idx = disposition.toLowerCase().indexOf(search.toLowerCase());
        if (idx < 0) return null;
        int valueStart = idx + search.length();
        if (valueStart >= disposition.length()) return null;

        if (disposition.charAt(valueStart) == '"') {
            // Quoted value
            int endQuote = disposition.indexOf('"', valueStart + 1);
            if (endQuote < 0) return disposition.substring(valueStart + 1);
            return disposition.substring(valueStart + 1, endQuote);
        } else {
            // Unquoted value (until semicolon or end)
            int end = disposition.indexOf(';', valueStart);
            if (end < 0) return disposition.substring(valueStart).trim();
            return disposition.substring(valueStart, end).trim();
        }
    }

    private static int indexOf(byte[] haystack, byte[] needle, int from) {
        outer:
        for (int i = from; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    private static int findLineEnd(byte[] data, int from) {
        for (int i = from; i < data.length; i++) {
            if (data[i] == '\r' || data[i] == '\n') {
                return i;
            }
        }
        return -1;
    }

    private static int skipCrlf(byte[] data, int pos) {
        if (pos < data.length && data[pos] == '\r') pos++;
        if (pos < data.length && data[pos] == '\n') pos++;
        return pos;
    }
}
