package com.witnyx.core.diff;

import com.fasterxml.jackson.databind.JsonNode;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonFields;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A report v1 that {@code check} wrote, read for {@code witnyx diff} with the tree model, so the native binary needs
 * no reflection metadata for it (Plan X1). Only {@code result.status}, {@code result.complete} and
 * {@code findings} are required; every other part is null, or 0 for the two assessed counts, when the report has
 * none.
 *
 * @param sha256          hex SHA-256 of the file's bytes
 * @param vulnerabilities {@code summary.vulnerabilities}: vulnerability findings by severity, not counting those
 *                        assessed as not affected; null when OSV did not answer
 * @param quality         the completeness score and the EU legal minimum, or null when quality was not assessed
 */
public record ReportFile(String path, String sha256, String toolVersion, String checkedAt, String productName,
                         String productVersion, String status, boolean complete, Map<String, Integer> vulnerabilities,
                         int notAffected, int pendingReview, Quality quality, List<ReportFinding> findings)
        implements DiffFile {

    /** The quality of a report: its completeness profile and score, and whether the EU legal minimum passed. */
    public record Quality(String profile, int score, boolean euMinimumPass) {
    }

    public ReportFile {
        Objects.requireNonNull(path, "path");
        vulnerabilities = vulnerabilities == null ? null
                : Collections.unmodifiableMap(new LinkedHashMap<>(vulnerabilities));
        findings = List.copyOf(findings);
    }

    static ReportFile read(JsonNode root, byte[] bytes, String path) {
        JsonNode result = root.path("result");
        String status = JsonFields.textOrNull(result, "status");
        if (status == null) {
            throw incomplete(path, "result.status");
        }
        if (!result.path("complete").isBoolean()) {
            throw incomplete(path, "result.complete");
        }
        if (!root.path("findings").isArray()) {
            throw incomplete(path, "findings");
        }
        List<ReportFinding> findings = new ArrayList<>();
        int index = 0;
        for (JsonNode f : root.path("findings")) {
            findings.add(finding(f, path, index++));
        }
        JsonNode summary = root.path("summary");
        return new ReportFile(path, sha256(bytes), JsonFields.textOrNull(root.path("tool"), "version"),
                JsonFields.textOrNull(root, "checkedAt"), JsonFields.textOrNull(root.path("product"), "name"),
                JsonFields.textOrNull(root.path("product"), "version"), status, result.path("complete").asBoolean(),
                counts(summary.path("vulnerabilities")), summary.path("notAffected").asInt(0),
                summary.path("pendingReview").asInt(0), quality(root.path("quality")), findings);
    }

    private static ReportFinding finding(JsonNode f, String path, int index) {
        String kind = JsonFields.textOrNull(f, "kind");
        String id = JsonFields.textOrNull(f, "id");
        String status = JsonFields.textOrNull(f, "status");
        if (kind == null || id == null || status == null) {
            throw incomplete(path, "findings[" + index + "]." + (kind == null ? "kind" : id == null ? "id" : "status"));
        }
        JsonNode component = f.path("component");
        return new ReportFinding(kind, id, JsonFields.textOrNull(f, "severity"), status,
                JsonFields.textOrNull(component, "purl"), JsonFields.textOrNull(component, "name"),
                JsonFields.textOrNull(component, "version"), f.path("details").path("malicious").asBoolean(false));
    }

    private static Map<String, Integer> counts(JsonNode vulnerabilities) {
        if (!vulnerabilities.isObject()) {
            return null;
        }
        Map<String, Integer> counts = new LinkedHashMap<>();
        vulnerabilities.properties().forEach(e -> counts.put(e.getKey(), e.getValue().asInt(0)));
        return counts;
    }

    private static Quality quality(JsonNode quality) {
        JsonNode completeness = quality.path("completeness");
        String profile = JsonFields.textOrNull(completeness, "profile");
        if (profile == null || !completeness.path("score").isInt()) {
            return null;
        }
        return new Quality(profile, completeness.path("score").asInt(),
                quality.path("euMinimum").path("pass").asBoolean(false));
    }

    private static WitnyxException incomplete(String path, String field) {
        return new WitnyxException(ErrorCode.SBOM_PARSE, path + " is not a complete Witnyx report: " + field
                + " is missing.", DiffFile.FILE_HINT, false);
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is always available", e);
        }
    }
}
