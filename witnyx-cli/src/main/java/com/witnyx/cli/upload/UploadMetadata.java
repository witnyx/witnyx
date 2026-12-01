package com.witnyx.cli.upload;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * The {@code metadata} part of an upload (upload contract, version 1; Plan U ruling 3). The constructor refuses
 * every value the contract would refuse, so a metadata that exists is one the service accepts: a refused metadata
 * fails every upload, and a gap it carried would fail every later one too. The command checks its inputs before it
 * builds this (Plan U ruling 9), so a refusal here is a bug, not a user's mistake.
 *
 * <p>{@code commit} is null when there is none. {@code clientVersion} is the CLI's version; when it is null or does
 * not match {@link UploadRules#CLIENT_VERSION}, the metadata has no {@code client}, because an unusual build version
 * must not cost the upload. {@code gaps} are the remembered failures, oldest first; null means none.
 */
public record UploadMetadata(String environment, String event, String commit, Instant reportedAt,
                             String clientVersion, List<Gap> gaps) {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    public UploadMetadata {
        Objects.requireNonNull(environment, "environment");
        Objects.requireNonNull(event, "event");
        Objects.requireNonNull(reportedAt, "reportedAt");
        if (!UploadRules.ENVIRONMENT.matcher(environment).matches()) {
            throw new IllegalArgumentException("environment is not one the upload contract accepts");
        }
        if (!UploadRules.EVENTS.contains(event)) {
            throw new IllegalArgumentException("event is not deploy or release");
        }
        if (commit != null && !UploadRules.COMMIT.matcher(commit).matches()) {
            throw new IllegalArgumentException("commit is not 7 to 64 lowercase hex characters");
        }
        UploadRules.instant(reportedAt); // refuses a year outside 0000 to 9999 now, not in toJson
        gaps = gaps == null ? List.of() : List.copyOf(gaps);
        if (gaps.size() > UploadRules.MAX_GAPS) {
            throw new IllegalArgumentException("more than " + UploadRules.MAX_GAPS + " gaps: " + gaps.size());
        }
        for (int i = 0; i < gaps.size(); i++) {
            if (!UploadRules.validGap(gaps.get(i))) {
                throw new IllegalArgumentException("gaps[" + i + "] is not one the upload contract accepts");
            }
        }
    }

    /**
     * The metadata as compact JSON in UTF-8. The members are in ruling 3's order: {@code uploadVersion},
     * {@code environment}, {@code event}, {@code commit}, {@code reportedAt}, {@code client}, {@code gaps}; each gap's
     * are {@code failedAt}, {@code environment}, {@code event}, {@code commit}, {@code reason}. An optional member
     * with no value is left out, never written as {@code null}, because the contract refuses {@code null}. With 100
     * gaps of the longest values the JSON is about 21 KB, well under {@link UploadRules#METADATA_CAP}.
     */
    public byte[] toJson() {
        ObjectNode root = MAPPER.createObjectNode();
        root.put("uploadVersion", UploadRules.UPLOAD_VERSION);
        root.put("environment", environment);
        root.put("event", event);
        if (commit != null) {
            root.put("commit", commit);
        }
        root.put("reportedAt", UploadRules.instant(reportedAt));
        if (clientVersion != null && UploadRules.CLIENT_VERSION.matcher(clientVersion).matches()) {
            ObjectNode client = root.putObject("client");
            client.put("name", UploadRules.CLIENT_NAME);
            client.put("version", clientVersion);
        }
        if (!gaps.isEmpty()) {
            ArrayNode list = root.putArray("gaps");
            for (Gap gap : gaps) {
                addGap(list, gap);
            }
        }
        try {
            return MAPPER.writeValueAsBytes(root);
        } catch (JsonProcessingException e) {
            throw new WitnyxException(ErrorCode.INTERNAL,
                    "Could not write the upload metadata: " + e.getOriginalMessage(), null, false, e);
        }
    }

    /**
     * Appends one gap to {@code list} in the contract's wire shape. The remembered-gap file of {@code GapStore}
     * reuses this shape on purpose, so both come from this one method.
     */
    static void addGap(ArrayNode list, Gap gap) {
        ObjectNode entry = list.addObject();
        entry.put("failedAt", UploadRules.instant(gap.failedAt()));
        entry.put("environment", gap.environment());
        entry.put("event", gap.event());
        if (gap.commit() != null) {
            entry.put("commit", gap.commit());
        }
        entry.put("reason", gap.reason().wire());
    }
}
