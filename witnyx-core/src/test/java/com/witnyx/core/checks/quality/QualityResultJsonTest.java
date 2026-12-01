package com.witnyx.core.checks.quality;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class QualityResultJsonTest {

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void serialisesAsTheTwoObjectsOfSpec10_3() {
        QualityResult result = new QualityResult(false, "reason", "bsi-tr-03183-2@2.1.0", 26, 12, 45,
                List.of(new FieldCoverage("timestamp", "Timestamp", "required", 1, 1)), List.of("filename"), true,
                false, List.of("a note"));

        JsonNode json = mapper.valueToTree(result);

        assertThat(json.fieldNames()).toIterable().containsExactly("euMinimum", "completeness");
        assertThat(json.path("euMinimum").path("pass").asBoolean()).isFalse();
        assertThat(json.path("euMinimum").path("reason").asText()).isEqualTo("reason");
        assertThat(json.path("euMinimum").path("note").asText()).isEqualTo(QualityResult.LEGAL_NOTE);
        JsonNode completeness = json.path("completeness");
        assertThat(completeness.fieldNames()).toIterable().containsExactly("profile", "score", "filled", "expected",
                "biggestGaps", "formatBelowBaseline", "containsVulnerabilityData", "fields", "notes");
        assertThat(completeness.path("profile").asText()).isEqualTo("bsi-tr-03183-2@2.1.0");
        assertThat(completeness.path("score").asInt()).isEqualTo(26);
        assertThat(completeness.path("filled").asInt()).isEqualTo(12);
        assertThat(completeness.path("expected").asInt()).isEqualTo(45);
        assertThat(completeness.path("biggestGaps").get(0).asText()).isEqualTo("filename");
        assertThat(completeness.path("formatBelowBaseline").asBoolean()).isTrue();
        assertThat(completeness.path("fields").get(0).path("id").asText()).isEqualTo("timestamp");
        assertThat(completeness.path("fields").get(0).path("filled").asInt()).isEqualTo(1);
        assertThat(completeness.path("notes").get(0).asText()).isEqualTo("a note");
    }

    @Test
    void leavesTheReasonOutWhenTheMinimumPasses() {
        QualityResult result = new QualityResult(true, null, "bsi-tr-03183-2@2.1.0", 100, 2, 2, List.of(), List.of(),
                false, false, List.of());

        JsonNode json = mapper.valueToTree(result);

        assertThat(json.path("euMinimum").path("pass").asBoolean()).isTrue();
        assertThat(json.path("euMinimum").has("reason")).isFalse();
    }
}
