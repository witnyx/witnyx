package com.witnyx.core.error;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.report.JsonReportWriter;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.SchemaAssert;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ErrorReportTest {

    private static final String SCHEMA = Schemas.resource("error");

    @Test
    void carriesTheCodeMessageHintAndRetryable() {
        ErrorReport report = ErrorReport.of(new WitnyxException(ErrorCode.SBOM_PARSE,
                "bom.json is not valid JSON: Unexpected end-of-input", "Generate the SBOM again.", false));

        assertThat(report.schema()).isEqualTo("https://witnyx.dev/schemas/error/v1.json");
        assertThat(report.error()).isEqualTo(new ErrorReport.Body("WX-SBOM-PARSE",
                "bom.json is not valid JSON: Unexpected end-of-input", "Generate the SBOM again.", false));
    }

    @Test
    void writesTheSpecShapeAndLeavesOutAMissingHint() throws Exception {
        String json = new JsonReportWriter().write(
                ErrorReport.of(new WitnyxException(ErrorCode.NET_KEV, "cisa-kev was not updated: the host is unreachable.", null, true)));
        JsonNode error = new ObjectMapper().readTree(json).path("error");

        assertThat(json.indexOf("\"schema\"")).isLessThan(json.indexOf("\"error\""));
        assertThat(json.indexOf("\"code\"")).isLessThan(json.indexOf("\"message\""));
        assertThat(error.path("code").asText()).isEqualTo("WX-NET-KEV");
        assertThat(error.path("message").asText()).isEqualTo("cisa-kev was not updated: the host is unreachable.");
        assertThat(error.path("retryable").asBoolean()).isTrue();
        assertThat(error.has("hint")).isFalse();
    }

    @ParameterizedTest
    @EnumSource(ErrorCode.class)
    void everyErrorCodeMatchesTheSchema(ErrorCode code) {
        SchemaAssert.assertValid(SCHEMA, new JsonReportWriter().write(
                ErrorReport.of(new WitnyxException(code, "Something went wrong.", "Try again.", false))));
    }

    @Test
    void theSchemaEnumIsExactlyTheErrorCodesInTheirOrder() throws IOException {
        // The schema's enum is the one published list of codes (spec §10.3), so it may neither lag nor lead the enum.
        JsonNode codes = new ObjectMapper().readTree(Schemas.get("error"))
                .path("properties").path("error").path("properties").path("code").path("enum");
        List<String> listed = new ArrayList<>();
        codes.forEach(code -> listed.add(code.asText()));

        assertThat(listed).containsExactlyElementsOf(Arrays.stream(ErrorCode.values()).map(ErrorCode::id).toList());
    }

    @Test
    void rlUploadComesAfterRlTimeoutAndBeforeRlInternal() {
        assertThat(ErrorCode.UPLOAD.id()).isEqualTo("WX-UPLOAD");
        assertThat(List.of(ErrorCode.values()))
                .containsSequence(ErrorCode.TIMEOUT, ErrorCode.UPLOAD, ErrorCode.INTERNAL);
    }

    @Test
    void theSchemaRejectsAnUnknownCodeAndAMissingMessage() {
        assertThat(SchemaAssert.problems(SCHEMA, "{\"schema\":\"https://witnyx.dev/schemas/error/v1.json\","
                + "\"error\":{\"code\":\"WX-NOPE\",\"message\":\"x\",\"retryable\":false}}")).isNotEmpty();
        assertThat(SchemaAssert.problems(SCHEMA, "{\"schema\":\"https://witnyx.dev/schemas/error/v1.json\","
                + "\"error\":{\"code\":\"WX-CONFIG\",\"retryable\":false}}")).isNotEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "  "})
    void aBlankMessageFallsBackToTheCodeAndStaysValid(String message) {
        ErrorReport report = ErrorReport.of(new WitnyxException(ErrorCode.INTERNAL, message, null, false));

        assertThat(report.error().message()).isEqualTo("WX-INTERNAL");
        SchemaAssert.assertValid(SCHEMA, new JsonReportWriter().write(report));
    }
}
