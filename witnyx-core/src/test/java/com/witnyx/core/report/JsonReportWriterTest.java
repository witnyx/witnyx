package com.witnyx.core.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.ErrorReport;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.testing.SampleReports;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class JsonReportWriterTest {

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void writesTheReportContract() throws Exception {
        JsonNode json = mapper.readTree(new JsonReportWriter().write(SampleReports.failing()));

        assertThat(json.path("schema").asText()).isEqualTo("https://witnyx.dev/schemas/report/v1.json");
        assertThat(json.path("checkedAt").asText()).isEqualTo("2026-11-14T09:12:03Z");
        assertThat(json.path("result").path("exitCode").asInt()).isEqualTo(1);
        assertThat(json.path("result").path("complete").asBoolean()).isTrue();
        JsonNode finding = json.path("findings").path(0);
        assertThat(finding.path("kind").asText()).isEqualTo("exploited");
        assertThat(finding.path("severity").asText()).isEqualTo("critical");
        assertThat(finding.path("status").asText()).isEqualTo("active");
        assertThat(finding.path("details").path("knownRansomwareUse").asBoolean()).isTrue();
        assertThat(finding.path("fix").path("to").asText()).isEqualTo("2.15.0");
        assertThat(json.path("regulatoryNote").path("relayVerbatim").asBoolean()).isTrue();
    }

    /** Issue #8: the repository folder, which fix.files are relative to, comes right after the SBOM. */
    @Test
    void writesTheRepositoryFolderAfterTheSbomAndLeavesItOutWithoutOne() throws Exception {
        String text = new JsonReportWriter().write(SampleReports.withRepoDir(SampleReports.failing(), "services/api"));

        assertThat(mapper.readTree(text).path("repoDir").asText()).isEqualTo("services/api");
        assertThat(text.indexOf("\"sbom\"")).isLessThan(text.indexOf("\"repoDir\""));
        assertThat(text.indexOf("\"repoDir\"")).isLessThan(text.indexOf("\"result\""));
        assertThat(mapper.readTree(new JsonReportWriter().write(SampleReports.withRepoDir(SampleReports.failing(),
                null))).has("repoDir")).isFalse();
    }

    @Test
    void omitsNullFieldsAndKeepsTheFieldOrder() throws Exception {
        String text = new JsonReportWriter().write(SampleReports.passing());
        JsonNode json = mapper.readTree(text);

        assertThat(json.has("regulatoryNote")).isFalse();
        assertThat(json.path("caller").has("name")).isFalse();
        assertThat(text.indexOf("\"schema\"")).isLessThan(text.indexOf("\"tool\""));
        assertThat(text.indexOf("\"result\"")).isLessThan(text.indexOf("\"findings\""));
    }

    @Test
    void listsTheComponentsWithoutAPackageUrlAndLeavesTheListOutWhenThereAreNone() throws Exception {
        JsonNode named = mapper.readTree(new JsonReportWriter().write(SampleReports.passing())).path("sbom");
        JsonNode none = mapper.readTree(new JsonReportWriter().write(SampleReports.passingWithout(List.of())))
                .path("sbom");

        assertThat(named.path("withoutPackageUrl").path(0).path("name").asText()).isEqualTo("nested-lib");
        assertThat(named.path("withoutPackageUrl").path(0).path("version").asText()).isEqualTo("1.0.0");
        assertThat(none.has("withoutPackageUrl")).isFalse();
        assertThat(none.path("notChecked").asInt()).isZero();
    }

    @Test
    void placesTheQualitySectionAfterTheSummary() throws Exception {
        String text = new JsonReportWriter().write(SampleReports.withQuality(SampleReports.minimalQuality()));

        assertThat(text.indexOf("\"summary\"")).isLessThan(text.indexOf("\"quality\""));
        assertThat(text.indexOf("\"quality\"")).isLessThan(text.indexOf("\"findings\""));
        assertThat(mapper.readTree(text).path("quality").path("completeness").path("score").asInt()).isEqualTo(21);
    }

    @Test
    void writesTheDisclosureSectionAfterTheSummary() {
        String json = new JsonReportWriter().write(SampleReports.withDisclosureFound());

        assertThat(json)
                .contains("\"disclosure\" : {")
                .contains("\"securityMd\" : \"found\"")
                .contains("\"securityTxtExpires\" : \"2027-05-20T00:00:00Z\"");
        assertThat(json.indexOf("\"summary\"")).isLessThan(json.indexOf("\"disclosure\""));
        assertThat(json.indexOf("\"disclosure\"")).isLessThan(json.indexOf("\"findings\""));
        assertThat(new JsonReportWriter().write(SampleReports.withDisclosureGaps())).doesNotContain("\"securityMdPath\"");
    }

    @Test
    void anIncompleteRunSaysSoAndLeavesOutCountsItCouldNotMake() throws Exception {
        JsonNode json = mapper.readTree(new JsonReportWriter().write(SampleReports.incompleteWithEnisaDown()));

        assertThat(json.path("result").path("status").asText()).isEqualTo("incomplete");
        assertThat(json.path("result").path("complete").asBoolean()).isFalse();
        JsonNode summary = json.path("summary");
        assertThat(summary.has("exploited")).isFalse();
        assertThat(summary.has("vulnerabilities")).isFalse();
        assertThat(summary.has("eol")).isFalse();
        assertThat(summary.has("notAffected")).isTrue();
        assertThat(summary.has("pendingReview")).isTrue();
        assertThat(json.path("dataSources"))
                .extracting(s -> s.path("name").asText() + "=" + s.path("required").asBoolean())
                .containsExactly("osv=true", "cisa-kev=true", "enisa-euvd=false");
    }

    @Test
    void writesTheCountsOfChecksThatRan() throws Exception {
        JsonNode summary = mapper.readTree(new JsonReportWriter().write(SampleReports.failing())).path("summary");

        assertThat(summary.path("exploited").asInt()).isEqualTo(1);
        assertThat(summary.has("vulnerabilities")).isTrue();
        assertThat(summary.has("eol")).isFalse(); // no end-of-life source in this report
    }

    @Test
    void aSampleSummaryAgreesWithItsFindings() throws Exception {
        // One exploited finding assessed as not affected and one vulnerability pending review, counted as
        // ReleaseCheck counts them; Task 8's JSON golden files pin these summaries.
        JsonNode summary = mapper.readTree(new JsonReportWriter().write(SampleReports.assessed())).path("summary");

        assertThat(summary.path("exploited").asInt(-1)).isZero();
        assertThat(summary.path("notAffected").asInt()).isEqualTo(1);
        assertThat(summary.path("pendingReview").asInt()).isEqualTo(1);
    }

    @Test
    void aSampleSummaryCountsItsVulnerabilitiesLikeARealRun() throws Exception {
        JsonNode counts = mapper.readTree(new JsonReportWriter().write(SampleReports.assessed()))
                .path("summary").path("vulnerabilities");

        assertThat(counts.path("high").asInt(-1)).isEqualTo(1);
        assertThat(counts.size()).isEqualTo(5);
    }

    @Test
    void theAsciiWriterWritesTheSameValuesInPrintableAscii() throws Exception {
        for (Report report : List.of(SampleReports.hostile(), SampleReports.hostileAssessment(),
                SampleReports.failing())) {
            String ascii = JsonReportWriter.ascii().write(report);

            assertThat(ascii.chars().allMatch(c -> c == '\n' || c == '\r' || (c >= 0x20 && c <= 0x7E))).isTrue();
            assertThat(mapper.readTree(ascii)).isEqualTo(mapper.readTree(new JsonReportWriter().write(report)));
        }
        // The plain writer keeps UTF-8: files written with --output json=PATH (Plan 3B ruling 7).
        assertThat(new JsonReportWriter().write(SampleReports.hostile())).contains(String.valueOf((char) 0x202E));
        assertThat(JsonReportWriter.ascii().write(SampleReports.hostile())).contains("\\" + "u202E")
                .doesNotContain(String.valueOf((char) 0x202E));
    }

    @Test
    void theAsciiWriterWritesTheErrorDocumentToo() throws Exception {
        ErrorReport error = ErrorReport.of(new WitnyxException(ErrorCode.CONFIG,
                "bad " + (char) 0x202E + " value", null, false));

        String ascii = JsonReportWriter.ascii().write(error);

        assertThat(ascii).contains("bad " + "\\" + "u202E value");
        assertThat(mapper.readTree(ascii)).isEqualTo(mapper.readTree(new JsonReportWriter().write(error)));
    }
}
