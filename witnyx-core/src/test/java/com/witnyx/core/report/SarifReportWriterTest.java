package com.witnyx.core.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.testing.Golden;
import com.witnyx.core.testing.SampleReports;
import com.witnyx.core.testing.SchemaAssert;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

import static org.assertj.core.api.Assertions.assertThat;

class SarifReportWriterTest {

    private static final String SARIF_SCHEMA = "/sarif/sarif-schema-2.1.0.json";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final SarifReportWriter writer = new SarifReportWriter();

    static Stream<Arguments> samples() {
        return SampleReports.all().entrySet().stream().map(e -> Arguments.of(e.getKey(), e.getValue()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("samples")
    void everySampleReportIsValidSarif(String name, Report report) {
        SchemaAssert.assertValid(SARIF_SCHEMA, writer.write(report));
    }

    @Test
    void matchesTheGoldenFile() {
        Golden.assertMatches(writer.write(SampleReports.failing()), "golden/sarif/failing.sarif.json");
    }

    @Test
    void namesTheSchemaAndVersion() throws Exception {
        JsonNode root = MAPPER.readTree(writer.write(SampleReports.passing()));

        assertThat(root.path("$schema").asText()).isEqualTo(SarifReportWriter.SARIF_SCHEMA);
        assertThat(root.path("version").asText()).isEqualTo("2.1.0");
        assertThat(root.path("runs")).hasSize(1);
        assertThat(run(SampleReports.passing()).path("results")).isEmpty();
    }

    @Test
    void describesTheToolWithOneRulePerFindingKind() throws Exception {
        JsonNode driver = run(SampleReports.failing()).path("tool").path("driver");

        assertThat(driver.path("name").asText()).isEqualTo("Witnyx");
        assertThat(driver.path("version").asText()).isEqualTo("0.1.0-test");
        assertThat(driver.path("informationUri").asText()).isEqualTo("https://witnyx.dev");
        assertThat(driver.path("rules")).extracting(r -> r.path("id").asText())
                .containsExactly("exploited", "eol", "quality", "disclosure", "vulnerability");
        assertThat(driver.path("rules")).extracting(r -> r.path("helpUri").asText())
                .containsExactly("https://docs.witnyx.dev/findings/exploited",
                        "https://docs.witnyx.dev/findings/eol",
                        "https://docs.witnyx.dev/findings/quality",
                        "https://docs.witnyx.dev/findings/disclosure",
                        "https://docs.witnyx.dev/findings/vulnerability");
    }

    @Test
    void writesOneResultPerFindingWithItsRuleLevelAndMessage() throws Exception {
        JsonNode result = results(SampleReports.failing()).getFirst();

        assertThat(result.path("ruleId").asText()).isEqualTo("exploited");
        assertThat(result.path("ruleIndex").asInt()).isZero();
        assertThat(result.path("level").asText()).isEqualTo("error");
        // The report carries the regulatory note, so the exploited result's message ends with it (ruling 13).
        assertThat(result.path("message").path("text").asText()).isEqualTo("CVE-2021-44228 in "
                + "org.apache.logging.log4j:log4j-core 2.14.1 is actively exploited (listed in CISA KEV). "
                + "Upgrade to 2.15.0. " + RegulatoryNote.TEXT);
        assertThat(result.path("properties").path("severity").asText()).isEqualTo("critical");
        assertThat(result.path("properties").path("status").asText()).isEqualTo("active");
        assertThat(result.path("properties").path("purl").asText())
                .isEqualTo("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
    }

    @Test
    void carriesTheRegulatoryNoteAndTheLegalFootnote() throws Exception {
        JsonNode note = run(SampleReports.failing()).path("properties").path("regulatoryNote");

        assertThat(note.path("text").asText()).isEqualTo(RegulatoryNote.TEXT);
        assertThat(note.path("relayVerbatim").asBoolean()).isTrue();
        assertThat(note.path("notLegalAdvice").asBoolean()).isTrue();
        // No note without an unresolved exploited finding: the assessed one carries none.
        assertThat(run(SampleReports.passing()).has("properties")).isFalse();
        assertThat(run(SampleReports.assessed()).has("properties")).isFalse();
        assertThat(results(SampleReports.assessed()).getFirst().path("message").path("text").asText())
                .doesNotContain(RegulatoryNote.TEXT);

        // Every EU legal minimum result carries the footnote (the Plan 2B rule).
        Finding euMinimum = new Finding("quality:eu-minimum", FindingKind.QUALITY, Severity.MEDIUM,
                FindingStatus.ACTIVE, null, Map.of("reason", "The SBOM has no timestamp."),
                new Fix("improve-sbom", null, List.of()), "https://docs.witnyx.dev/findings/quality");
        Report report = SampleReports.withFindings(SampleReports.withQuality(SampleReports.failingQuality()),
                List.of(euMinimum));
        assertThat(results(report).getFirst().path("message").path("text").asText())
                .isEqualTo("EU legal minimum not met: The SBOM has no timestamp. " + QualityResult.LEGAL_NOTE);
    }

    @ParameterizedTest
    @CsvSource({"CRITICAL, error", "HIGH, error", "MEDIUM, warning", "LOW, note", "INFO, note", "UNKNOWN, note"})
    void mapsSeverityToLevel(Severity severity, String level) {
        assertThat(SarifReportWriter.level(severity)).isEqualTo(level);
    }

    @Test
    void eachResultTakesTheLevelOfItsFinding() throws Exception {
        assertThat(results(SampleReports.withVulnerabilities())).extracting(r -> r.path("level").asText())
                .containsExactly("error", "error", "error", "warning", "warning");
    }

    @Test
    void describesEndOfLifeAndDisclosureFindingsInPlainWords() throws Exception {
        assertThat(results(SampleReports.withEndOfLife())).extracting(r -> r.path("message").path("text").asText())
                .contains("Spring Framework 6.0 (org.springframework:spring-core 6.0.23) reached end of life on "
                                + "2024-06-30. Upgrade to 7.0.10.",
                        "Example Framework 3 (com.example:example-core 3.2.1) reaches end of life on 2027-01-31.");
        assertThat(results(SampleReports.withInvalidSecurityTxt()))
                .extracting(r -> r.path("message").path("text").asText())
                .contains("security.txt invalid. Problems: no Contact field; no Expires field.");
    }

    @Test
    void saysWhenAComponentEndsBeforeTheSupportPeriod() throws Exception {
        List<JsonNode> results = results(SampleReports.withSupportPeriod());

        assertThat(results).extracting(r -> r.path("message").path("text").asText()).contains(
                "Spring Framework 6.0 (org.springframework:spring-core 6.0.23) reached end of life on 2024-06-30. "
                        + "Upgrade to 7.0.10.",
                "Example Framework 3 (com.example:example-core 3.2.1) reaches end of life on 2027-01-31, before the "
                        + "support period ends (2031-12).",
                "Jackson 2.19 (com.fasterxml.jackson.core:jackson-databind 2.19.1) reaches end of life on 2029-06-30, "
                        + "before the support period ends (2031-12).");
        assertThat(results).extracting(r -> r.path("level").asText())
                .containsExactly("error", "note", "note", "note");
    }

    @Test
    void fingerprintsEachFlawAndComponent() throws Exception {
        // SHA-256 of "exploited|CVE-2021-44228|pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        assertThat(fingerprint(results(SampleReports.failing()).getFirst()))
                .isEqualTo("1b075bdaa3a7792367a859e88b018e8a184904b44f10349a801280718c0eb39d");
        // SHA-256 of "disclosure|disclosure:security-md|": no component, so the purl part is empty
        JsonNode securityMd = results(SampleReports.withDisclosureGaps()).stream()
                .filter(r -> r.path("message").path("text").asText().startsWith("SECURITY.md"))
                .findFirst().orElseThrow();
        assertThat(fingerprint(securityMd))
                .isEqualTo("2498e1d6be1eaebfe4a71c35b0bb4ae6fb65e7f46258fc5a8a7a669d07f4c36b");
        assertThat(results(SampleReports.withVulnerabilities())).extracting(SarifReportWriterTest::fingerprint)
                .doesNotHaveDuplicates();
    }

    @Test
    void theSamePackageAtTwoVersionsGetsTwoFingerprintsAndOnlyTheAssessedOneIsSuppressed() throws Exception {
        Report base = SampleReports.failing();
        Finding f = base.findings().getFirst();
        Finding assessed = new Finding("CVE-2099-0001", FindingKind.VULNERABILITY, Severity.HIGH,
                FindingStatus.NOT_AFFECTED, new ComponentRef("pkg:npm/lib@1.0.0", "lib", "1.0.0"),
                Map.of(), Fix.investigate(), f.docsUrl());
        Finding active = new Finding("CVE-2099-0001", FindingKind.VULNERABILITY, Severity.HIGH,
                FindingStatus.ACTIVE, new ComponentRef("pkg:npm/lib@2.0.0", "lib", "2.0.0"),
                Map.of(), Fix.investigate(), f.docsUrl());

        List<JsonNode> results = results(SampleReports.withFindings(base, List.of(assessed, active)));

        assertThat(fingerprint(results.get(0))).isNotEqualTo(fingerprint(results.get(1)));
        assertThat(results.get(0).has("suppressions")).isTrue();
        assertThat(results.get(1).has("suppressions")).isFalse();
    }

    @Test
    void messagesEscapeEmbeddedLinkSyntaxFromReportData() throws Exception {
        Report base = SampleReports.failing();
        Finding f = base.findings().getFirst();
        Finding hostile = new Finding(f.id(), f.kind(), f.severity(), f.status(),
                new ComponentRef(f.component().purl(), "[here](1) a\\b", "1.0"), f.details(), f.fix(), f.docsUrl());

        String text = results(SampleReports.withFindings(base, List.of(hostile))).getFirst()
                .path("message").path("text").asText();

        assertThat(text).startsWith("CVE-2021-44228 in \\[here\\](1) a\\\\b 1.0 is actively exploited");
    }

    @Test
    void aRelativePathWithAColonInItsFirstSegmentStaysRelative() {
        assertThat(SarifReportWriter.artifactUri("javascript:alert(1)/package.json"))
                .isEqualTo("./javascript:alert(1)/package.json");
        assertThat(SarifReportWriter.artifactUri("foo:bar.json")).isEqualTo("./foo:bar.json");
        assertThat(SarifReportWriter.artifactUri("C:foo.json")).isEqualTo("./C:foo.json");
        assertThat(SarifReportWriter.artifactUri("a b:c/x")).isEqualTo("./a%20b:c/x");
        assertThat(SarifReportWriter.artifactUri("sub/a:b/pom.xml")).isEqualTo("sub/a:b/pom.xml");
    }

    @Test
    void theFallbackEncodesEveryCharacterOutsideTheUnreservedSetAndSlash() {
        assertThat(SarifReportWriter.percentEncoded("a b:c/x~y_z-1.2"))
                .isEqualTo("a%20b%3Ac/x~y_z-1.2");
        assertThat(SarifReportWriter.percentEncoded("bj\u00f8rn%2e")).isEqualTo("bj%C3%B8rn%252e");
    }

    @Test
    void locatesAFindingAtTheSbomWhenNoFileIsKnown() throws Exception {
        JsonNode result = results(SampleReports.failing()).getFirst();

        assertThat(result.path("locations")).singleElement().satisfies(location -> {
            assertThat(uri(location)).isEqualTo("bom.json");
            assertThat(location.path("physicalLocation").path("region").path("startLine").asInt()).isEqualTo(1);
        });
        assertThat(result.has("relatedLocations")).isFalse();
    }

    @Test
    void locatesAnUpgradeAtItsFirstManifestFileWithTheOthersAndTheSbomAsRelated() throws Exception {
        Report base = SampleReports.failing();
        Finding f = base.findings().getFirst();
        Finding withFiles = new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(), f.details(),
                new Fix("upgrade", "2.15.0", List.of("services/api/pom.xml", "pom.xml")), f.docsUrl());

        JsonNode result = results(SampleReports.withFindings(base, List.of(withFiles))).getFirst();

        assertThat(result.path("locations")).extracting(SarifReportWriterTest::uri)
                .containsExactly("services/api/pom.xml");
        assertThat(result.path("relatedLocations")).extracting(SarifReportWriterTest::uri)
                .containsExactly("pom.xml", "bom.json");
    }

    @Test
    void aFileTheFixWouldCreateIsNotALocation() throws Exception {
        List<JsonNode> disclosure = results(SampleReports.withDisclosureGaps()).stream()
                .filter(r -> r.path("ruleId").asText().equals("disclosure"))
                .toList();

        // SECURITY.md is missing and the fix adds it, so the result stays at the SBOM.
        assertThat(disclosure.get(0).path("locations")).extracting(SarifReportWriterTest::uri)
                .containsExactly("bom.json");
        // security.txt exists and needs editing: it is the location, and the SBOM is related.
        assertThat(disclosure.get(1).path("locations")).extracting(SarifReportWriterTest::uri)
                .containsExactly(".well-known/security.txt");
        assertThat(disclosure.get(1).path("relatedLocations")).extracting(SarifReportWriterTest::uri)
                .containsExactly("bom.json");
    }

    @Test
    void anAbsoluteSbomPathIsAFileUriOnEverySystem() throws Exception {
        // Built from the string alone, so a Unix and a Windows path give the same URI on every OS (ruling 13).
        JsonNode result = results(withSbomPath(SampleReports.failing(), "/home/ci/my bom.json")).getFirst();

        assertThat(uri(result.path("locations").path(0))).isEqualTo("file:///home/ci/my%20bom.json");
        assertThat(SarifReportWriter.artifactUri("/home/ci/my bom.json")).isEqualTo("file:///home/ci/my%20bom.json");
        assertThat(SarifReportWriter.artifactUri("C:\\ci\\my bom.json")).isEqualTo("file:///C:/ci/my%20bom.json");
        assertThat(SarifReportWriter.artifactUri("d:/ci/bom.json")).isEqualTo("file:///d:/ci/bom.json");
        assertThat(SarifReportWriter.artifactUri("/ci/bjørn/bom.json")).isEqualTo("file:///ci/bj%C3%B8rn/bom.json");
    }

    /**
     * Issue #8: every relative location starts from one base, the folder the check ran in, which the run declares in
     * originalUriBaseIds (SARIF 2.1.0 section 3.14.14). Its absolute URI is left out (NOTE 1 there): it would name the
     * user's folders and differ from machine to machine.
     */
    @Test
    void everyRelativeLocationNamesTheOneBaseTheRunDeclares() throws Exception {
        Report report = SampleReports.withDisclosureGaps();

        JsonNode bases = run(report).path("originalUriBaseIds");
        assertThat(bases.properties()).extracting(Map.Entry::getKey).containsExactly(SarifReportWriter.BASE);
        assertThat(bases.path(SarifReportWriter.BASE).has("uri")).isFalse();
        assertThat(bases.path(SarifReportWriter.BASE).has("uriBaseId")).isFalse();
        assertThat(bases.path(SarifReportWriter.BASE).path("description").path("text").asText())
                .isEqualTo("The folder witnyx check ran in. The SBOM's location and the repository files' "
                        + "locations are relative to it; the GitHub Action runs in the repository root.");
        List<JsonNode> locations = results(report).stream()
                .flatMap(r -> Stream.concat(StreamSupport.stream(r.path("locations").spliterator(), false),
                        StreamSupport.stream(r.path("relatedLocations").spliterator(), false)))
                .toList();
        assertThat(locations).extracting(SarifReportWriterTest::uri).contains("bom.json", ".well-known/security.txt");
        assertThat(locations).allSatisfy(location -> assertThat(location.path("physicalLocation")
                .path("artifactLocation").path("uriBaseId").asText()).isEqualTo(SarifReportWriter.BASE));
    }

    /**
     * Issue #8: fix.files are relative to --repo-dir and the SBOM's path to the folder the check ran in. With
     * --repo-dir services/api, a manifest's location starts with the folder, so it resolves to that project's pom.xml,
     * not the root's, from the same base as the SBOM.
     */
    @Test
    void aFileInTheRepositoryStartsFromTheSameBaseAsTheSbom() throws Exception {
        Report base = SampleReports.failing();
        Finding f = base.findings().getFirst();
        Finding withFiles = new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(), f.details(),
                new Fix("upgrade", "2.15.0", List.of("pom.xml", "app/pom.xml")), f.docsUrl());
        Report report = SampleReports.withRepoDir(withSbomPath(SampleReports.withFindings(base, List.of(withFiles)),
                "services/api/target/bom.json"), "services/api");

        JsonNode result = results(report).getFirst();

        assertThat(result.path("locations")).extracting(SarifReportWriterTest::uri)
                .containsExactly("services/api/pom.xml");
        assertThat(result.path("relatedLocations")).extracting(SarifReportWriterTest::uri)
                .containsExactly("services/api/app/pom.xml", "services/api/target/bom.json");
        assertThat(result.path("locations").path(0).path("physicalLocation").path("artifactLocation")
                .path("uriBaseId").asText()).isEqualTo(SarifReportWriter.BASE);
    }

    @Test
    void theRepositoryFolderIsJoinedFromItsStringAlone() {
        // The default folder, or none (a library caller), leaves the path as it is.
        assertThat(SarifReportWriter.inRepository(".", "pom.xml")).isEqualTo("pom.xml");
        assertThat(SarifReportWriter.inRepository(null, "pom.xml")).isEqualTo("pom.xml");
        assertThat(SarifReportWriter.inRepository("", "pom.xml")).isEqualTo("pom.xml");
        assertThat(SarifReportWriter.inRepository("./", "pom.xml")).isEqualTo("pom.xml");
        // A leading ./ and a trailing separator go; backslashes become slashes, as in artifactUri.
        assertThat(SarifReportWriter.inRepository("./services/api/", "pom.xml")).isEqualTo("services/api/pom.xml");
        assertThat(SarifReportWriter.inRepository("services\\api", "app/pom.xml"))
                .isEqualTo("services/api/app/pom.xml");
        assertThat(SarifReportWriter.inRepository("..", "pom.xml")).isEqualTo("../pom.xml");
        // An absolute folder makes an absolute path, which artifactUri writes as a file URI.
        assertThat(SarifReportWriter.inRepository("/work/acme", "pom.xml")).isEqualTo("/work/acme/pom.xml");
        assertThat(SarifReportWriter.inRepository("/", "pom.xml")).isEqualTo("/pom.xml");
        assertThat(SarifReportWriter.inRepository("C:\\work\\acme\\", "pom.xml")).isEqualTo("C:/work/acme/pom.xml");
    }

    /** SARIF 2.1.0 section 3.4.4: an absolute URI names no base. */
    @Test
    void anAbsoluteLocationNamesNoBase() throws Exception {
        Report base = SampleReports.failing();
        Finding f = base.findings().getFirst();
        Finding withFiles = new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(), f.details(),
                new Fix("upgrade", "2.15.0", List.of("pom.xml")), f.docsUrl());
        Report report = SampleReports.withRepoDir(withSbomPath(SampleReports.withFindings(base, List.of(withFiles)),
                "/work/acme/bom.json"), "C:\\work\\acme");

        JsonNode result = results(report).getFirst();

        JsonNode manifest = result.path("locations").path(0).path("physicalLocation").path("artifactLocation");
        assertThat(manifest.path("uri").asText()).isEqualTo("file:///C:/work/acme/pom.xml");
        assertThat(manifest.has("uriBaseId")).isFalse();
        JsonNode sbom = result.path("relatedLocations").path(0).path("physicalLocation").path("artifactLocation");
        assertThat(sbom.path("uri").asText()).isEqualTo("file:///work/acme/bom.json");
        assertThat(sbom.has("uriBaseId")).isFalse();
    }

    @Test
    void aRelativePathUsesForwardSlashesAndPercentEncoding() {
        assertThat(SarifReportWriter.artifactUri("bom.json")).isEqualTo("bom.json");
        assertThat(SarifReportWriter.artifactUri("reports/my bom.json")).isEqualTo("reports/my%20bom.json");
        assertThat(SarifReportWriter.artifactUri("build\\reports\\bom.json")).isEqualTo("build/reports/bom.json");
    }

    @Test
    void assessedFindingsAreSuppressedOutsideTheSource() throws Exception {
        List<JsonNode> results = results(SampleReports.assessed());

        assertThat(results.get(0).path("suppressions")).singleElement().satisfies(s -> {
            assertThat(s.path("kind").asText()).isEqualTo("external");
            assertThat(s.path("status").asText()).isEqualTo("accepted");
            assertThat(s.path("justification").asText()).isEqualTo("vulnerable_code_not_in_execute_path");
        });
        assertThat(results.get(1).path("suppressions")).singleElement().satisfies(s -> {
            assertThat(s.path("kind").asText()).isEqualTo("external");
            assertThat(s.path("status").asText()).isEqualTo("underReview");
            assertThat(s.has("justification")).isFalse();
        });
        assertThat(results(SampleReports.failing()).getFirst().has("suppressions")).isFalse();
    }

    @Test
    void anIncompleteRunSaysSoInTheInvocation() throws Exception {
        Report report = SampleReports.incomplete();
        String headline = ReportHeadline.of(report).stream()
                .filter(h -> h.kind() == ReportHeadline.Kind.INCOMPLETE)
                .findFirst().orElseThrow().text();

        JsonNode invocation = run(report).path("invocations").path(0);

        assertThat(invocation.path("executionSuccessful").asBoolean()).isTrue();
        assertThat(invocation.path("toolExecutionNotifications")).singleElement().satisfies(n -> {
            assertThat(n.path("level").asText()).isEqualTo("warning");
            assertThat(n.path("message").path("text").asText())
                    .isEqualTo("Incomplete: " + TerminalText.safe(headline))
                    .contains("not checked")
                    .contains("osv: HTTP 503 from api.osv.dev");
        });
    }

    @Test
    void aCompleteRunHasNoNotification() throws Exception {
        JsonNode invocation = run(SampleReports.passing()).path("invocations").path(0);

        assertThat(invocation.path("executionSuccessful").asBoolean()).isTrue();
        assertThat(invocation.has("toolExecutionNotifications")).isFalse();
    }

    @Test
    void outsideTextCannotInjectIntoALogOrViewer() throws Exception {
        JsonNode run = run(SampleReports.hostile());
        String message = run.path("results").path(0).path("message").path("text").asText();
        String notification = run.path("invocations").path(0).path("toolExecutionNotifications").path(0)
                .path("message").path("text").asText();

        for (String text : List.of(message, notification)) {
            assertThat(text).doesNotContainPattern("[\\p{Cc}\\x{2028}\\x{2029}\\x{202a}-\\x{202e}\\x{2066}-\\x{2069}]");
        }
        assertThat(message).contains("u000a\\[PASS\\]").doesNotContain("##vso[");
        assertThat(notification).contains("u000a::warning::forged");
    }

    private JsonNode run(Report report) throws Exception {
        return MAPPER.readTree(writer.write(report)).path("runs").path(0);
    }

    private List<JsonNode> results(Report report) throws Exception {
        return StreamSupport.stream(run(report).path("results").spliterator(), false).toList();
    }

    private static String uri(JsonNode location) {
        return location.path("physicalLocation").path("artifactLocation").path("uri").asText();
    }

    private static String fingerprint(JsonNode result) {
        return result.path("partialFingerprints").path("witnyx/v1").asText();
    }

    private static Report withSbomPath(Report base, String path) {
        SbomInfo s = base.sbom();
        return new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(),
                new SbomInfo(path, s.format(), s.specVersion(), s.sha256(), s.componentCount(), s.notChecked()),
                base.result(), base.summary(), base.quality(), base.disclosure(), base.findings(),
                base.dataSources(), base.nextActions(), base.regulatoryNote(), base.agentNotes());
    }

    @Test
    void saysAKnownMaliciousPackageIsMalicious() throws Exception {
        JsonNode result = results(SampleReports.malicious()).getFirst();

        assertThat(result.path("message").path("text").asText()).isEqualTo(
                "MAL-2025-20690 in flatmap-stream 0.1.1 is a known malicious package (OpenSSF malicious-packages).");
        assertThat(result.path("level").asText()).isEqualTo("error");
    }
}
