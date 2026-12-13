package com.witnyx.core.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.witnyx.core.CheckOptions;
import com.witnyx.core.ReleaseCheck;
import com.witnyx.core.feeds.FileCache;
import com.witnyx.core.feeds.HttpTransport;
import com.witnyx.core.feeds.SecurityTxtClient;
import com.witnyx.core.feeds.eol.EolClient;
import com.witnyx.core.feeds.euvd.EuvdClient;
import com.witnyx.core.feeds.kev.KevClient;
import com.witnyx.core.feeds.osv.OsvClient;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.FailOnRule;
import com.witnyx.core.policy.WitnyxConfig;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.SbomLoader;
import com.witnyx.core.testing.SampleReports;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

class ReportSchemaTest {

    private static final String SCHEMA = Schemas.resource("report");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant NOW = Instant.parse("2026-11-14T09:12:03Z");

    @TempDir
    Path dir;

    private StubHttpServer server;
    private Path repo;

    @BeforeEach
    void setUp() throws IOException {
        server = StubHttpServer.start();
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"}]},{}]}");
        server.on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));
        server.on("GET", "/euvd.json", 200, TestResources.text("/euvd/kev-dump-sample.json"));
        server.on("GET", "/eol.json", 200, TestResources.text("/eol/products-full-sample.json"));
        repo = Files.createDirectories(dir.resolve("repo"));
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    static Stream<Arguments> samples() {
        return SampleReports.all().entrySet().stream().map(e -> Arguments.of(e.getKey(), e.getValue()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("samples")
    void everySampleReportMatchesTheSchema(String name, Report report) {
        SchemaAssert.assertValid(SCHEMA, new JsonReportWriter().write(report));
    }

    /** Every data source and every check, as ReleaseCheckTest builds them, against one loopback stub. */
    private ReleaseCheck check() {
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        FileCache cache = new FileCache(dir.resolve("cache"));
        return new ReleaseCheck(new OsvClient(http, server.baseUri()),
                new KevClient(http, server.baseUri().resolve("/kev.json"), cache, clock),
                new EuvdClient(http, server.baseUri().resolve("/euvd.json"), cache, clock, 1),
                new EolClient(http, server.baseUri().resolve("/eol.json"), cache, clock),
                new SecurityTxtClient(http), clock);
    }

    private static Sbom sbom() {
        return new SbomLoader().load(
                TestResources.text("/sboms/cyclonedx-1.6-minimal.json").getBytes(StandardCharsets.UTF_8), "bom.json");
    }

    private CheckOptions options(boolean offline, WitnyxConfig config) {
        return new CheckOptions(FailOnRule.defaults(), false, offline, "bom.json", null,
                CheckOptions.DEFAULT_TIMEOUT, repo, null, config);
    }

    @Test
    void aReportFromReleaseCheckMatchesTheSchema() {
        Report report = check().run(sbom(), options(false, null));

        assertThat(report.findings()).extracting(Finding::kind)
                .contains(FindingKind.EXPLOITED, FindingKind.QUALITY, FindingKind.DISCLOSURE);
        assertThat(report.quality()).isNotNull();
        assertThat(report.disclosure()).isNotNull();
        assertThat(report.regulatoryNote()).isNotNull();
        SchemaAssert.assertValid(SCHEMA, new JsonReportWriter().write(report));
    }

    @Test
    void aReportWithAnApprovedAssessmentMatchesTheSchema() {
        WitnyxConfig config = new ConfigLoader().parse("""
                version: 1
                notAffected:
                  - id: CVE-2021-44228
                    component: pkg:maven/org.apache.logging.log4j/log4j-core
                    justification: vulnerable_code_not_in_execute_path
                    approvedBy: Jane Doe <jane@example.com>
                    approvedOn: 2026-11-01
                    expires: 2027-05-01
                """, ".witnyx.yml");

        Report report = check().run(sbom(), options(false, config));

        assertThat(report.findings()).anySatisfy(f -> assertThat(f.status()).isEqualTo(FindingStatus.NOT_AFFECTED));
        SchemaAssert.assertValid(SCHEMA, new JsonReportWriter().write(report));
    }

    @Test
    void aReportWithADeclaredSupportPeriodMatchesTheSchema() {
        WitnyxConfig config = new ConfigLoader().parse("""
                version: 1
                product:
                  supportUntil: 2031-12
                """, ".witnyx.yml");

        Report report = check().run(sbom(), options(false, config));

        assertThat(report.supportPeriod()).isNotNull();
        assertThat(report.supportPeriod().until()).isEqualTo("2031-12");
        SchemaAssert.assertValid(SCHEMA, new JsonReportWriter().write(report));
    }

    @Test
    void theSupportPeriodIsClosedAndItsCountsGoTogether() throws Exception {
        String json = new JsonReportWriter().write(SampleReports.withSupportPeriod());

        assertThat(problems(json, root -> { })).isEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("supportPeriod")).remove("until"))).isNotEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("supportPeriod")).put("extra", 1))).isNotEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("supportPeriod")).put("until", "Dec 2031")))
                .isNotEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("supportPeriod")).remove("endBefore")))
                .isNotEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("supportPeriod")).remove("compared")))
                .isNotEmpty();
        assertThat(problems(json, root -> {
            ObjectNode period = (ObjectNode) root.path("supportPeriod");
            period.remove("compared");
            period.remove("endBefore");
        })).isEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("supportPeriod")).put("until", "2031-06-15")))
                .isEmpty();
    }

    @Test
    void anOfflineReportWithoutCountsMatchesTheSchema() {
        Report report = check().run(sbom(), options(true, null));

        assertThat(report.result().status()).isEqualTo(Result.INCOMPLETE);
        assertThat(report.summary().exploited()).isNull();
        SchemaAssert.assertValid(SCHEMA, new JsonReportWriter().write(report));
    }

    @Test
    void theSchemaIsClosedExceptForFindingDetails() throws Exception {
        String json = new JsonReportWriter().write(SampleReports.failing());

        assertThat(problems(json, root -> root.put("extra", 1))).isNotEmpty();
        assertThat(problems(json, root -> root.put("repoDir", 1))).isNotEmpty();
        assertThat(problems(json, root -> root.remove("repoDir"))).isEmpty(); // issue #8: optional
        assertThat(problems(json, root -> root.remove("summary"))).isNotEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("result")).put("status", "unknown"))).isNotEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("findings").path(0)).put("kind", "malware")))
                .isNotEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("dataSources").path(0)).remove("required")))
                .isNotEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("findings").path(0).path("details"))
                .put("anything", "goes"))).isEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("result")).put("status", "incomplete"))).isEmpty();
    }

    @Test
    void everyFindingNeedsAFixAndADocsUrl() throws Exception {
        String json = new JsonReportWriter().write(SampleReports.failing());

        assertThat(problems(json, root -> ((ObjectNode) root.path("findings").path(0)).remove("fix"))).isNotEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("findings").path(0)).remove("docsUrl")))
                .isNotEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("findings").path(0).path("fix"))
                .put("action", "ignore"))).isNotEmpty();
        assertThat(problems(json, root -> {
            ObjectNode fix = (ObjectNode) root.path("findings").path(0).path("fix");
            fix.put("action", "investigate");
            fix.remove("to");
        })).isEmpty();
    }

    @Test
    void aFixNamesAVersionOnlyForAnUpgrade() throws Exception {
        String json = new JsonReportWriter().write(SampleReports.failing());

        // Plan 4A ruling 12: "to" only with "upgrade", in the schema as in Fix's constructor.
        assertThat(problems(json, root -> { })).isEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("findings").path(0).path("fix"))
                .put("action", "investigate")))
                .containsExactly("$.findings[0].fix.action: must be the constant value 'upgrade'");
        assertThat(problems(json, root -> ((ObjectNode) root.path("findings").path(0).path("fix"))
                .put("action", "edit-file")))
                .containsExactly("$.findings[0].fix.action: must be the constant value 'upgrade'");
    }

    @Test
    void theRegulatoryNoteIsTheCurrentWordingOrTheOneBefore() throws Exception {
        String json = new JsonReportWriter().write(SampleReports.failing());
        // Witnyx 0.6.0 and earlier wrote "when you were made aware": their reports still match report v1.
        String before = "An actively exploited vulnerability is in a component you ship. If it affects your product and the "
                + "product is sold in the EU, reporting under the EU Cyber Resilience Act (Article 14) may apply. "
                + "This check recorded when you were made aware. This is not legal advice.";

        assertThat(problems(json, root -> { })).isEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("regulatoryNote")).put("text", before))).isEmpty();
        assertThat(problems(json, root -> ((ObjectNode) root.path("regulatoryNote")).put("text", "Something else.")))
                .isNotEmpty();
    }

    /** The report with this caller name. */
    private static List<String> callerNameProblems(String name) throws Exception {
        String json = new JsonReportWriter().write(SampleReports.failing());
        return problems(json, root -> root.putObject("caller").put("type", "agent").put("name", name));
    }

    @Test
    void aCallerNameFollowsTheAgentNamePattern() throws Exception {
        String mismatch = "$.caller.name: does not match the regex pattern ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$";

        assertThat(callerNameProblems("claude-code_2.1")).isEmpty();
        assertThat(callerNameProblems("claude code")).containsExactly(mismatch);
        assertThat(callerNameProblems("-claude")).containsExactly(mismatch);
        assertThat(callerNameProblems("claude<b>")).containsExactly(mismatch);
    }

    @Test
    void aCallerNameHasAtMost64Characters() throws Exception {
        assertThat(callerNameProblems("a".repeat(64))).isEmpty();
        assertThat(callerNameProblems("a".repeat(65))).contains("$.caller.name: must be at most 64 characters long");
    }

    @Test
    void aReportForAnAgentMatchesTheSchema() throws Exception {
        CheckOptions options = new CheckOptions(FailOnRule.defaults(), false, false, "bom.json",
                Caller.agent("claude-code", "env:CLAUDECODE"), CheckOptions.DEFAULT_TIMEOUT, repo, null, null);

        String json = new JsonReportWriter().write(check().run(sbom(), options));

        SchemaAssert.assertValid(SCHEMA, json);
        JsonNode root = MAPPER.readTree(json);
        // isAgent() is not a property: the schema's caller object allows type, name and detectedBy only.
        assertThat(root.path("caller").toString())
                .isEqualTo("{\"type\":\"agent\",\"name\":\"claude-code\",\"detectedBy\":\"env:CLAUDECODE\"}");
        assertThat(root.path("agentNotes")).hasSize(4);
    }

    private static List<String> problems(String json, Consumer<ObjectNode> change) throws Exception {
        ObjectNode root = (ObjectNode) MAPPER.readTree(json);
        change.accept(root);
        return SchemaAssert.problems(SCHEMA, root);
    }
}
