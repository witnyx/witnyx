package com.witnyx.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.witnyx.core.error.ErrorReport;
import com.witnyx.core.report.MarkdownReportWriter;
import com.witnyx.core.report.RegulatoryNote;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestFindings;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class CheckCommandTest {

    @TempDir
    Path dir;

    private StubHttpServer server;
    private final StringWriter out = new StringWriter();
    private final StringWriter err = new StringWriter();

    @BeforeEach
    void setUp() throws IOException {
        server = StubHttpServer.start();
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"}]},{}]}");
        server.on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));
        server.on("GET", "/euvd.json", 200, euvdDump());
        server.on("GET", "/eol.json", 200, TestResources.text("/eol/products-full-sample.json"));
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    /** Not interactive, UTF-8, no NO_COLOR: the plain style, whatever terminal runs the tests. */
    private static final Environment PLAIN = new Environment(Map.of(), false, "UTF-8");

    private int run(String... args) {
        return run(PLAIN, args);
    }

    private int run(Environment environment, String... args) {
        CommandLine cmd = Main.commandLine(environment);
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));
        return cmd.execute(args);
    }

    /** Runs the command and returns only what this run printed to standard output. */
    private String outputOf(Environment environment, String... args) {
        out.getBuffer().setLength(0);
        run(environment, args);
        return out.toString();
    }

    /** The footer's timestamp differs between runs. */
    private static String withoutTimestamp(String text) {
        return text.replaceAll("Checked \\S+", "Checked <time>");
    }

    /** All four feed URLs on one loopback stub, a cache and the repository inside the temp dir: no test reaches the network or reads this checkout. */
    private String[] feedArgs(StubHttpServer stub) {
        return feedArgs(stub, dir);
    }

    private String[] feedArgs(StubHttpServer stub, Path repoDir) {
        return new String[] {
                "--osv-url", stub.baseUri().toString(),
                "--kev-url", stub.baseUri().resolve("/kev.json").toString(),
                "--euvd-url", stub.baseUri().resolve("/euvd.json").toString(),
                "--eol-url", stub.baseUri().resolve("/eol.json").toString(),
                "--cache-dir", dir.resolve("cache").toString(),
                "--repo-dir", repoDir.toString()};
    }

    /** Like {@link #withFeeds(String...)}, but with another --repo-dir. */
    private String[] withFeedsIn(Path repoDir, String... args) {
        String[] feeds = feedArgs(server, repoDir);
        String[] all = new String[args.length + feeds.length];
        System.arraycopy(args, 0, all, 0, args.length);
        System.arraycopy(feeds, 0, all, args.length, feeds.length);
        return all;
    }

    private void writeConfig(String yaml) throws IOException {
        Files.writeString(dir.resolve(".witnyx.yml"), yaml);
    }

    private String[] withFeeds(String... args) {
        return withFeeds(server, args);
    }

    private String[] withFeeds(StubHttpServer stub, String... args) {
        String[] feeds = feedArgs(stub);
        String[] all = new String[args.length + feeds.length];
        System.arraycopy(args, 0, all, 0, args.length);
        System.arraycopy(feeds, 0, all, args.length, feeds.length);
        return all;
    }

    @Test
    void failsTheBuildOnAnExploitedVulnerabilityAndWritesJson() throws IOException {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
        Path report = dir.resolve("report.json");

        int exitCode = run(withFeeds("check", sbom.toString(), "--output", "json=" + report));

        assertThat(exitCode).isEqualTo(1);
        assertThat(out.toString()).contains("[FAIL] 1 actively exploited vulnerability").contains("CVE-2021-44228");
        assertThat(Files.readString(report)).contains("\"kind\" : \"exploited\"").contains("\"exitCode\" : 1");
    }

    @Test
    void failOnNoneExitsZero() {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

        assertThat(run(withFeeds("check", sbom.toString(), "--fail-on", "none"))).isZero();
        assertThat(out.toString()).contains("[WARN] 1 actively exploited vulnerability");
    }

    @Test
    void reportsAMissingSbomWithItsErrorCode() {
        int exitCode = run(withFeeds("check", dir.resolve("missing.json").toString()));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-SBOM-NOT-FOUND").contains("hint: ");
    }

    @Test
    void errorMessagesCannotInjectIntoTheTerminalOrCiLog() {
        int exitCode = run(withFeeds("check", dir.resolve("bad\u001b[31m\n::error::forged.json").toString()));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString())
                .contains("error WX-SBOM-NOT-FOUND")
                .doesNotContainPattern("[\\p{Cc}&&[^\\n]]")
                .contains("bad\\u001b[31m\\u000a::error::forged.json");
        assertThat(err.toString().lines()).noneMatch(line -> line.stripLeading().startsWith("::"));
    }

    @Test
    void rejectsAnUnknownFailOnValue() {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

        assertThat(run(withFeeds("check", sbom.toString(), "--fail-on", "sometimes"))).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-CONFIG");
    }

    @Test
    void rejectsAnUnknownOutputFormatAndWritesNothing() {
        Path json = dir.resolve("report.json");

        int exitCode = run(withFeeds("check", sbomFile().toString(), "--output", "json=" + json,
                "--output", "pdf=report.pdf"));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString())
                .contains("error WX-CONFIG: --output 'pdf=report.pdf' has an unknown format 'pdf'.")
                .contains("hint: Supported formats: text, markdown, html, sarif, json.");
        assertThat(out.toString()).isEmpty();
        // --output itself was wrong, so not even the error document is written (ruling 15).
        assertThat(json).doesNotExist();
    }

    @Test
    void strictExitsTwoWhenOsvIsDown() throws IOException {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
        try (StubHttpServer down = StubHttpServer.start()) {
            down.on("POST", "/v1/querybatch", 503, "unavailable");
            down.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

            int exitCode = run(withFeeds(down, "check", sbom.toString(), "--strict"));

            assertThat(exitCode).isEqualTo(2);
            assertThat(out.toString()).contains("[INCOMPLETE]");
        }
    }

    @Test
    void reportsAnUnwritableOutputPath() throws IOException {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
        Path blocker = Files.writeString(dir.resolve("blocker"), "not a folder");

        int exitCode = run(withFeeds("check", sbom.toString(), "--output", "json=" + blocker.resolve("report.json")));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-CONFIG");
    }

    @Test
    void rejectsAnOutputWithoutAFormat() {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

        assertThat(run(withFeeds("check", sbom.toString(), "--output", "report.json"))).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-CONFIG");
    }

    @Test
    void offlineWithoutACacheIsIncomplete() {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

        assertThat(run(withFeeds("check", sbom.toString(), "--offline"))).isZero();
        assertThat(out.toString()).contains("[INCOMPLETE]").doesNotContain("[PASS]");
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void offlineWithoutACacheAndStrictExitsTwo() {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

        assertThat(run(withFeeds("check", sbom.toString(), "--offline", "--strict"))).isEqualTo(2);
        assertThat(out.toString()).contains("[INCOMPLETE]");
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void helpExitsZero() {
        assertThat(run("check", "--help")).isZero();
        assertThat(out.toString()).contains("--fail-on");
    }

    @Test
    void sendsOnlyPackageIdsAndVersionsToOsv() {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

        assertThat(run(withFeeds("check", sbom.toString()))).isEqualTo(1);

        StubHttpServer.Recorded query = server.requests().stream()
                .filter(r -> r.method().equals("POST") && r.path().equals("/v1/querybatch"))
                .findFirst().orElseThrow();
        assertThat(query.body())
                .contains("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
                .doesNotContain("type=jar")
                .doesNotContain("my-app");
        assertThat(query.headers().get("User-agent"))
                .anySatisfy(v -> assertThat(v).matches("witnyx/\\S+ \\(\\+https://witnyx\\.dev\\)"));
    }

    private Path sbomFile() {
        return TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
    }

    @Test
    void failOnCriticalFailsTheBuildAndSaysWhy() {
        int exitCode = run(withFeeds("check", sbomFile().toString(), "--fail-on", "critical"));

        assertThat(exitCode).isEqualTo(1);
        assertThat(out.toString()).contains("Build failed: --fail-on critical");
    }

    @Test
    void acceptsHighAndEol() {
        int exitCode = run(withFeeds("check", sbomFile().toString(), "--fail-on", "high,eol"));

        assertThat(exitCode).isEqualTo(1);
        assertThat(out.toString()).contains("Build failed: --fail-on high");
    }

    @Test
    void rejectsATimeoutBelowOneSecond() {
        int exitCode = run(withFeeds("check", sbomFile().toString(), "--timeout", "0"));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-CONFIG").contains("--timeout");
    }

    @Test
    void acceptsATimeout() {
        assertThat(run(withFeeds("check", sbomFile().toString(), "--timeout", "30"))).isEqualTo(1);
    }

    /** A dump that passes the 1,000-entry floor: Log4Shell plus 999 synthetic entries. */
    private static String euvdDump() {
        StringBuilder json = new StringBuilder(
                "[{\"cveId\":\"CVE-2021-44228\",\"euvdId\":\"EUVD-2021-34768\",\"dateAdded\":\"2021-12-10\",\"sources\":[\"cisa_kev\"]}");
        for (int i = 1; i < 1000; i++) {
            json.append(",{\"cveId\":\"CVE-2000-").append(String.format("%04d", i))
                    .append("\",\"euvdId\":\"EUVD-2000-").append(i).append("\",\"sources\":[\"cisa_kev\"]}");
        }
        return json.append(']').toString();
    }

    @Test
    void tagsFindingsThatEnisaLists() {
        run(withFeeds("check", sbomFile().toString()));

        assertThat(out.toString()).contains("also listed by ENISA as EUVD-2021-34768");
    }

    @Test
    void failOnEolFailsTheBuildForAComponentPastEndOfLife() {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-eol.json", dir, "bom.json");

        int exitCode = run(withFeeds("check", sbom.toString(), "--fail-on", "eol"));

        assertThat(exitCode).isEqualTo(1);
        assertThat(out.toString())
                .contains("[FAIL] 1 component past end of life")
                .contains("Spring Framework 6.0 reached end of life on 2024-06-30")
                .contains("Build failed: --fail-on eol");
    }


    @Test
    void rejectsAQualityRuleWithoutAMinimum() {
        assertThat(run(withFeeds("check", sbomFile().toString(), "--fail-on", "quality"))).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-CONFIG").contains("quality:<min %>");
    }

    @Test
    void helpListsTheQualityRule() {
        assertThat(run("check", "--help")).isZero();
        // picocli formats descriptions with String.format, so the source writes %% for a literal %.
        assertThat(out.toString()).contains("quality:<min").doesNotContain("%%");
    }

    @Test
    void failOnQualityFailsTheBuildBelowTheMinimumScoreAndWritesTheQualitySection() throws IOException {
        Path report = dir.resolve("report.json");

        int exitCode = run(withFeeds("check", sbomFile().toString(), "--fail-on", "quality:100",
                "--output", "json=" + report));

        assertThat(exitCode).isEqualTo(1);
        assertThat(out.toString())
                .contains("SBOM quality\n  EU legal minimum: pass\n")
                .contains("  Completeness: 21% against bsi-tr-03183-2@2.1.0 (9 of 42 required values filled)")
                .contains("Our reading of the EU Cyber Resilience Act; not legal advice.")
                .contains("Build failed: --fail-on quality:100");
        JsonNode quality = new ObjectMapper().readTree(report.toFile()).path("quality");
        assertThat(quality.path("euMinimum").path("pass").asBoolean()).isTrue();
        assertThat(quality.path("completeness").path("profile").asText()).isEqualTo("bsi-tr-03183-2@2.1.0");
        assertThat(quality.path("completeness").path("score").asInt()).isEqualTo(21);
    }

    @Test
    void aBuildFailedOnlyByQualitySaysSoInTheQualitySectionAndNextActions() throws IOException {
        Path report = dir.resolve("report.json");

        int exitCode = run(withFeeds("check", sbomFile().toString(), "--fail-on", "quality:80",
                "--output", "json=" + report));

        assertThat(exitCode).isEqualTo(1);
        assertThat(out.toString())
                .contains("SBOM quality\n"
                        + "  EU legal minimum: pass\n"
                        + "  Completeness: 21% against bsi-tr-03183-2@2.1.0 (9 of 42 required values filled)\n"
                        + "  [FAIL] Completeness 21% is below the minimum of 80%\n")
                .contains("Build failed: --fail-on quality:80");
        assertThat(out.toString().split("Build failed:", -1)).hasSize(2);
        assertThat(new ObjectMapper().readTree(report.toFile()).path("nextActions"))
                .extracting(JsonNode::asText)
                .contains("Raise SBOM completeness to at least 80%: Component creator, Filename, Dependencies");
    }

    @Test
    void failOnQualityZeroOnlyAsksForTheEuLegalMinimum() {
        assertThat(run(withFeeds("check", sbomFile().toString(), "--fail-on", "quality:0"))).isZero();
        assertThat(out.toString()).contains("  EU legal minimum: pass").doesNotContain("Build failed");
    }

    @Test
    void acceptsAQualityRule() {
        int exitCode = run(withFeeds("check", sbomFile().toString(), "--fail-on", "quality:80"));

        assertThat(exitCode).isEqualTo(1);
        assertThat(out.toString()).contains("Build failed: --fail-on quality:80");
        assertThat(err.toString()).doesNotContain("error");
    }

    @Test
    void withoutAConfigFileTheDefaultRuleApplies() {
        assertThat(run(withFeeds("check", sbomFile().toString()))).isEqualTo(1);
    }

    @Test
    void usesFailOnFromTheConfigWhenTheFlagIsAbsent() throws IOException {
        writeConfig("version: 1\nfailOn: [none]\n");

        assertThat(run(withFeeds("check", sbomFile().toString()))).isZero();
        assertThat(out.toString()).contains("[WARN] 1 actively exploited vulnerability");
    }

    @Test
    void theFailOnFlagBeatsTheConfig() throws IOException {
        writeConfig("version: 1\nfailOn: [none]\n");

        assertThat(run(withFeeds("check", sbomFile().toString(), "--fail-on", "exploited"))).isEqualTo(1);
    }

    @Test
    void aBlankFailOnFlagFallsBackToTheConfig() throws IOException {
        writeConfig("version: 1\nfailOn: [none]\n");

        assertThat(run(withFeeds("check", sbomFile().toString(), "--fail-on", ""))).isZero();
        assertThat(run(withFeeds("check", sbomFile().toString(), "--fail-on", "  "))).isZero();
        assertThat(err.toString()).isEmpty();
    }

    @Test
    void aBlankFailOnFlagWithoutAConfigUsesTheDefault() {
        assertThat(run(withFeeds("check", sbomFile().toString(), "--fail-on", ""))).isEqualTo(1);
        assertThat(out.toString()).contains("[FAIL] 1 actively exploited vulnerability — build failed");
    }

    /** Creates a symbolic link, or skips the test where the file system cannot. */
    private static void link(Path link, Path target) {
        try {
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }
    }

    @Test
    void refusesADefaultConfigThatLinksOutsideTheRepository(@TempDir Path outside) throws IOException {
        Files.writeString(outside.resolve("cfg.yml"), "version: 1\nfailOn: [none]\n");
        Path config = dir.resolve(".witnyx.yml");
        link(config, outside.resolve("cfg.yml"));

        int exitCode = run(withFeeds("check", sbomFile().toString()));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString())
                .contains("error WX-CONFIG: " + config + " must be a regular file inside the repository; "
                        + "it is a link that leads outside the repository.")
                .contains("hint: Commit .witnyx.yml as a regular file in the repository, "
                        + "or name a config file with --config.");
        assertThat(out.toString()).isEmpty();
    }

    @Test
    void aDefaultConfigLinkInsideTheRepositoryStillLoads() throws IOException {
        Files.writeString(dir.resolve("witnyx.yml"), "version: 1\nfailOn: [none]\n");
        link(dir.resolve(".witnyx.yml"), Path.of("witnyx.yml"));

        assertThat(run(withFeeds("check", sbomFile().toString()))).isZero();
        assertThat(err.toString()).isEmpty();
    }

    @Test
    void anOversizedDefaultConfigIsRefused() throws IOException {
        writeConfig("version: 1\n" + "#".repeat(256 * 1024));

        assertThat(run(withFeeds("check", sbomFile().toString()))).isEqualTo(2);
        assertThat(err.toString())
                .contains("error WX-CONFIG: " + dir.resolve(".witnyx.yml") + " is larger than 256 KiB.");
    }

    @Test
    void theConfigFlagMustNameARegularFile() {
        assertThat(run(withFeeds("check", sbomFile().toString(), "--config", dir.toString()))).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-CONFIG: Config file is not a regular file: " + dir + ".");
    }

    @Test
    void readsTheConfigFileNamedWithConfig() throws IOException {
        Path config = dir.resolve("other.yml");
        Files.writeString(config, "version: 1\nfailOn: none\n");

        assertThat(run(withFeeds("check", sbomFile().toString(), "--config", config.toString()))).isZero();
    }

    @Test
    void aMissingConfigFileNamedWithConfigIsAnError() {
        int exitCode = run(withFeeds("check", sbomFile().toString(), "--config", dir.resolve("missing.yml").toString()));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-CONFIG: Config file not found").contains("hint: ");
    }

    @Test
    void anInvalidConfigNamesTheFileAndLine() throws IOException {
        writeConfig("version: 1\nfailon: [none]\n");

        assertThat(run(withFeeds("check", sbomFile().toString()))).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-CONFIG").contains(".witnyx.yml:2: failon: unknown field.");
    }

    @Test
    void theConfigCanRenameTheProduct() throws IOException {
        writeConfig("version: 1\nproduct:\n  name: shop-backend\n  version: \"9.9\"\n");

        run(withFeeds("check", sbomFile().toString()));

        assertThat(out.toString()).startsWith("Witnyx release security check — shop-backend 9.9");
    }

    @Test
    void theRepoDirMustBeADirectory() {
        Path sbom = sbomFile();

        assertThat(run(withFeedsIn(sbom, "check", sbom.toString()))).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-CONFIG: --repo-dir is not a directory");
    }

    @Test
    void anApprovedNotAffectedEntryPassesTheBuildAndKeepsTheEvidence() throws IOException {
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        writeConfig("""
                version: 1
                notAffected:
                  - id: CVE-2021-44228
                    component: pkg:maven/org.apache.logging.log4j/log4j-core
                    justification: vulnerable_code_not_in_execute_path
                    note: We never log user-controlled input.
                    assessedBy: claude-code (agent)
                    approvedBy: Jane Doe <jane@example.com>
                    approvedOn: %s
                    expires: %s
                """.formatted(today.minusDays(1), today.plusMonths(6)));
        Path report = dir.resolve("report.json");

        int exitCode = run(withFeeds("check", sbomFile().toString(), "--output", "json=" + report));

        assertThat(exitCode).isZero();
        assertThat(out.toString())
                .contains("Assessed as not affected: 1")
                .doesNotContain(RegulatoryNote.TEXT);
        assertThat(Files.readString(report))
                .contains("\"status\" : \"not_affected\"")
                .contains("\"notAffected\" : 1")
                .contains("\"approvedBy\" : \"Jane Doe <jane@example.com>\"");
    }

    @Test
    void aPendingNotAffectedEntryStillFailsTheBuild() throws IOException {
        writeConfig("""
                version: 1
                notAffected:
                  - id: CVE-2021-44228
                    component: pkg:maven/org.apache.logging.log4j/log4j-core
                    justification: vulnerable_code_not_in_execute_path
                    assessedBy: claude-code (agent)
                    expires: %s
                """.formatted(LocalDate.now(ZoneOffset.UTC).plusMonths(6)));
        Path report = dir.resolve("report.json");

        int exitCode = run(withFeeds("check", sbomFile().toString(), "--output", "json=" + report));

        assertThat(exitCode).isEqualTo(1);
        assertThat(out.toString()).contains("Pending human review: 1").contains(RegulatoryNote.TEXT);
        assertThat(Files.readString(report)).contains("\"status\" : \"pending_review\"");
    }

    private static String securityTxt(LocalDate expires) {
        return "Contact: mailto:security@example.com\nExpires: " + expires + "T00:00:00Z\n";
    }

    @Test
    void reportsMissingDisclosureFiles() throws IOException {
        Path report = dir.resolve("report.json");

        run(withFeeds("check", sbomFile().toString(), "--output", "json=" + report));

        assertThat(out.toString()).contains("Disclosure: SECURITY.md missing · security.txt missing");
        assertThat(Files.readString(report)).contains("\"securityMd\" : \"missing\"").contains("\"kind\" : \"disclosure\"");
    }

    @Test
    void readsTheSecurityFilesFromTheRepoDir() throws IOException {
        Files.writeString(dir.resolve("SECURITY.md"), "# Security\n\nReport problems to security@example.com.\n");
        Files.createDirectories(dir.resolve(".well-known"));
        LocalDate expires = LocalDate.now(ZoneOffset.UTC).plusMonths(6);
        Files.writeString(dir.resolve(".well-known/security.txt"), securityTxt(expires));

        run(withFeeds("check", sbomFile().toString()));

        assertThat(out.toString()).contains("Disclosure: SECURITY.md found (SECURITY.md) · security.txt valid until "
                + expires + " (.well-known/security.txt)");
    }

    @Test
    void fetchesSecurityTxtFromTheGivenUrl() {
        LocalDate expires = LocalDate.now(ZoneOffset.UTC).plusMonths(6);
        server.on("GET", "/.well-known/security.txt", 200, securityTxt(expires));
        String url = server.baseUri().resolve("/.well-known/security.txt").toString();

        run(withFeeds("check", sbomFile().toString(), "--security-txt-url", url));

        assertThat(out.toString()).contains("security.txt valid until " + expires + " (" + url + ")");
    }

    @Test
    void doesNotFetchALocalSecurityTxtUrlFromTheConfig() throws IOException {
        server.on("GET", "/.well-known/security.txt", 200, securityTxt(LocalDate.now(ZoneOffset.UTC).plusMonths(6)));
        String url = server.baseUri().resolve("/.well-known/security.txt").toString();
        writeConfig("version: 1\nsecurityTxtUrl: " + url + "\n");

        run(withFeeds("check", sbomFile().toString()));

        // .witnyx.yml is repository content: its URL is fetched only from a public https host.
        assertThat(server.requests()).noneMatch(r -> r.path().equals("/.well-known/security.txt"));
        assertThat(out.toString())
                .contains("security.txt not checked (" + url + ")")
                .contains("Note: security-txt: " + TestFindings.configUrlNotFetched(".witnyx.yml"));
    }

    @Test
    void theNotFetchedNoteNamesTheConfigFileGiven() throws IOException {
        String url = server.baseUri().resolve("/.well-known/security.txt").toString();
        Path config = dir.resolve("ci-witnyx.yml");
        Files.writeString(config, "version: 1\nsecurityTxtUrl: " + url + "\n");

        run(withFeeds("check", sbomFile().toString(), "--config", config.toString()));

        assertThat(out.toString())
                .contains("Note: security-txt: " + TestFindings.configUrlNotFetched(config.toString()));
    }

    @Test
    void doesNotFollowASecurityTxtRedirect() {
        server.on("GET", "/.well-known/security.txt", 302, "",
                Map.of("Location", server.baseUri().resolve("/moved/security.txt").toString()));
        server.on("GET", "/moved/security.txt", 200, securityTxt(LocalDate.now(ZoneOffset.UTC).plusMonths(6)));
        String url = server.baseUri().resolve("/.well-known/security.txt").toString();

        run(withFeeds("check", sbomFile().toString(), "--security-txt-url", url));

        assertThat(server.requests()).noneMatch(r -> r.path().equals("/moved/security.txt"));
        assertThat(out.toString())
                .contains("security.txt not checked (" + url + " could not be fetched)")
                .contains("Note: security-txt: redirect not followed (HTTP 302); security.txt not checked");
    }

    @Test
    void anUnreachableSecurityTxtUrlIsANote() {
        String url = server.baseUri().resolve("/.well-known/security.txt").toString(); // not stubbed: 404

        int exitCode = run(withFeeds("check", sbomFile().toString(), "--security-txt-url", url, "--fail-on", "none"));

        assertThat(exitCode).isZero();
        assertThat(out.toString())
                .contains("security.txt not checked (" + url + " could not be fetched)")
                .contains("Note: security-txt: HTTP 404 from 127.0.0.1; security.txt not checked");
    }

    @Test
    void refusesAPlainHttpSecurityTxtUrl() {
        int exitCode = run(withFeeds("check", sbomFile().toString(),
                "--security-txt-url", "http://example.com/.well-known/security.txt"));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString())
                .contains("error WX-CONFIG: security.txt URL must use https: http://example.com/.well-known/security.txt")
                .contains("hint: RFC 9116 requires security.txt to be served over HTTPS.");
    }

    @Test
    void theSecurityMdUrlStandsInWhenTheRepositoryHasNone() {
        server.on("GET", "/witnyx/.github/HEAD/SECURITY.md", 200, "# Security policy\n\nEmail security@example.com\n");
        String url = server.baseUri().resolve("/witnyx/.github/HEAD/SECURITY.md").toString();

        run(withFeeds("check", sbomFile().toString(), "--security-md-url", url));

        assertThat(out.toString()).contains("Disclosure: SECURITY.md found (" + url + ") · ")
                .doesNotContain("SECURITY.md missing");
    }

    @Test
    void offlineDoesNotFetchTheSecurityMdUrl() {
        server.on("GET", "/witnyx/.github/HEAD/SECURITY.md", 200, "Email security@example.com\n");
        String url = server.baseUri().resolve("/witnyx/.github/HEAD/SECURITY.md").toString();

        run(withFeeds("check", sbomFile().toString(), "--offline", "--security-md-url", url));

        assertThat(server.requests()).noneMatch(r -> r.path().equals("/witnyx/.github/HEAD/SECURITY.md"));
        assertThat(out.toString())
                .contains("Disclosure: SECURITY.md not checked (" + url + ") · ")
                .contains("Note: security-md: offline mode; SECURITY.md not checked")
                .doesNotContain("SECURITY.md missing");
    }

    @Test
    void refusesAPlainHttpSecurityMdUrl() {
        int exitCode = run(withFeeds("check", sbomFile().toString(),
                "--security-md-url", "http://example.com/SECURITY.md"));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString())
                .contains("error WX-CONFIG: SECURITY.md URL must use https: http://example.com/SECURITY.md")
                .contains("hint: For example https://raw.githubusercontent.com/OWNER/.github/HEAD/SECURITY.md.");
        assertThat(server.requests()).isEmpty();
    }

    /**
     * The report names these URLs as given, and reports are published, so a URL that could carry a token is
     * refused before anything is fetched or written, whichever way it came; the error never shows the token.
     */
    @Test
    void aUrlThatCouldCarryATokenIsRefusedAndNeverShown() throws IOException {
        String securityMd = server.baseUri().resolve("/witnyx/.github/HEAD/SECURITY.md").toString();
        String securityTxt = server.baseUri().resolve("/.well-known/security.txt").toString();
        Path report = dir.resolve("report.json");
        Map<List<String>, String> errors = new LinkedHashMap<>();
        errors.put(List.of("--security-md-url", securityMd.replace("://", "://user:s3cr3t@")),
                "error WX-CONFIG: SECURITY.md URL must not contain a user name, password, query or fragment: "
                        + securityMd);
        errors.put(List.of("--security-txt-url", securityTxt + "?token=s3cr3t"),
                "error WX-CONFIG: security.txt URL must not contain a user name, password, query or fragment: "
                        + securityTxt);
        errors.put(List.of("--offline", "--security-txt-url", securityTxt + "#s3cr3t"),
                "error WX-CONFIG: security.txt URL must not contain a user name, password, query or fragment: "
                        + securityTxt);

        for (Map.Entry<List<String>, String> e : errors.entrySet()) {
            err.getBuffer().setLength(0);
            List<String> args = new ArrayList<>(List.of("check", sbomFile().toString(), "--output", "json=" + report));
            args.addAll(e.getKey());

            assertThat(run(withFeeds(args.toArray(String[]::new)))).as("%s", e.getKey()).isEqualTo(2);

            assertThat(err.toString()).as("%s", e.getKey()).contains(e.getValue())
                    .contains("hint: The URL is written into every report, so give the public file's address alone.")
                    .doesNotContain("s3cr3t");
            // The JSON output holds the error document instead of a report.
            assertThat(report).content().as("%s", e.getKey()).contains("\"WX-CONFIG\"").doesNotContain("s3cr3t");
        }
        assertThat(out.toString()).doesNotContain("s3cr3t");
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void aConfigSecurityTxtUrlThatCouldCarryATokenIsRefusedAndNeverShown() throws IOException {
        Path report = dir.resolve("report.json");
        writeConfig("version: 1\nsecurityTxtUrl: https://user:s3cr3t@example.com/.well-known/security.txt\n");

        int exitCode = run(withFeeds("check", sbomFile().toString(), "--output", "json=" + report));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString())
                .contains("/.witnyx.yml: securityTxtUrl: must not contain a user name, password, "
                        + "query or fragment (the URL is written into every report).")
                .doesNotContain("s3cr3t");
        assertThat(report).content().contains("\"WX-CONFIG\"").doesNotContain("s3cr3t");
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void offlineDoesNotFetchTheSecurityTxtUrl() {
        server.on("GET", "/.well-known/security.txt", 200, securityTxt(LocalDate.now(ZoneOffset.UTC).plusMonths(6)));
        String url = server.baseUri().resolve("/.well-known/security.txt").toString();

        run(withFeeds("check", sbomFile().toString(), "--offline", "--security-txt-url", url));

        assertThat(server.requests()).noneMatch(r -> r.path().equals("/.well-known/security.txt"));
        assertThat(out.toString())
                .contains("security.txt not checked (" + url + ")")
                .contains("Note: security-txt: offline mode; security.txt not checked");
    }

    @Test
    void writesEveryFormatOnceToEveryPathItNames() throws IOException {
        Path json = dir.resolve("out/report.json");
        Path jsonCopy = dir.resolve("copies/report.json");
        Path markdown = dir.resolve("out/summary.md");
        Path sarif = dir.resolve("out/report.sarif");
        Path text = dir.resolve("out/report.txt");
        Path html = dir.resolve("out/report.html");

        int exitCode = run(withFeeds("check", sbomFile().toString(), "--output", "json=" + json,
                "--output", "JSON=" + jsonCopy, "--output", "markdown=" + markdown, "--output", "sarif=" + sarif,
                "--output", "text=" + text, "--output", "html=" + html));

        assertThat(exitCode).isEqualTo(1);
        assertThat(Files.readString(jsonCopy)).isEqualTo(Files.readString(json));
        SchemaAssert.assertValid(Schemas.resource("report"), Files.readString(json));
        assertThat(Files.readString(markdown)).startsWith(MarkdownReportWriter.MARKER).contains("CVE-2021-44228");
        String sarifText = Files.readString(sarif);
        SchemaAssert.assertValid("/sarif/sarif-schema-2.1.0.json", sarifText);
        assertThat(new ObjectMapper().readTree(sarifText).path("runs").path(0).path("results").path(0)
                .path("ruleId").asText()).isEqualTo("exploited");
        // The text file and the terminal get the same plain text.
        assertThat(Files.readString(text)).isEqualTo(out.toString());
        assertThat(Files.readString(html)).startsWith("<!doctype html>")
                .contains("<code>CVE-2021-44228</code>", "Content-Security-Policy").endsWith("</html>\n");
    }

    @Test
    void noColorPrintsAsciiWithoutEscapeCodesEvenOnATerminal() {
        String text = outputOf(new Environment(Map.of(), true, "UTF-8"),
                withFeeds("check", sbomFile().toString(), "--no-color"));

        assertThat(text)
                .startsWith("Witnyx release security check - my-app")
                .contains("[FAIL]")
                .doesNotContain("\033")
                .doesNotContain("—")
                .doesNotContain("→")
                .doesNotContain("·");
    }

    @Test
    void colorsOnlyTheStatusTagsOnAnInteractiveTerminal() {
        String[] args = withFeeds("check", sbomFile().toString());
        Environment terminal = new Environment(Map.of(), true, "UTF-8");
        run(args); // fills the feed cache, so the next two runs read the same data

        String colored = outputOf(terminal, args);
        String plain = outputOf(PLAIN, args);

        assertThat(colored).contains("\033[");
        assertThat(plain).doesNotContain("\033");
        assertThat(withoutTimestamp(colored.replaceAll("\033\\[[0-9;]*m", ""))).isEqualTo(withoutTimestamp(plain));
    }

    @Test
    void aNoColorVariableActsLikeTheFlag() {
        String text = outputOf(new Environment(Map.of("NO_COLOR", "1"), true, "UTF-8"),
                withFeeds("check", sbomFile().toString()));

        assertThat(text).startsWith("Witnyx release security check - my-app").doesNotContain("\033");
    }

    @Test
    void aTerminalThatIsNotUtf8GetsAscii() {
        String text = outputOf(new Environment(Map.of(), true, "US-ASCII"), withFeeds("check", sbomFile().toString()));

        assertThat(text).startsWith("Witnyx release security check - my-app")
                .doesNotContain("\033")
                .doesNotContain("—");
    }

    @Test
    void aTextFileKeepsThePlainStyleWhateverTheTerminal() throws IOException {
        Path text = dir.resolve("report.txt");

        run(new Environment(Map.of(), true, "UTF-8"),
                withFeeds("check", sbomFile().toString(), "--no-color", "--output", "text=" + text));

        assertThat(Files.readString(text)).startsWith("Witnyx release security check — my-app")
                .doesNotContain("\033");
    }

    @Test
    void productFlagsBeatTheConfig() throws IOException {
        writeConfig("version: 1\nproduct:\n  name: shop-backend\n  version: \"9.9\"\n");
        Path report = dir.resolve("report.json");

        run(withFeeds("check", sbomFile().toString(), "--product-name", "shop", "--product-version", "10.0",
                "--output", "json=" + report));

        assertThat(out.toString()).startsWith("Witnyx release security check — shop 10.0\n");
        JsonNode product = new ObjectMapper().readTree(report.toFile()).path("product");
        assertThat(product.path("name").asText()).isEqualTo("shop");
        assertThat(product.path("version").asText()).isEqualTo("10.0");
    }

    @Test
    void aProductFlagReplacesOnlyItsOwnField() throws IOException {
        writeConfig("version: 1\nproduct:\n  name: shop-backend\n  version: \"9.9\"\n");

        run(withFeeds("check", sbomFile().toString(), "--product-version", "10.0"));

        assertThat(out.toString()).startsWith("Witnyx release security check — shop-backend 10.0\n");
    }

    @Test
    void aProductFlagWorksWithoutAConfigAndABlankOneIsIgnored() {
        run(withFeeds("check", sbomFile().toString(), "--product-name", "shop", "--product-version", " "));

        assertThat(out.toString().lines().findFirst().orElseThrow())
                .startsWith("Witnyx release security check — shop")
                .doesNotContain("my-app");
    }

    @Test
    void aSupportPeriodInTheConfigMarksTheEndOfLifeFindingsThatEndBeforeIt() throws IOException {
        writeConfig("version: 1\nproduct:\n  supportUntil: 2031-12\n");
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-eol.json", dir, "bom.json");
        Path report = dir.resolve("report.json");

        run(withFeeds("check", sbom.toString(), "--output", "json=" + report));

        JsonNode root = new ObjectMapper().readTree(report.toFile());
        assertThat(root.path("findings")).filteredOn(f -> f.path("kind").asText().equals("eol")).singleElement()
                .satisfies(f -> assertThat(f.path("details").path("beforeSupportPeriodEnd").asText())
                        .isEqualTo("2031-12"));
        assertThat(root.path("supportPeriod").toString())
                .isEqualTo("{\"until\":\"2031-12\",\"compared\":1,\"endBefore\":1}");
        assertThat(out.toString())
                .contains("[INFO] No other component reaches end of life before the support period ends (2031-12)\n"
                        + "  Compared 1 of 1 component: 1 ends before the support period ends.\n");
    }

    @Test
    void theSupportUntilFlagBeatsTheConfig() throws IOException {
        writeConfig("version: 1\nproduct:\n  supportUntil: 2031-12\n");
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-eol.json", dir, "bom.json");
        Path report = dir.resolve("report.json");

        run(withFeeds("check", sbom.toString(), "--support-until", "2023-12", "--output", "json=" + report));

        JsonNode root = new ObjectMapper().readTree(report.toFile());
        // Spring Framework 6.0 ended on 2024-06-30, after 2023-12: compared, and no marker.
        assertThat(root.path("supportPeriod").toString())
                .isEqualTo("{\"until\":\"2023-12\",\"compared\":1,\"endBefore\":0}");
        assertThat(root.path("findings").toString()).doesNotContain("beforeSupportPeriodEnd");
        assertThat(out.toString()).contains("  The declared end of the support period, 2023-12, has passed.\n");
        assertThat(root.path("nextActions")).extracting(JsonNode::asText).anySatisfy(a -> assertThat(a)
                .startsWith("Check the end of the support period, 2023-12 (--support-until or product.supportUntil in ")
                .endsWith(".witnyx.yml): that date has passed"));
    }

    @Test
    void theSupportUntilFlagWorksWithoutAConfigAndTakesADay() throws IOException {
        Path report = dir.resolve("report.json");

        run(withFeeds("check", sbomFile().toString(), "--support-until", "2031-06-15", "--output", "json=" + report));

        assertThat(new ObjectMapper().readTree(report.toFile()).path("supportPeriod").path("until").asText())
                .isEqualTo("2031-06-15");
    }

    @Test
    void aSupportUntilThatIsNotAMonthOrADayIsAConfigError() throws IOException {
        assertThat(run(withFeeds("check", sbomFile().toString(), "--support-until", "2031-13"))).isEqualTo(2);
        assertThat(err.toString().lines()).containsExactly(
                "error WX-CONFIG: --support-until: '2031-13' is not a month or a day (use YYYY-MM or YYYY-MM-DD).",
                "hint: Give the month the product's support period ends, such as --support-until 2031-12.");

        err.getBuffer().setLength(0);
        writeConfig("version: 1\nproduct:\n  supportUntil: 2031-02-30\n");
        assertThat(run(withFeeds("check", sbomFile().toString()))).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-CONFIG").contains("product.supportUntil: '2031-02-30' is not a "
                + "month or a day (use YYYY-MM or YYYY-MM-DD).");
        assertThat(out.toString()).isEmpty();
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void writesTheErrorDocumentToEveryJsonTargetWhenTheCheckCannotRun() throws IOException {
        Path sbom = Files.writeString(dir.resolve("bom.json"), "{ not json");
        Path json = dir.resolve("report.json");
        Path jsonCopy = dir.resolve("copies/report.json");
        Path markdown = dir.resolve("summary.md");
        Path sarif = dir.resolve("report.sarif");

        int exitCode = run(withFeeds("check", sbom.toString(), "--output", "json=" + json,
                "--output", "json=" + jsonCopy, "--output", "markdown=" + markdown, "--output", "sarif=" + sarif));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-SBOM-PARSE");
        String document = Files.readString(json);
        assertThat(Files.readString(jsonCopy)).isEqualTo(document);
        SchemaAssert.assertValid(Schemas.resource("error"), document);
        JsonNode error = new ObjectMapper().readTree(document);
        assertThat(error.path("schema").asText()).isEqualTo(ErrorReport.SCHEMA);
        assertThat(error.path("error").path("code").asText()).isEqualTo("WX-SBOM-PARSE");
        assertThat(error.path("error").path("retryable").asBoolean()).isFalse();
        assertThat(markdown).doesNotExist();
        assertThat(sarif).doesNotExist();
    }

    @Test
    void anInvalidOptionAfterTheOutputsStillWritesTheErrorDocument() throws IOException {
        Path json = dir.resolve("report.json");

        assertThat(run(withFeeds("check", sbomFile().toString(), "--timeout", "0", "--output", "json=" + json)))
                .isEqualTo(2);
        assertThat(new ObjectMapper().readTree(json.toFile()).path("error").path("code").asText())
                .isEqualTo("WX-CONFIG");
    }

    @Test
    void anUnexpectedErrorAfterTheOutputsAreParsedWritesTheErrorDocument() throws IOException {
        Path json = dir.resolve("report.json");
        // No command-line input reaches an unexpected exception (every input error is a WitnyxException), so
        // the test breaks the clock through CheckCommand's package-private seam.
        CheckCommand command = new CheckCommand(PLAIN);
        command.clock = new Clock() {
            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                throw new IllegalStateException("the clock is broken");
            }
        };
        CommandLine cmd = new CommandLine(command);
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));

        int exitCode = cmd.execute(withFeeds(sbomFile().toString(), "--output", "json=" + json));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString())
                .contains("error WX-INTERNAL: java.lang.IllegalStateException: the clock is broken")
                .contains("hint: please report this at https://github.com/witnyx/witnyx/issues");
        String document = Files.readString(json);
        SchemaAssert.assertValid(Schemas.resource("error"), document);
        JsonNode error = new ObjectMapper().readTree(document).path("error");
        assertThat(error.path("code").asText()).isEqualTo("WX-INTERNAL");
        assertThat(error.path("retryable").asBoolean()).isFalse();
    }

    @Test
    void writesJsonLastSoAFailedWriteNeverReplacesAJsonReport() throws IOException {
        Path blocker = Files.writeString(dir.resolve("blocker"), "not a folder");
        Path json = dir.resolve("report.json");

        // json is named first, but written last: the Markdown file fails first, and the json target then gets
        // the error document without ever holding the report.
        int exitCode = run(withFeeds("check", sbomFile().toString(), "--output", "json=" + json,
                "--output", "markdown=" + blocker.resolve("summary.md")));

        assertThat(exitCode).isEqualTo(2);
        assertThat(err.toString()).contains("error WX-CONFIG: Could not write " + blocker.resolve("summary.md"));
        assertThat(new ObjectMapper().readTree(json.toFile()).path("error").path("code").asText())
                .isEqualTo("WX-CONFIG");

        // With both files unwritable, the error names the Markdown file: it was written before the json one.
        err.getBuffer().setLength(0);
        run(withFeeds("check", sbomFile().toString(), "--output", "json=" + blocker.resolve("report.json"),
                "--output", "markdown=" + blocker.resolve("summary.md")));
        assertThat(err.toString()).contains("error WX-CONFIG: Could not write " + blocker.resolve("summary.md"));
    }

    @Test
    void helpListsTheNewOptions() {
        assertThat(run("check", "--help")).isZero();
        assertThat(out.toString())
                .contains("--output")
                .contains("sarif")
                .contains("--no-color")
                .contains("--product-name")
                .contains("--product-version")
                .contains("--support-until");
    }

    @Test
    void aBadTimeoutOrRepoDirIsExactlyTheErrorAndItsHint() {
        Path sbom = sbomFile();
        Path missing = dir.resolve("missing");

        assertThat(run(withFeeds("check", sbom.toString(), "--timeout", "0"))).isEqualTo(2);
        assertThat(err.toString().lines()).containsExactly(
                "error WX-CONFIG: --timeout must be at least 1 second.",
                "hint: Use a whole number of seconds, for example --timeout 120.");

        err.getBuffer().setLength(0);
        assertThat(run(withFeedsIn(missing, "check", sbom.toString()))).isEqualTo(2);
        assertThat(err.toString().lines()).containsExactly(
                "error WX-CONFIG: --repo-dir is not a directory: " + missing,
                "hint: Point --repo-dir at the repository root, or leave it out to use the current directory.");

        // Both wrong: --timeout is checked first.
        err.getBuffer().setLength(0);
        assertThat(run(withFeedsIn(missing, "check", sbom.toString(), "--timeout", "0"))).isEqualTo(2);
        assertThat(err.toString().lines().findFirst())
                .hasValue("error WX-CONFIG: --timeout must be at least 1 second.");
        assertThat(out.toString()).isEmpty();
        assertThat(server.requests()).isEmpty();
    }

    /**
     * check reports the first wrong input in one order: --timeout and --repo-dir (above), then the test URLs, the
     * config file, the security.txt URL, --fail-on and the SBOM. Each run here puts one more of them right.
     */
    @Test
    void eachInputIsCheckedInTheSameOrderBeforeAnyRequest() {
        Path missingSbom = dir.resolve("missing.json");
        Path missingConfig = dir.resolve("missing.yml");
        String plainHttp = "http://example.com/.well-known/security.txt";
        List<String> firstErrors = new ArrayList<>();
        for (int right = 0; right <= 4; right++) {
            List<String> args = new ArrayList<>(List.of("check", missingSbom.toString(),
                    "--osv-url", right >= 1 ? server.baseUri().toString()
                            : "http://0.0.0.0:" + server.baseUri().getPort() + "/",
                    "--kev-url", server.baseUri().resolve("/kev.json").toString(),
                    "--euvd-url", server.baseUri().resolve("/euvd.json").toString(),
                    "--eol-url", server.baseUri().resolve("/eol.json").toString(),
                    "--cache-dir", dir.resolve("cache").toString(),
                    "--repo-dir", dir.toString()));
            if (right < 2) {
                args.addAll(List.of("--config", missingConfig.toString()));
            }
            if (right < 3) {
                args.addAll(List.of("--security-txt-url", plainHttp));
            }
            if (right < 4) {
                args.addAll(List.of("--fail-on", "sometimes"));
            }
            err.getBuffer().setLength(0);

            assertThat(run(args.toArray(String[]::new))).isEqualTo(2);

            firstErrors.add(err.toString().lines().findFirst().orElseThrow());
        }

        assertThat(firstErrors).containsExactly(
                "error WX-CONFIG: --osv-url accepts only a loopback address; it exists for tests.",
                "error WX-CONFIG: Config file not found: " + missingConfig + ".",
                "error WX-CONFIG: security.txt URL must use https: " + plainHttp,
                "error WX-CONFIG: Unknown value 'sometimes' in --fail-on.",
                "error WX-SBOM-NOT-FOUND: SBOM file not found: " + missingSbom);
        assertThat(out.toString()).isEmpty();
        assertThat(server.requests()).isEmpty();
    }
}
