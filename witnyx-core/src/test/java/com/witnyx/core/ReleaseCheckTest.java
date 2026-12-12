package com.witnyx.core;

import com.witnyx.core.agent.AgentNotes;
import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.feeds.FileCache;
import com.witnyx.core.feeds.HostResolver;
import com.witnyx.core.feeds.HttpTransport;
import com.witnyx.core.feeds.PublicUrlCheck;
import com.witnyx.core.feeds.SecurityTxtClient;
import com.witnyx.core.feeds.eol.EolClient;
import com.witnyx.core.feeds.euvd.EuvdClient;
import com.witnyx.core.feeds.kev.KevClient;
import com.witnyx.core.feeds.osv.OsvClient;
import com.witnyx.core.policy.FailOnRule;
import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.policy.ProductOverride;
import com.witnyx.core.policy.SupportUntil;
import com.witnyx.core.policy.WitnyxConfig;
import com.witnyx.core.report.Caller;
import com.witnyx.core.report.ComponentRef;
import com.witnyx.core.report.DataSourceStatus;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Report;
import com.witnyx.core.report.ReportFindings;
import com.witnyx.core.report.Result;
import com.witnyx.core.report.Severity;
import com.witnyx.core.report.SupportPeriod;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.SbomLoader;
import com.witnyx.core.testing.MutableClock;
import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestFindings;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ReleaseCheckTest {

    private static final Instant NOW = Instant.parse("2026-11-14T09:12:03Z");

    @TempDir
    Path cacheDir;

    private StubHttpServer server;
    private ReleaseCheck check;
    private Sbom sbom;

    @BeforeEach
    void setUp() throws IOException {
        server = StubHttpServer.start();
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        check = new ReleaseCheck(new OsvClient(http, server.baseUri()),
                new KevClient(http, server.baseUri().resolve("/kev.json"), new FileCache(cacheDir), clock), clock);
        sbom = new SbomLoader().load(
                TestResources.text("/sboms/cyclonedx-1.6-minimal.json").getBytes(StandardCharsets.UTF_8), "bom.json");
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    private void stubFeeds() {
        // Checkable components in SBOM order: log4j-core, then @angular/core (nested-lib has no package URL).
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"}]},{}]}");
        server.on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));
    }

    private static CheckOptions options(FailOnRule rule, boolean strict, boolean offline) {
        return new CheckOptions(Set.of(rule), strict, offline, "bom.json", Caller.unknown());
    }

    @Test
    void failsOnAnActivelyExploitedVulnerability() {
        stubFeeds();

        Report report = check.run(sbom, options(FailOnRule.EXPLOITED, false, false));

        assertThat(report.schema()).isEqualTo(Report.SCHEMA);
        assertThat(report.checkedAt()).isEqualTo("2026-11-14T09:12:03Z");
        assertThat(report.repoDir()).isNull(); // no repository was checked
        assertThat(report.product().name()).isEqualTo("my-app");
        assertThat(withoutQuality(report)).singleElement().satisfies(f -> {
            assertThat(f.id()).isEqualTo("CVE-2021-44228");
            assertThat(f.fix().to()).isEqualTo("2.15.0");
        });
        assertThat(report.result().status()).isEqualTo("fail");
        assertThat(report.result().complete()).isTrue();
        assertThat(report.result().failOn()).containsExactly("exploited");
        assertThat(report.result().triggeredBy()).containsExactly("exploited");
        assertThat(report.result().exitCode()).isEqualTo(1);
        assertThat(report.summary().exploited()).isEqualTo(1);
        assertThat(report.sbom().componentCount()).isEqualTo(3);
        assertThat(report.sbom().notChecked()).isEqualTo(1);
        assertThat(report.regulatoryNote()).isNotNull();
        assertThat(report.nextActions())
                .containsExactly("Upgrade org.apache.logging.log4j:log4j-core to 2.15.0 (CVE-2021-44228)");
        // Issue #9: each next action is linked to the findings it is about, for explain_finding.
        assertThat(report.nextActionsAbout(only(report, "CVE-2021-44228")))
                .containsExactly("Upgrade org.apache.logging.log4j:log4j-core to 2.15.0 (CVE-2021-44228)");
        assertThat(report.dataSources()).extracting(DataSourceStatus::name, DataSourceStatus::status)
                .containsExactly(org.assertj.core.groups.Tuple.tuple("osv", "ok"),
                        org.assertj.core.groups.Tuple.tuple("cisa-kev", "ok"));
        assertThat(report.dataSources()).extracting(DataSourceStatus::required).containsExactly(true, true);
        assertThat(report.summary().vulnerabilities()).isNotNull();
        assertThat(report.summary().eol()).isNull(); // this ReleaseCheck has no end-of-life client
    }

    @Test
    void aComponentWithoutAVersionedPurlIsNotCheckedButLeavesTheCheckComplete() {
        // The contract in AGENTS.md and report-v1.json: only a required source that was not checked makes the check
        // incomplete. nested-lib has no package URL, so it is counted in notChecked, and --strict still exits 0.
        stubFeeds();

        Report report = check.run(sbom, options(FailOnRule.NONE, true, false));

        assertThat(report.sbom().notChecked()).isEqualTo(1);
        assertThat(report.result().complete()).isTrue();
        assertThat(report.result().status()).isEqualTo("pass");
        assertThat(report.result().exitCode()).isZero();
    }

    @Test
    void theReportNamesTheComponentsWithoutAVersionedPurl() {
        // Spec §6, matching rules: components without a purl are counted as "not checked" and named in the report.
        stubFeeds();

        Report report = check.run(sbom, options(FailOnRule.NONE, false, false));

        assertThat(report.sbom().withoutPackageUrl()).containsExactly(new ComponentRef(null, "nested-lib", "1.0.0"));
        assertThat(report.sbom().withoutPackageUrl()).hasSize(report.sbom().notChecked());
    }

    @Test
    void whenOsvFailsTheListStillHoldsOnlyTheComponentsWithoutAVersionedPurl() {
        server.on("POST", "/v1/querybatch", 503, "{}");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        Report report = check.run(sbom, options(FailOnRule.NONE, false, false));

        assertThat(report.result().complete()).isFalse();
        assertThat(report.sbom().notChecked()).isEqualTo(3);
        assertThat(report.sbom().withoutPackageUrl()).extracting(ComponentRef::name).containsExactly("nested-lib");
    }

    @Test
    void failOnNoneReportsButDoesNotFail() {
        stubFeeds();

        Report report = check.run(sbom, options(FailOnRule.NONE, false, false));

        assertThat(withoutQuality(report)).hasSize(1);
        assertThat(report.result().status()).isEqualTo("pass");
        assertThat(report.result().exitCode()).isZero();
    }

    @Test
    void isIncompleteWhenOsvIsDown() {
        server.on("POST", "/v1/querybatch", 503, "");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        Report report = check.run(sbom, options(FailOnRule.EXPLOITED, false, false));

        assertThat(report.result().complete()).isFalse();
        assertThat(report.result().status()).isEqualTo("incomplete");
        assertThat(report.summary().exploited()).isNull();
        assertThat(report.summary().vulnerabilities()).isNull();
        assertThat(report.result().exitCode()).isZero();
        assertThat(withoutQuality(report)).isEmpty();
        assertThat(report.sbom().notChecked()).isEqualTo(3);
        assertThat(report.dataSources().getFirst().status()).isEqualTo("error");
    }

    @Test
    void strictTurnsAnIncompleteCheckIntoExitCode2() {
        server.on("POST", "/v1/querybatch", 503, "");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        assertThat(check.run(sbom, options(FailOnRule.EXPLOITED, true, false)).result().exitCode()).isEqualTo(2);
    }

    @Test
    void aFailedRunThatIsAlsoIncompleteIsAFailure() {
        server.on("POST", "/v1/querybatch", 503, "");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        // OSV is down (incomplete), and the minimal SBOM's completeness, 21 %, is below 100 %.
        Report report = check.run(sbom, options(FailOnRule.quality(100), false, false));

        assertThat(report.result().status()).isEqualTo("fail");
        assertThat(report.result().complete()).isFalse();
        assertThat(report.result().exitCode()).isEqualTo(1);
    }

    @Test
    void offlineSkipsOsvAndSaysSo() throws IOException {
        Files.writeString(cacheDir.resolve(KevClient.CACHE_KEY), TestResources.text("/kev/kev-sample.json"));

        Report report = check.run(sbom, options(FailOnRule.EXPLOITED, false, true));

        assertThat(server.requests()).isEmpty();
        assertThat(report.result().complete()).isFalse();
        assertThat(report.result().status()).isEqualTo("incomplete");
        assertThat(report.summary().exploited()).isNull();
        assertThat(report.summary().vulnerabilities()).isNull(); // OSV gave no answer (Plan 3A ruling 3)
        assertThat(report.result().exitCode()).isZero();
        assertThat(withoutQuality(report)).isEmpty();
        assertThat(report.sbom().notChecked()).isEqualTo(3);
        assertThat(report.dataSources()).extracting(DataSourceStatus::status).containsExactly("skipped", "cached");
    }

    @Test
    void offlineWithStrictExitsTwo() throws IOException {
        Files.writeString(cacheDir.resolve(KevClient.CACHE_KEY), TestResources.text("/kev/kev-sample.json"));

        assertThat(check.run(sbom, options(FailOnRule.EXPLOITED, true, true)).result().exitCode()).isEqualTo(2);
    }

    private void stubOsvOnly() {
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"}]},{}]}");
        server.on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        server.on("GET", "/kev.json", 503, "");
    }

    @Test
    void isIncompleteWhenKevIsUnreachableWithoutACache() {
        stubOsvOnly();

        Report report = check.run(sbom, options(FailOnRule.EXPLOITED, false, false));

        assertThat(report.result().complete()).isFalse();
        assertThat(report.result().exitCode()).isZero();
        assertThat(report.result().status()).isEqualTo("incomplete");
        assertThat(report.summary().exploited()).isNull(); // no CISA KEV data
        assertThat(report.summary().vulnerabilities()).containsEntry("critical", 1); // OSV answered
        assertThat(withoutQuality(report)).noneMatch(f -> f.kind() == FindingKind.EXPLOITED);
        assertThat(withoutQuality(report)).singleElement().satisfies(f -> {
            assertThat(f.kind()).isEqualTo(FindingKind.VULNERABILITY);
            assertThat(f.id()).isEqualTo("CVE-2021-44228");
            assertThat(f.severity()).isEqualTo(Severity.CRITICAL);
        });
        assertThat(report.sbom().notChecked()).isEqualTo(3);
        assertThat(report.regulatoryNote()).isNull();
        assertThat(report.dataSources()).extracting(DataSourceStatus::name, DataSourceStatus::status)
                .containsExactly(org.assertj.core.groups.Tuple.tuple("osv", "ok"),
                        org.assertj.core.groups.Tuple.tuple("cisa-kev", "error"));
    }

    @Test
    void kevUnreachableWithStrictExitsTwo() {
        stubOsvOnly();

        assertThat(check.run(sbom, options(FailOnRule.EXPLOITED, true, false)).result().exitCode()).isEqualTo(2);
    }

    @Test
    void isIncompleteWhenBothFeedsAreDown() {
        server.on("POST", "/v1/querybatch", 503, "");
        server.on("GET", "/kev.json", 503, "");

        Report report = check.run(sbom, options(FailOnRule.EXPLOITED, false, false));

        assertThat(report.result().complete()).isFalse();
        assertThat(report.result().exitCode()).isZero();
        assertThat(withoutQuality(report)).isEmpty();
        assertThat(report.sbom().notChecked()).isEqualTo(3);
        assertThat(report.dataSources()).extracting(DataSourceStatus::status).containsExactly("error", "error");
    }

    @Test
    void isIncompleteWhenNoComponentCanBeChecked() {
        Sbom noPurls = new SbomLoader().load(("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":"
                + "[{\"type\":\"library\",\"name\":\"x\",\"version\":\"1\"}]}").getBytes(StandardCharsets.UTF_8), "bom.json");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        Report report = check.run(noPurls, options(FailOnRule.EXPLOITED, false, false));

        assertThat(report.result().complete()).isFalse();
        assertThat(report.result().exitCode()).isZero();
        assertThat(report.sbom().notChecked()).isEqualTo(1);
        // Nothing to query is no OSV answer: the counts OSV would give are left out, not 0 (Plan 3A ruling 3).
        assertThat(report.summary().exploited()).isNull();
        assertThat(report.summary().vulnerabilities()).isNull();
        assertThat(report.dataSources().getFirst().name()).isEqualTo("osv");
        assertThat(report.dataSources().getFirst().status()).isEqualTo("skipped");
        assertThat(server.requests()).noneMatch(r -> r.path().startsWith("/v1/"));
        assertThat(check.run(noPurls, options(FailOnRule.EXPLOITED, true, false)).result().exitCode()).isEqualTo(2);
    }

    @Test
    void looksUpTheProductsOwnPartsToo() {
        // Plan 3B ruling 12: metadata.component.components are components like any other.
        Sbom nested = new SbomLoader().load("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1",
                     "components": [{"bom-ref": "log4j", "name": "log4j-core", "version": "2.14.1",
                                     "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]}},
                 "dependencies": [{"ref": "app", "dependsOn": ["log4j"]}]}
                """.getBytes(StandardCharsets.UTF_8), "bom.json");
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"}]}]}");
        server.on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        Report report = check.run(nested, options(FailOnRule.EXPLOITED, false, false));

        assertThat(report.sbom().componentCount()).isEqualTo(1);
        assertThat(report.sbom().notChecked()).isZero();
        assertThat(withoutQuality(report)).singleElement().satisfies(f -> {
            assertThat(f.id()).isEqualTo("CVE-2021-44228");
            assertThat(f.kind()).isEqualTo(FindingKind.EXPLOITED);
        });
        assertThat(report.result().exitCode()).isEqualTo(1);
    }

    @Test
    void saysWhenAStaleKevCopyIsUsed() throws IOException {
        Path cached = cacheDir.resolve(KevClient.CACHE_KEY);
        Files.writeString(cached, TestResources.text("/kev/kev-sample.json"));
        Files.setLastModifiedTime(cached, FileTime.from(NOW.minus(Duration.ofDays(3))));
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{},{}]}");
        server.on("GET", "/kev.json", 503, "");

        Report report = check.run(sbom, options(FailOnRule.EXPLOITED, false, false));

        assertThat(report.dataSources()).filteredOn(s -> s.name().equals("cisa-kev")).singleElement()
                .satisfies(s -> {
                    assertThat(s.status()).isEqualTo("cached");
                    assertThat(s.ageHours()).isEqualTo(72L);
                    assertThat(s.message()).startsWith("download failed (HTTP 503").endsWith("; using the cached copy");
                });
        assertThat(report.result().complete()).isTrue();
    }

    @Test
    void countsOtherKnownVulnerabilitiesWithoutRepeatingExploitedOnes() {
        server.on("POST", "/v1/querybatch", 200,
                "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"}]},{\"vulns\":[{\"id\":\"GHSA-test-0001\"}]}]}");
        server.on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        server.on("GET", "/v1/vulns/GHSA-test-0001", 200, """
                {"id": "GHSA-test-0001", "aliases": ["CVE-2099-0001"], "database_specific": {"severity": "HIGH"},
                 "affected": [{"package": {"ecosystem": "npm", "name": "@angular/core", "purl": "pkg:npm/%40angular/core"},
                               "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "17.0.6"}]}]}]}
                """);
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        Report report = check.run(sbom, options(FailOnRule.EXPLOITED, false, false));

        assertThat(withoutQuality(report)).extracting(Finding::id, Finding::kind).containsExactly(
                org.assertj.core.groups.Tuple.tuple("CVE-2021-44228", FindingKind.EXPLOITED),
                org.assertj.core.groups.Tuple.tuple("CVE-2099-0001", FindingKind.VULNERABILITY));
        assertThat(withoutQuality(report).get(1).fix().to()).isEqualTo("17.0.6");
        assertThat(report.summary().vulnerabilities()).containsEntry("high", 1).containsEntry("critical", 0);
    }

    @Test
    void ratesARecordWithOnlyACvss4VectorByItsScore() {
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{},{\"vulns\":[{\"id\":\"GHSA-test-0004\"}]}]}");
        server.on("GET", "/v1/vulns/GHSA-test-0004", 200, """
                {"id": "GHSA-test-0004", "aliases": ["CVE-2099-0004"],
                 "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}],
                 "affected": [{"package": {"ecosystem": "npm", "name": "@angular/core", "purl": "pkg:npm/%40angular/core"},
                               "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "17.0.6"}]}]}]}
                """);
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        Report report = check.run(sbom, options(FailOnRule.CRITICAL, false, false));

        assertThat(withoutQuality(report)).singleElement().satisfies(f -> {
            assertThat(f.id()).isEqualTo("CVE-2099-0004");
            assertThat(f.severity()).isEqualTo(Severity.CRITICAL);
        });
        assertThat(report.summary().vulnerabilities()).containsEntry("critical", 1).containsEntry("unknown", 0);
        assertThat(report.result().triggeredBy()).containsExactly("critical");
    }

    @Test
    void aTriggeredRuleWinsOverStrictOnAnIncompleteRun() {
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"}]},{}]}");
        server.on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        // No KEV stub and no cache: the run is incomplete, so Log4Shell counts as an "other" critical vulnerability.

        Report report = check.run(sbom, options(FailOnRule.CRITICAL, true, false));

        assertThat(report.result().complete()).isFalse();
        assertThat(report.result().triggeredBy()).containsExactly("critical");
        assertThat(report.result().exitCode()).isEqualTo(1);
    }

    @Test
    void runningOutOfTimeMakesTheCheckIncompleteNotAnError() {
        MutableClock clock = new MutableClock(NOW);
        HttpTransport slow = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", clock::advance, 3,
                Duration.ofSeconds(30));
        ReleaseCheck timed = new ReleaseCheck(new OsvClient(slow, server.baseUri()),
                new KevClient(slow, server.baseUri().resolve("/kev.json"), new FileCache(cacheDir), clock), clock);
        server.on("POST", "/v1/querybatch", 503, "");

        Report report = timed.run(sbom, new CheckOptions(Set.of(FailOnRule.EXPLOITED), false, false, "bom.json",
                Caller.unknown(), Duration.ofSeconds(2)));

        assertThat(report.dataSources()).filteredOn(s -> s.name().equals("osv")).singleElement()
                .satisfies(s -> assertThat(s.message()).startsWith("time budget of 2 s exceeded").contains("HTTP 503"));
        assertThat(report.result().complete()).isFalse();
        assertThat(report.result().exitCode()).isZero();
    }

    private ReleaseCheck withEnisa() {
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        FileCache cache = new FileCache(cacheDir);
        return new ReleaseCheck(new OsvClient(http, server.baseUri()),
                new KevClient(http, server.baseUri().resolve("/kev.json"), cache, clock),
                new EuvdClient(http, server.baseUri().resolve("/euvd.json"), cache, clock, 1), clock);
    }

    @Test
    void tagsExploitedFindingsThatEnisaLists() {
        stubFeeds();
        server.on("GET", "/euvd.json", 200, TestResources.text("/euvd/kev-dump-sample.json"));

        Report report = withEnisa().run(sbom, options(FailOnRule.EXPLOITED, false, false));

        assertThat(withoutQuality(report).getFirst().details()).containsEntry("euvdId", "EUVD-2021-34768");
        assertThat(report.dataSources()).extracting(DataSourceStatus::name)
                .containsExactly("osv", "cisa-kev", "enisa-euvd");
    }

    @Test
    void enisaBeingDownDoesNotMakeTheCheckIncomplete() {
        stubFeeds();
        // No /euvd.json stub: the server answers 404.

        Report report = withEnisa().run(sbom, options(FailOnRule.EXPLOITED, false, false));

        assertThat(report.result().complete()).isTrue();
        assertThat(withoutQuality(report).getFirst().details()).doesNotContainKey("euvdId");
        assertThat(report.dataSources()).filteredOn(s -> s.name().equals("enisa-euvd")).singleElement()
                .satisfies(s -> {
                    assertThat(s.status()).isEqualTo("error");
                    assertThat(s.message()).endsWith("; exploited findings are shown without the ENISA tag");
                });
    }

    /** Every source but security.txt, on the stub. */
    private ReleaseCheck withEveryFeed() {
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        FileCache cache = new FileCache(cacheDir);
        return new ReleaseCheck(new OsvClient(http, server.baseUri()),
                new KevClient(http, server.baseUri().resolve("/kev.json"), cache, clock),
                new EuvdClient(http, server.baseUri().resolve("/euvd.json"), cache, clock, 1),
                new EolClient(http, server.baseUri().resolve("/eol.json"), cache, clock), clock);
    }

    @Test
    void loadsTheFeedsAtOnceAndListsThemInAFixedOrder() {
        // Each source answers later than the next, so they finish in the reverse of the report's order.
        server.onDelayed("POST", "/v1/querybatch", Duration.ofMillis(2000), 200,
                "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"}]},{}]}");
        server.on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        server.onDelayed("GET", "/kev.json", Duration.ofMillis(1500), 200, TestResources.text("/kev/kev-sample.json"));
        server.onDelayed("GET", "/euvd.json", Duration.ofMillis(1000), 200,
                TestResources.text("/euvd/kev-dump-sample.json"));
        server.onDelayed("GET", "/eol.json", Duration.ofMillis(500), 200,
                TestResources.text("/eol/products-full-sample.json"));
        long start = System.nanoTime();

        Report report = withEveryFeed().run(sbom, options(FailOnRule.EXPLOITED, false, false));

        // One after another, the four would take 5 s (Plan 4A ruling 9).
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofMillis(4000));
        assertThat(report.dataSources()).extracting(DataSourceStatus::name, DataSourceStatus::status).containsExactly(
                org.assertj.core.groups.Tuple.tuple("osv", "ok"), org.assertj.core.groups.Tuple.tuple("cisa-kev", "ok"),
                org.assertj.core.groups.Tuple.tuple("enisa-euvd", "ok"),
                org.assertj.core.groups.Tuple.tuple("endoflife-date", "ok"));
        assertThat(report.result().complete()).isTrue();
        assertThat(withoutQuality(report)).singleElement()
                .satisfies(f -> assertThat(f.details()).containsEntry("euvdId", "EUVD-2021-34768"));
    }

    @Test
    void theReportDoesNotDependOnWhichOsvRecordArrivesFirst() {
        String secondRecord = """
                {"id": "GHSA-7rjr-3q55-vv33", "aliases": ["CVE-2021-45046"],
                 "database_specific": {"severity": "CRITICAL"},
                 "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core",
                                           "purl": "pkg:maven/org.apache.logging.log4j/log4j-core"},
                               "ranges": [{"type": "ECOSYSTEM",
                                           "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.16.0"}]}]}]}""";
        server.on("POST", "/v1/querybatch", 200,
                "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"},{\"id\":\"GHSA-7rjr-3q55-vv33\"}]},{}]}");
        // Each route answers its first request with the first response and every later one with the second: the
        // first run gets GHSA-7rjr first, the second run GHSA-jfh8.
        server.onDelayed("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", Duration.ofMillis(300), 200,
                        TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"))
                .on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        server.on("GET", "/v1/vulns/GHSA-7rjr-3q55-vv33", 200, secondRecord)
                .onDelayed("GET", "/v1/vulns/GHSA-7rjr-3q55-vv33", Duration.ofMillis(300), 200, secondRecord);
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        Report first = check.run(sbom, options(FailOnRule.EXPLOITED, false, false));
        Report second = check.run(sbom, options(FailOnRule.EXPLOITED, false, false));

        assertThat(withoutQuality(first)).extracting(Finding::id).containsExactly("CVE-2021-44228", "CVE-2021-45046");
        assertThat(second).isEqualTo(first);
    }

    private ReleaseCheck withEndOfLife() {
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        FileCache cache = new FileCache(cacheDir);
        return new ReleaseCheck(new OsvClient(http, server.baseUri()),
                new KevClient(http, server.baseUri().resolve("/kev.json"), cache, clock), null,
                new EolClient(http, server.baseUri().resolve("/eol.json"), cache, clock), clock);
    }

    private static Sbom eolSbom() {
        return new SbomLoader().load(
                TestResources.text("/sboms/cyclonedx-eol.json").getBytes(StandardCharsets.UTF_8), "bom.json");
    }

    @Test
    void reportsComponentsPastEndOfLife() {
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{}]}");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));
        server.on("GET", "/eol.json", 200, TestResources.text("/eol/products-full-sample.json"));

        Report report = withEndOfLife().run(eolSbom(), options(FailOnRule.EOL, false, false));

        assertThat(withoutQuality(report)).singleElement().satisfies(f -> {
            assertThat(f.id()).isEqualTo("eol:spring-framework@6.0");
            assertThat(f.severity()).isEqualTo(Severity.HIGH);
        });
        assertThat(report.summary().eol()).isEqualTo(1);
        assertThat(report.result().triggeredBy()).containsExactly("eol");
        assertThat(report.result().exitCode()).isEqualTo(1);
        assertThat(report.dataSources()).extracting(DataSourceStatus::name)
                .containsExactly("osv", "cisa-kev", "endoflife-date");
        // The eol rule needs the data, so the source is required for this run (issue #7).
        assertThat(report.dataSources().getLast().required()).isTrue();
    }

    /** spring-core 7.0.1: Spring Framework 7.0 ends on 2027-07-31 in the sample, more than 90 days after NOW. */
    private static Sbom springSevenSbom() {
        return new SbomLoader().load(TestResources.text("/sboms/cyclonedx-eol.json")
                .replace("6.0.23", "7.0.1").getBytes(StandardCharsets.UTF_8), "bom.json");
    }

    private static CheckOptions failOnEolUntil(String supportUntil) {
        return failOnUntil(FailOnRule.EOL, supportUntil);
    }

    private static CheckOptions failOnUntil(FailOnRule rule, String supportUntil) {
        WitnyxConfig config = new WitnyxConfig(null,
                new ProductOverride(null, null, SupportUntil.parse(supportUntil).orElseThrow()), null, List.of());
        return new CheckOptions(Set.of(rule), false, false, "bom.json", Caller.unknown(),
                CheckOptions.DEFAULT_TIMEOUT, null, null, config);
    }

    private void stubEndOfLife() {
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{}]}");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));
        server.on("GET", "/eol.json", 200, TestResources.text("/eol/products-full-sample.json"));
    }

    @Test
    void aCycleThatEndsBeforeTheSupportPeriodIsReportedButDoesNotFailTheBuild() {
        stubEndOfLife();

        Report report = withEndOfLife().run(springSevenSbom(), failOnEolUntil("2031-12"));

        assertThat(withoutQuality(report)).singleElement().satisfies(f -> {
            assertThat(f.id()).isEqualTo("eol:spring-framework@7.0");
            assertThat(f.severity()).isEqualTo(Severity.INFO);
            assertThat(f.details()).containsEntry(ReportFindings.BEFORE_SUPPORT_PERIOD_END, "2031-12");
        });
        assertThat(report.summary().eol()).isZero();
        assertThat(report.result().status()).isEqualTo(Result.PASS);
        assertThat(report.result().triggeredBy()).isEmpty();
        assertThat(report.result().exitCode()).isZero();
        assertThat(report.supportPeriod()).isEqualTo(new SupportPeriod("2031-12", 1, 1));
        assertThat(report.nextActions()).noneMatch(a -> a.contains("support period"));
    }

    @Test
    void withoutASupportPeriodTheSameCycleIsNotReported() {
        stubEndOfLife();

        Report report = withEndOfLife().run(springSevenSbom(), options(FailOnRule.EOL, false, false));

        assertThat(withoutQuality(report)).isEmpty();
        assertThat(report.supportPeriod()).isNull();
    }

    @Test
    void aSupportPeriodThatHasEndedIsStillComparedAndGetsANextStep() {
        stubEndOfLife();

        Report report = withEndOfLife().run(eolSbom(), failOnEolUntil("2025-06"));

        assertThat(withoutQuality(report)).singleElement().satisfies(f -> {
            assertThat(f.severity()).isEqualTo(Severity.HIGH);
            assertThat(f.details()).containsEntry(ReportFindings.BEFORE_SUPPORT_PERIOD_END, "2025-06");
        });
        assertThat(report.result().triggeredBy()).containsExactly("eol");
        assertThat(report.supportPeriod()).isEqualTo(new SupportPeriod("2025-06", 1, 1));
        assertThat(report.nextActions()).contains("Check the end of the support period, 2025-06 (--support-until or "
                + "product.supportUntil in .witnyx.yml): that date has passed");
    }

    @Test
    void aSupportPeriodWithoutEndOfLifeDataIsDeclaredButNotCompared() {
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{}]}");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));
        server.on("GET", "/eol.json", 503, "");

        // Only the eol rule needs the data (issue #7), so a declared support period alone leaves the run complete.
        Report report = withEndOfLife().run(springSevenSbom(), failOnUntil(FailOnRule.EXPLOITED, "2031-12"));

        assertThat(report.supportPeriod()).isEqualTo(SupportPeriod.notCompared("2031-12"));
        assertThat(report.result().complete()).isTrue();
    }

    @Test
    void leavesOutTheEndOfLifeCountWhenItsDataIsMissing() {
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{}]}");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));
        server.on("GET", "/eol.json", 503, "");

        Report report = withEndOfLife().run(eolSbom(), options(FailOnRule.EXPLOITED, false, false));

        assertThat(report.summary().eol()).isNull();
        assertThat(report.summary().exploited()).isZero();
        // End-of-life data is optional when no --fail-on rule needs it (spec §14, issue #7).
        assertThat(report.result().complete()).isTrue();
        assertThat(report.dataSources()).filteredOn(s -> s.name().equals("endoflife-date")).singleElement()
                .satisfies(s -> assertThat(s.required()).isFalse());
    }

    /**
     * Issue #7: with eol among the --fail-on rules, endoflife.date is a required source. Without its data the rule
     * cannot be evaluated, so the run is incomplete, not a pass: exit code 0, or 2 with --strict.
     */
    @Test
    void endOfLifeDataBeingDownLeavesAnEolGateIncomplete() {
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{}]}");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        Report report = withEndOfLife().run(eolSbom(), options(FailOnRule.EOL, false, false));

        assertThat(report.result().complete()).isFalse();
        assertThat(report.result().status()).isEqualTo("incomplete");
        assertThat(report.result().exitCode()).isZero();
        assertThat(report.sbom().notChecked()).isEqualTo(report.sbom().componentCount());
        assertThat(withoutQuality(report)).isEmpty();
        assertThat(report.dataSources()).filteredOn(s -> s.name().equals("endoflife-date")).singleElement()
                .satisfies(s -> {
                    assertThat(s.status()).isEqualTo("error");
                    assertThat(s.required()).isTrue();
                    assertThat(s.message()).endsWith("; end-of-life check skipped");
                });
        assertThat(withEndOfLife().run(eolSbom(), options(FailOnRule.EOL, true, false)).result().exitCode())
                .isEqualTo(2);
    }

    @Test
    void countsAndEvaluatesEveryVulnerabilityWhileTheReportKeepsFive() {
        // Checkable components in SBOM order: log4j-core (no vulnerabilities here), then @angular/core (six).
        StringBuilder batch = new StringBuilder("{\"results\":[{},{\"vulns\":[");
        for (int i = 1; i <= 6; i++) {
            String id = "GHSA-test-010" + i;
            batch.append(i > 1 ? "," : "").append("{\"id\":\"").append(id).append("\"}");
            server.on("GET", "/v1/vulns/" + id, 200, """
                    {"id": "%s", "aliases": ["CVE-2099-010%d"], "database_specific": {"severity": "HIGH"}, "affected": []}
                    """.formatted(id, i));
        }
        server.on("POST", "/v1/querybatch", 200, batch.append("]}]}").toString());
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        Report report = check.run(sbom, options(FailOnRule.HIGH, false, false));

        assertThat(report.summary().vulnerabilities()).containsEntry("high", 6);
        assertThat(withoutQuality(report)).filteredOn(f -> f.kind() == FindingKind.VULNERABILITY).hasSize(5);
        assertThat(report.result().triggeredBy()).containsExactly("high");
    }

    /** The report's one finding with {@code id}. */
    private static Finding only(Report report, String id) {
        List<Finding> found = report.findings().stream().filter(f -> f.id().equals(id)).toList();
        assertThat(found).as("findings with id %s", id).hasSize(1);
        return found.getFirst();
    }

    /** Findings other than SBOM quality, which every run of the fixture SBOMs produces since Task 7. */
    private static List<Finding> withoutQuality(Report report) {
        return report.findings().stream().filter(f -> f.kind() != FindingKind.QUALITY).toList();
    }

    @Test
    void assessesSbomQuality() {
        stubFeeds();

        Report report = check.run(sbom, options(FailOnRule.EXPLOITED, false, false));

        // cyclonedx-1.6-minimal.json fills 9 of 42 required values (QualityAssessorTest.scoresTheMinimalFixture).
        assertThat(report.quality().score()).isEqualTo(21);
        assertThat(report.quality().euMinimumPass()).isTrue();
        assertThat(report.findings()).filteredOn(f -> f.kind() == FindingKind.QUALITY).extracting(Finding::id)
                // All four are low, so they sort by ID (ReportFindings.ORDER).
                .containsExactly("quality:component-creator", "quality:dependencies", "quality:filename",
                        "quality:sbom-creator");
        assertThat(report.nextActions()).doesNotContain(ReleaseCheck.EU_MINIMUM_ACTION);
    }

    @Test
    void anSbomWithoutFactsIsCheckedWithoutAQualitySection() {
        stubFeeds();
        Sbom withoutFacts = new Sbom(sbom.format(), sbom.specVersion(), sbom.sha256(), sbom.productName(),
                sbom.productVersion(), sbom.rootRef(), sbom.components(), sbom.dependencies(), sbom.tools(), null,
                sbom.productPurl());

        Report report = check.run(withoutFacts, new CheckOptions(Set.of(FailOnRule.EXPLOITED, FailOnRule.quality(100)),
                false, false, "bom.json", Caller.unknown()));

        // SbomLoader always fills facts; a library caller may build an Sbom without them. Quality is then not
        // assessed: no section, no quality finding, and quality:100 cannot trigger.
        assertThat(report.quality()).isNull();
        assertThat(report.findings()).noneMatch(f -> f.kind() == FindingKind.QUALITY);
        assertThat(report.result().triggeredBy()).containsExactly("exploited");
    }

    @Test
    void failOnQualityTriggersBelowTheMinimumScore() {
        stubFeeds();

        Report below = check.run(sbom, new CheckOptions(Set.of(FailOnRule.quality(22)), false, false, "bom.json",
                Caller.unknown()));
        Report atScore = check.run(sbom, new CheckOptions(Set.of(FailOnRule.quality(21)), false, false, "bom.json",
                Caller.unknown()));

        assertThat(below.result().triggeredBy()).containsExactly("quality:22");
        assertThat(below.result().exitCode()).isEqualTo(1);
        assertThat(atScore.result().triggeredBy()).isEmpty();
        assertThat(atScore.result().exitCode()).isZero();
    }

    @Test
    void aFailedQualityRuleAddsAStepToRaiseCompleteness() {
        stubFeeds();

        Report below = check.run(sbom, new CheckOptions(Set.of(FailOnRule.quality(80)), false, false, "bom.json",
                Caller.unknown()));
        Report atScore = check.run(sbom, new CheckOptions(Set.of(FailOnRule.quality(21)), false, false, "bom.json",
                Caller.unknown()));

        assertThat(below.result().triggeredBy()).containsExactly("quality:80");
        assertThat(below.nextActions()).containsExactly(
                "Upgrade org.apache.logging.log4j:log4j-core to 2.15.0 (CVE-2021-44228)",
                "Raise SBOM completeness to at least 80%: Component creator, Filename, Dependencies");
        assertThat(atScore.nextActions()).noneMatch(action -> action.startsWith("Raise SBOM completeness"));
        // Issue #9: the step is about each field the SBOM leaves short, and only about those.
        assertThat(below.findings()).filteredOn(f -> f.details().containsKey("field")).isNotEmpty()
                .allSatisfy(f -> assertThat(below.nextActionsAbout(f)).containsExactly(
                        "Raise SBOM completeness to at least 80%: Component creator, Filename, Dependencies"));
        assertThat(below.nextActionsAbout(only(below, "CVE-2021-44228")))
                .containsExactly("Upgrade org.apache.logging.log4j:log4j-core to 2.15.0 (CVE-2021-44228)");
    }

    @Test
    void aFailedEuLegalMinimumNeedsOnlyItsOwnStep() {
        Sbom noProduct = new SbomLoader().load("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "components": [{"bom-ref": "lib", "name": "lib", "version": "1.0.0"}]}
                """.getBytes(StandardCharsets.UTF_8), "bom.json");

        // The score is below 100 as well, but regenerating the SBOM is the one step to take.
        Report report = check.run(noProduct, new CheckOptions(Set.of(FailOnRule.quality(100)), false, true,
                "bom.json", Caller.unknown()));

        assertThat(report.quality().score()).isLessThan(100);
        assertThat(report.result().triggeredBy()).containsExactly("quality:100");
        assertThat(report.nextActions()).containsExactly(ReleaseCheck.EU_MINIMUM_ACTION);
        assertThat(report.nextActionsAbout(only(report, "quality:eu-minimum")))
                .containsExactly(ReleaseCheck.EU_MINIMUM_ACTION);
        assertThat(report.findings()).filteredOn(f -> f.details().containsKey("field"))
                .allSatisfy(f -> assertThat(report.nextActionsAbout(f)).isEmpty());
    }

    @Test
    void anSbomThatDoesNotNameItsProductFailsTheEuLegalMinimum() {
        Sbom noProduct = new SbomLoader().load("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "components": [{"bom-ref": "lib", "name": "lib", "version": "1.0.0"}]}
                """.getBytes(StandardCharsets.UTF_8), "bom.json");

        // Offline with an empty cache the run is incomplete, but a triggered rule still decides the exit code.
        Report report = check.run(noProduct, new CheckOptions(Set.of(FailOnRule.quality(0)), false, true,
                "bom.json", Caller.unknown()));

        assertThat(report.quality().euMinimumPass()).isFalse();
        assertThat(report.result().triggeredBy()).containsExactly("quality:0");
        assertThat(report.result().exitCode()).isEqualTo(1);
        assertThat(report.findings()).extracting(Finding::id).contains("quality:eu-minimum");
        assertThat(report.nextActions()).containsExactly(ReleaseCheck.EU_MINIMUM_ACTION);
    }

    private static CheckOptions withConfig(WitnyxConfig config) {
        return new CheckOptions(FailOnRule.defaults(), false, false, "bom.json", Caller.unknown(),
                CheckOptions.DEFAULT_TIMEOUT, null, null, config);
    }

    @Test
    void theConfigCanRenameTheProduct() {
        stubFeeds();

        Report report = check.run(sbom, withConfig(
                new WitnyxConfig(null, new ProductOverride("shop-backend", null), null, List.of())));

        assertThat(report.product().name()).isEqualTo("shop-backend");
        assertThat(report.product().version()).isEqualTo("2.4.1");
    }

    @Test
    void withoutAnOverrideTheSbomNamesTheProduct() {
        stubFeeds();

        Report report = check.run(sbom, withConfig(WitnyxConfig.EMPTY));

        assertThat(report.product().name()).isEqualTo("my-app");
        assertThat(report.product().version()).isEqualTo("2.4.1");
    }

    private static NotAffectedEntry log4Shell(String id, String approvedBy, String approvedOn, String expires) {
        return new NotAffectedEntry(id, Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core"),
                "vulnerable_code_not_in_execute_path", "We never log user-controlled input.", "claude-code (agent)",
                approvedBy, approvedOn == null ? null : LocalDate.parse(approvedOn), LocalDate.parse(expires));
    }

    private static WitnyxConfig notAffected(NotAffectedEntry entry) {
        return new WitnyxConfig(null, null, null, List.of(entry));
    }

    @Test
    void anApprovedAssessmentStopsTheBuildFailing() {
        stubFeeds();

        Report report = check.run(sbom, withConfig(notAffected(
                log4Shell("CVE-2021-44228", "Jane Doe <jane@example.com>", "2026-11-01", "2027-05-01"))));

        assertThat(report.result().exitCode()).isZero();
        assertThat(report.result().triggeredBy()).isEmpty();
        assertThat(report.summary().exploited()).isZero();
        assertThat(report.summary().notAffected()).isEqualTo(1);
        assertThat(report.summary().pendingReview()).isZero();
        assertThat(report.regulatoryNote()).isNull();
        assertThat(report.nextActions()).noneMatch(action -> action.contains("CVE-2021-44228"));
        assertThat(report.findings()).filteredOn(f -> f.kind() == FindingKind.EXPLOITED).singleElement()
                .satisfies(f -> {
                    assertThat(f.status()).isEqualTo(FindingStatus.NOT_AFFECTED);
                    assertThat(f.details()).containsKey("assessment");
                });
    }

    @Test
    void takesDistroAndEpochFromBesideThePackageUrlButNeitherSendsNorMatchesOnThem() {
        Sbom image = new SbomLoader().load("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"name": "image", "version": "1"}},
                 "components": [
                   {"type": "library", "name": "openssl", "version": "3.0.11-1~deb12u2",
                    "purl": "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12"},
                   {"type": "library", "name": "openssl", "version": "1:1.1.1k-9.el8_7",
                    "purl": "pkg:rpm/redhat/openssl@1.1.1k-9.el8_7?arch=x86_64&epoch=1&distro=rhel-8.7"},
                   {"type": "library", "name": "openssl", "version": "3.0.11-1~deb12u1",
                    "purl": "pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=amd64&distro=debian-12"}]}
                """.getBytes(StandardCharsets.UTF_8), "bom.json");
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{\"vulns\":[{\"id\":\"DEBIAN-CVE-2023-5363\"}]},"
                + "{\"vulns\":[{\"id\":\"RHSA-2023:1405\"}]},{\"vulns\":[{\"id\":\"DEBIAN-CVE-2023-5363\"}]}]}");
        server.on("GET", "/v1/vulns/DEBIAN-CVE-2023-5363", 200, TestResources.text("/osv/DEBIAN-CVE-2023-5363.json"));
        server.on("GET", "/v1/vulns/RHSA-2023:1405", 200, TestResources.text("/osv/RHSA-2023_1405.json"));
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));
        // A person's assessment names the package URL with other qualifiers; it still matches.
        NotAffectedEntry assessed = new NotAffectedEntry("DEBIAN-CVE-2023-5363",
                Purl.parse("pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=arm64&distro=bookworm"),
                "vulnerable_code_not_present", null, "claude-code (agent)", null, null, LocalDate.parse("2027-05-01"));

        Report report = check.run(image, withConfig(notAffected(assessed)));

        // Debian 12 and RHEL 8 fixed the first two already; the third gets Debian 12's fix, not Debian 13's 3.0.12-1.
        // The record names its CVE upstream, so the finding shows the CVE, and the assessment of the Debian ID
        // matches it as an alias.
        assertThat(withoutQuality(report)).singleElement().satisfies(f -> {
            assertThat(f.id()).isEqualTo("CVE-2023-5363");
            assertThat(f.details()).containsEntry("aliases", List.of("DEBIAN-CVE-2023-5363"));
            assertThat(f.component().purl()).isEqualTo("pkg:deb/debian/openssl@3.0.11-1~deb12u1");
            assertThat(f.fix().to()).isEqualTo("3.0.11-1~deb12u2");
            assertThat(f.status()).isEqualTo(FindingStatus.PENDING_REVIEW);
        });
        assertThat(report.result().complete()).isTrue();
        assertThat(server.requests()).filteredOn(r -> r.path().equals("/v1/querybatch")).singleElement()
                .extracting(StubHttpServer.Recorded::body).asString()
                .contains("\"pkg:deb/debian/openssl@3.0.11-1~deb12u2\"", "\"pkg:rpm/redhat/openssl@1.1.1k-9.el8_7\"")
                .doesNotContain("distro", "epoch", "arch");
    }

    @Test
    void anAssessmentWithoutApprovalStillFailsTheBuild() {
        stubFeeds();

        Report report = check.run(sbom, withConfig(notAffected(log4Shell("CVE-2021-44228", null, null, "2027-05-01"))));

        assertThat(report.result().exitCode()).isEqualTo(1);
        assertThat(report.summary().exploited()).isEqualTo(1);
        assertThat(report.summary().pendingReview()).isEqualTo(1);
        assertThat(report.regulatoryNote()).isNotNull();
    }

    @Test
    void anExpiredAssessmentNoLongerCounts() {
        stubFeeds();

        Report report = check.run(sbom, withConfig(notAffected(
                log4Shell("CVE-2021-44228", "Jane Doe <jane@example.com>", "2025-12-01", "2026-11-13"))));

        assertThat(report.result().exitCode()).isEqualTo(1);
        assertThat(report.findings()).filteredOn(f -> f.kind() == FindingKind.EXPLOITED).singleElement()
                .satisfies(f -> {
                    assertThat(f.status()).isEqualTo(FindingStatus.ACTIVE);
                    assertThat(f.details()).containsEntry("assessmentExpired", "2026-11-13");
                });
    }

    @Test
    void anAssessmentCanNameTheAdvisoryInsteadOfTheCve() {
        stubFeeds();

        Report report = check.run(sbom, withConfig(notAffected(
                log4Shell("GHSA-jfh8-c2jp-5v3q", "Jane Doe <jane@example.com>", "2026-11-01", "2027-05-01"))));

        assertThat(report.result().exitCode()).isZero();
    }

    @Test
    void anAssessmentCanNameARecordFoldedIntoTheExploitedFinding() {
        // Two OSV records name Log4Shell for log4j-core. The finding keeps the first; the other is folded into it,
        // and its ID still matches an assessment (Plan 3B ruling 13).
        server.on("POST", "/v1/querybatch", 200,
                "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"},{\"id\":\"PYSEC-2021-0001\"}]},{}]}");
        server.on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        server.on("GET", "/v1/vulns/PYSEC-2021-0001", 200,
                "{\"id\": \"PYSEC-2021-0001\", \"aliases\": [\"CVE-2021-44228\"], \"affected\": []}");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        Report report = check.run(sbom, withConfig(notAffected(
                log4Shell("PYSEC-2021-0001", "Jane Doe <jane@example.com>", "2026-11-01", "2027-05-01"))));

        assertThat(report.findings()).filteredOn(f -> f.kind() == FindingKind.EXPLOITED).singleElement()
                .satisfies(f -> {
                    assertThat(f.details()).containsEntry("osvId", "GHSA-jfh8-c2jp-5v3q");
                    assertThat(f.status()).isEqualTo(FindingStatus.NOT_AFFECTED);
                });
        assertThat(report.result().exitCode()).isZero();
    }

    private static final String VALID_SECURITY_TXT =
            "Contact: mailto:security@example.com\nExpires: 2027-05-20T00:00:00Z\n";

    private ReleaseCheck checkWithSecurityTxt() {
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        return new ReleaseCheck(new OsvClient(http, server.baseUri()),
                new KevClient(http, server.baseUri().resolve("/kev.json"), new FileCache(cacheDir), clock),
                null, null, new SecurityTxtClient(http), clock);
    }

    /** As {@link #checkWithSecurityTxt()}, with the address check's DNS answer and proxy settings given. */
    private ReleaseCheck checkWithSecurityTxt(HostResolver dns, ProxySelector proxies) {
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        return new ReleaseCheck(new OsvClient(http, server.baseUri()),
                new KevClient(http, server.baseUri().resolve("/kev.json"), new FileCache(cacheDir), clock),
                null, null, new SecurityTxtClient(http), new PublicUrlCheck(dns, proxies), clock);
    }

    /** DNS that answers a public address for every host, as it would for a real public security.txt host. */
    private static final HostResolver PUBLIC_DNS = host -> List.of(InetAddress.ofLiteral("93.184.216.34"));
    private static final ProxySelector A_PROXY =
            ProxySelector.of(InetSocketAddress.createUnresolved("proxy.example", 3128));

    private static CheckOptions inRepo(Path repo, URI securityTxtUrl, WitnyxConfig config) {
        return new CheckOptions(FailOnRule.defaults(), false, false, "bom.json", Caller.unknown(),
                CheckOptions.DEFAULT_TIMEOUT, repo, securityTxtUrl, config);
    }

    @Test
    void reportsMissingDisclosureFiles(@TempDir Path repo) {
        stubFeeds();

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, null));

        assertThat(report.disclosure())
                .isEqualTo(new DisclosureResult("missing", null, "missing", ".well-known/security.txt", null));
        assertThat(report.findings()).filteredOn(f -> f.kind() == FindingKind.DISCLOSURE)
                .extracting(Finding::id).containsExactly("disclosure:security-md", "disclosure:security-txt");
        assertThat(report.result().complete()).isTrue();
        assertThat(report.result().exitCode()).isEqualTo(1); // Log4Shell; disclosure never fails the build
        assertThat(report.nextActions()).contains(
                "Add SECURITY.md with a security contact (email address or URL); witnyx init creates a template",
                "Publish .well-known/security.txt with Contact and Expires (RFC 9116)");
        assertThat(report.nextActionsAbout(only(report, "disclosure:security-md"))).containsExactly(
                "Add SECURITY.md with a security contact (email address or URL); witnyx init creates a template");
        assertThat(report.nextActionsAbout(only(report, "disclosure:security-txt")))
                .containsExactly("Publish .well-known/security.txt with Contact and Expires (RFC 9116)");
        assertThat(report.dataSources()).extracting(DataSourceStatus::name).doesNotContain("security-txt");
    }

    @Test
    void namesTheManifestThatDeclaresAnExploitedComponent(@TempDir Path repo) throws IOException {
        stubFeeds();
        Files.writeString(repo.resolve("pom.xml"), "<project><modules><module>app</module></modules></project>");
        Files.createDirectories(repo.resolve("app"));
        Files.writeString(repo.resolve("app/pom.xml"), "<dependency><artifactId>log4j-core</artifactId></dependency>");

        Report report = check.run(sbom, inRepo(repo, null, null));

        assertThat(report.findings()).filteredOn(f -> f.kind() == FindingKind.EXPLOITED).singleElement()
                .satisfies(f -> {
                    assertThat(f.fix().to()).isEqualTo("2.15.0");
                    assertThat(f.fix().files()).containsExactly("app/pom.xml");
                });
        // Issue #8: the report names the folder that fix.files are relative to, as given.
        assertThat(report.repoDir()).isEqualTo(repo.toString());
        assertThat(report.nextActions())
                .contains("Upgrade org.apache.logging.log4j:log4j-core to 2.15.0 in app/pom.xml (CVE-2021-44228)");
    }

    @Test
    void namesTheManifestOfEveryVulnerabilityTheReportKeepsAndOfTheExploitedActions(@TempDir Path repo)
            throws IOException {
        // Log4j-core has the exploited flaw and six more, each with a fix; the report keeps five of the six.
        StringBuilder batch = new StringBuilder("{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\"}");
        for (int i = 1; i <= 6; i++) {
            String id = "GHSA-test-020" + i;
            batch.append(",{\"id\":\"").append(id).append("\"}");
            server.on("GET", "/v1/vulns/" + id, 200, """
                    {"id": "%s", "aliases": ["CVE-2099-020%d"], "database_specific": {"severity": "HIGH"},
                     "affected": [{"package": {"ecosystem": "Maven",
                       "name": "org.apache.logging.log4j:log4j-core",
                       "purl": "pkg:maven/org.apache.logging.log4j/log4j-core"},
                       "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.15.0"}]}]}]}
                    """.formatted(id, i));
        }
        server.on("POST", "/v1/querybatch", 200, batch.append("]},{}]}").toString());
        server.on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));
        Files.createDirectories(repo.resolve("app"));
        Files.writeString(repo.resolve("app/pom.xml"), "<dependency><artifactId>log4j-core</artifactId></dependency>");

        Report report = check.run(sbom, inRepo(repo, null, null));

        assertThat(report.findings()).filteredOn(f -> f.kind() == FindingKind.VULNERABILITY).hasSize(5)
                .allSatisfy(f -> assertThat(f.fix().files()).containsExactly("app/pom.xml"));
        assertThat(report.findings()).filteredOn(f -> f.kind() == FindingKind.EXPLOITED).singleElement()
                .satisfies(f -> assertThat(f.fix().files()).containsExactly("app/pom.xml"));
        assertThat(report.nextActions())
                .contains("Upgrade org.apache.logging.log4j:log4j-core to 2.15.0 in app/pom.xml (CVE-2021-44228)");
    }

    @Test
    void namesTheManifestOfAnEndOfLifeUpgradeToo(@TempDir Path repo) throws IOException {
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{}]}");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));
        server.on("GET", "/eol.json", 200, TestResources.text("/eol/products-full-sample.json"));
        Files.writeString(repo.resolve("pom.xml"), "<dependency><artifactId>spring-core</artifactId></dependency>");

        Report report = withEndOfLife().run(eolSbom(), inRepo(repo, null, null));

        // Every upgrade fix carries the files, not only the exploited ones (Plan 3A ruling 10).
        assertThat(report.findings()).filteredOn(f -> f.kind() == FindingKind.EOL).singleElement()
                .satisfies(f -> {
                    assertThat(f.fix().action()).isEqualTo("upgrade");
                    assertThat(f.fix().to()).isEqualTo("7.0.10");
                    assertThat(f.fix().files()).containsExactly("pom.xml");
                });
    }

    @Test
    void namesNoManifestWithoutARepository() {
        stubFeeds();

        Report report = check.run(sbom, options(FailOnRule.EXPLOITED, false, false));

        assertThat(report.findings()).filteredOn(f -> f.fix() != null)
                .allSatisfy(f -> assertThat(f.fix().files()).isEmpty());
        assertThat(report.nextActions())
                .contains("Upgrade org.apache.logging.log4j:log4j-core to 2.15.0 (CVE-2021-44228)");
    }

    @Test
    void findsSecurityMdInDotGithubWhateverTheCase(@TempDir Path repo) throws IOException {
        stubFeeds();
        Files.createDirectories(repo.resolve(".github"));
        Files.writeString(repo.resolve(".github/security.md"), "Email security@example.com\n");

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, null));

        assertThat(report.disclosure().securityMd()).isEqualTo("found");
        assertThat(report.disclosure().securityMdPath()).isEqualTo(".github/security.md");
    }

    @Test
    void aContactInAnyOfTheThreePlacesIsEnough(@TempDir Path repo) throws IOException {
        stubFeeds();
        Files.createDirectories(repo.resolve("docs"));
        Files.writeString(repo.resolve("docs/SECURITY.md"), "https://example.com/security\n");
        Files.writeString(repo.resolve("SECURITY.md"), "Ask on our forum.\n");

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, null));

        // Spec §7.4 lists the root, .github/ and docs/ as alternatives: the file with a contact is the one reported.
        assertThat(report.disclosure().securityMd()).isEqualTo("found");
        assertThat(report.disclosure().securityMdPath()).isEqualTo("docs/SECURITY.md");
        assertThat(report.findings()).noneMatch(f -> f.id().equals("disclosure:security-md"));
    }

    @Test
    void withoutAContactTheFirstFileInGithubsOrderIsNamed(@TempDir Path repo) throws IOException {
        stubFeeds();
        Files.createDirectories(repo.resolve(".github"));
        Files.createDirectories(repo.resolve("docs"));
        Files.writeString(repo.resolve("docs/SECURITY.md"), "Ask anyone.\n");
        Files.writeString(repo.resolve("SECURITY.md"), "Ask in the chat.\n");
        Files.writeString(repo.resolve(".github/SECURITY.md"), "Ask on our forum.\n");

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, null));

        // GitHub's order: .github/, then the root, then docs/.
        assertThat(report.disclosure().securityMd()).isEqualTo("no-contact");
        assertThat(report.disclosure().securityMdPath()).isEqualTo(".github/SECURITY.md");
        assertThat(report.nextActions())
                .contains("Add a security contact (email address or URL) to .github/SECURITY.md");
    }

    @Test
    void readsSecurityTxtFromTheRepository(@TempDir Path repo) throws IOException {
        stubFeeds();
        Files.createDirectories(repo.resolve(".well-known"));
        Files.writeString(repo.resolve(".well-known/security.txt"), VALID_SECURITY_TXT);

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, null));

        assertThat(report.disclosure().securityTxt()).isEqualTo("valid");
        assertThat(report.disclosure().securityTxtExpires()).isEqualTo("2027-05-20T00:00:00Z");
        assertThat(report.findings()).noneMatch(f -> f.id().equals("disclosure:security-txt"));
    }

    @Test
    void aSecurityTxtExpiresWithAnOffsetStillGivesAReportThatMatchesTheSchema(@TempDir Path repo) throws IOException {
        stubFeeds();
        Files.createDirectories(repo.resolve(".well-known"));
        Files.writeString(repo.resolve(".well-known/security.txt"),
                "Contact: mailto:security@example.com\nExpires: 9999-12-31T23:59:59-01:00\n");

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, null));

        assertThat(report.disclosure().securityTxt()).isEqualTo("invalid");
        com.witnyx.core.testing.SchemaAssert.assertValid(
                com.witnyx.core.report.Schemas.resource("report"),
                new com.witnyx.core.report.JsonReportWriter().write(report));
    }

    @Test
    void aUrlReplacesTheRepositoryFile(@TempDir Path repo) throws IOException {
        stubFeeds();
        Files.createDirectories(repo.resolve(".well-known"));
        Files.writeString(repo.resolve(".well-known/security.txt"), "not a security.txt\n");
        server.on("GET", "/.well-known/security.txt", 200, VALID_SECURITY_TXT);
        URI url = server.baseUri().resolve("/.well-known/security.txt");

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, url, null));

        assertThat(report.disclosure().securityTxt()).isEqualTo("valid");
        assertThat(report.disclosure().securityTxtSource()).isEqualTo(url.toString());
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-txt", "ok", null, null));
    }

    private static final String CONFIG_URL_NOT_FETCHED = TestFindings.configUrlNotFetched(".witnyx.yml");

    private static WitnyxConfig configWithUrl(URI url) {
        return new WitnyxConfig(null, null, url, List.of());
    }

    @Test
    void aConfigUrlToThisMachineIsNotFetched(@TempDir Path repo) {
        stubFeeds();
        server.on("GET", "/.well-known/security.txt", 200, VALID_SECURITY_TXT);
        URI url = server.baseUri().resolve("/.well-known/security.txt");

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, configWithUrl(url)));

        // .witnyx.yml is repository content (a pull request can change it): no request to a local address.
        assertThat(server.requests()).noneMatch(r -> r.path().equals("/.well-known/security.txt"));
        assertThat(report.disclosure().securityTxt()).isEqualTo("not-checked");
        assertThat(report.disclosure().securityTxtSource()).isEqualTo(url.toString());
        assertThat(report.findings()).noneMatch(f -> f.id().equals("disclosure:security-txt"));
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-txt", "skipped", null,
                CONFIG_URL_NOT_FETCHED));
        assertThat(report.result().complete()).isTrue();
    }

    @Test
    void theNotFetchedNoteNamesTheConfigFileTheUrlCameFrom(@TempDir Path repo) {
        stubFeeds();
        URI url = server.baseUri().resolve("/.well-known/security.txt");
        WitnyxConfig config = new WitnyxConfig(null, null, url, List.of(), "ci/witnyx.yml");

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, config));

        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-txt", "skipped", null,
                TestFindings.configUrlNotFetched("ci/witnyx.yml")));
    }

    @Test
    void anUnreadableSecurityMdIsReportedAsSuchNotAsMissing(@TempDir Path repo) throws IOException {
        stubFeeds();
        Path md = Files.writeString(repo.resolve("SECURITY.md"), "Email security@example.com\n");
        try {
            Files.setPosixFilePermissions(md, Set.of());
        } catch (UnsupportedOperationException e) {
            Assumptions.abort("POSIX file permissions are not supported here");
        }
        Assumptions.assumeFalse(Files.isReadable(md), "this user can read any file (root)");

        // The file is still the repository's own, so a SECURITY.md URL does not stand in for it.
        Report report = checkWithSecurityTxt().run(sbom,
                withSecurityMdUrl(repo, server.baseUri().resolve("/witnyx/.github/HEAD/SECURITY.md"), false));

        assertThat(server.requests()).noneMatch(r -> r.path().endsWith("/SECURITY.md"));
        assertThat(report.disclosure().securityMd()).isEqualTo("unreadable");
        assertThat(report.disclosure().securityMdPath()).isEqualTo("SECURITY.md");
        assertThat(report.findings()).noneMatch(f -> f.id().equals("disclosure:security-md"));
        assertThat(report.nextActions()).noneMatch(a -> a.contains("SECURITY.md"));
    }

    @Test
    void aReadableSecurityMdElsewhereWinsOverAnUnreadableOne(@TempDir Path repo) throws IOException {
        stubFeeds();
        Files.createDirectories(repo.resolve(".github"));
        Path unreadable = Files.writeString(repo.resolve(".github/SECURITY.md"), "Email security@example.com\n");
        Files.writeString(repo.resolve("SECURITY.md"), "Email security@example.com\n");
        try {
            Files.setPosixFilePermissions(unreadable, Set.of());
        } catch (UnsupportedOperationException e) {
            Assumptions.abort("POSIX file permissions are not supported here");
        }
        Assumptions.assumeFalse(Files.isReadable(unreadable), "this user can read any file (root)");

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, null));

        assertThat(report.disclosure().securityMd()).isEqualTo("found");
        assertThat(report.disclosure().securityMdPath()).isEqualTo("SECURITY.md");
    }

    @Test
    void aConfigUrlToAPrivateOrLocalAddressIsNotFetched(@TempDir Path repo) {
        stubFeeds();
        for (String host : new String[] {"localhost", "127.0.0.1", "0.0.0.0", "10.1.2.3", "172.16.0.1",
                "192.168.1.1", "169.254.169.254", "100.64.0.1", "224.0.0.1", "[::1]", "[fd12::1]", "[fe80::1]",
                "[::ffff:10.0.0.1]"}) {
            URI url = URI.create("https://" + host + "/.well-known/security.txt");

            Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, configWithUrl(url)));

            assertThat(report.disclosure().securityTxt()).as(host).isEqualTo("not-checked");
            assertThat(report.dataSources()).as(host).contains(DataSourceStatus.optional("security-txt", "skipped", null,
                    CONFIG_URL_NOT_FETCHED));
        }
    }

    @Test
    void theFlagIsOperatorInputAndIsFetchedOnThisMachine(@TempDir Path repo) {
        stubFeeds();
        server.on("GET", "/.well-known/security.txt", 200, VALID_SECURITY_TXT);
        URI url = server.baseUri().resolve("/.well-known/security.txt");

        Report report = checkWithSecurityTxt().run(sbom,
                inRepo(repo, url, configWithUrl(URI.create("https://10.0.0.1/.well-known/security.txt"))));

        assertThat(report.disclosure().securityTxt()).isEqualTo("valid");
        assertThat(report.disclosure().securityTxtSource()).isEqualTo(url.toString());
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-txt", "ok", null, null));
    }

    @Test
    void aConfigUrlWhoseHostIsPublicIsFetched(@TempDir Path repo) {
        stubFeeds();
        server.on("GET", "/.well-known/security.txt", 200, VALID_SECURITY_TXT);
        URI url = server.baseUri().resolve("/.well-known/security.txt");

        // DNS says the host is public, so the strict check lets the URL through; the request then reaches the stub.
        Report report = checkWithSecurityTxt(PUBLIC_DNS, HttpClient.Builder.NO_PROXY)
                .run(sbom, inRepo(repo, null, configWithUrl(url)));

        assertThat(server.requests()).filteredOn(r -> r.path().equals("/.well-known/security.txt")).hasSize(1);
        assertThat(report.disclosure().securityTxt()).isEqualTo("valid");
        assertThat(report.disclosure().securityTxtSource()).isEqualTo(url.toString());
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-txt", "ok", null, null));
    }

    @Test
    void aConfigUrlWithOnePrivateAddressIsNotFetched(@TempDir Path repo) {
        stubFeeds();
        server.on("GET", "/.well-known/security.txt", 200, VALID_SECURITY_TXT);
        URI url = server.baseUri().resolve("/.well-known/security.txt");
        HostResolver mixed = host -> List.of(InetAddress.ofLiteral("93.184.216.34"), InetAddress.ofLiteral("10.0.0.1"));

        Report report = checkWithSecurityTxt(mixed, HttpClient.Builder.NO_PROXY)
                .run(sbom, inRepo(repo, null, configWithUrl(url)));

        assertThat(server.requests()).noneMatch(r -> r.path().equals("/.well-known/security.txt"));
        assertThat(report.disclosure().securityTxt()).isEqualTo("not-checked");
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-txt", "skipped", null,
                CONFIG_URL_NOT_FETCHED));
    }

    @Test
    void aConfigUrlWhoseHostCannotBeResolvedIsANote(@TempDir Path repo) {
        stubFeeds();
        URI url = URI.create("https://security.example/.well-known/security.txt");
        HostResolver failing = host -> {
            throw new UnknownHostException(host);
        };

        Report report = checkWithSecurityTxt(failing, HttpClient.Builder.NO_PROXY)
                .run(sbom, inRepo(repo, null, configWithUrl(url)));

        assertThat(report.disclosure().securityTxt()).isEqualTo("unreachable");
        assertThat(report.findings()).noneMatch(f -> f.id().equals("disclosure:security-txt"));
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-txt", "error", null,
                "Could not resolve security.example; security.txt not checked"));
        assertThat(report.result().complete()).isTrue();
    }

    @Test
    void aConfigUrlBehindAProxyIsNotFetched(@TempDir Path repo) {
        stubFeeds();
        server.on("GET", "/.well-known/security.txt", 200, VALID_SECURITY_TXT);
        URI url = server.baseUri().resolve("/.well-known/security.txt");

        Report report = checkWithSecurityTxt(PUBLIC_DNS, A_PROXY).run(sbom, inRepo(repo, null, configWithUrl(url)));

        assertThat(server.requests()).noneMatch(r -> r.path().equals("/.well-known/security.txt"));
        assertThat(report.disclosure().securityTxt()).isEqualTo("not-checked");
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-txt", "skipped", null,
                "security.txt URL from .witnyx.yml would go through a proxy, which resolves the host itself, "
                        + "so its address cannot be checked; not fetched"));
    }

    @Test
    void theFlagIsFetchedBehindAProxyToo(@TempDir Path repo) {
        stubFeeds();
        server.on("GET", "/.well-known/security.txt", 200, VALID_SECURITY_TXT);
        URI url = server.baseUri().resolve("/.well-known/security.txt");

        // The proxy rule is for the config file only; the flag is the operator's own input (ruling 8).
        Report report = checkWithSecurityTxt(PUBLIC_DNS, A_PROXY).run(sbom, inRepo(repo, url, null));

        assertThat(report.disclosure().securityTxt()).isEqualTo("valid");
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-txt", "ok", null, null));
    }

    @Test
    void neverFollowsARedirectFromTheSecurityTxtUrl(@TempDir Path repo) {
        stubFeeds();
        server.on("GET", "/.well-known/security.txt", 302, "",
                Map.of("Location", server.baseUri().resolve("/moved/security.txt").toString()));
        server.on("GET", "/moved/security.txt", 200, VALID_SECURITY_TXT);
        URI url = server.baseUri().resolve("/.well-known/security.txt");

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, url, null));

        assertThat(server.requests()).noneMatch(r -> r.path().equals("/moved/security.txt"));
        assertThat(report.disclosure().securityTxt()).isEqualTo("unreachable");
        assertThat(report.findings()).noneMatch(f -> f.id().equals("disclosure:security-txt"));
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-txt", "error", null,
                "redirect not followed (HTTP 302); security.txt not checked"));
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
    void aSecurityMdLinkingOutsideTheRepositoryCountsAsMissing(@TempDir Path repo, @TempDir Path outside)
            throws IOException {
        stubFeeds();
        Files.writeString(outside.resolve("SECURITY.md"), "Email security@example.com\n");
        link(repo.resolve("SECURITY.md"), outside.resolve("SECURITY.md"));
        link(repo.resolve(".github"), outside);

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, null));

        // A pull request can commit a link; the check reads only files inside the repository.
        assertThat(report.disclosure().securityMd()).isEqualTo("missing");
        assertThat(report.disclosure().securityMdPath()).isNull();
    }

    @Test
    void aWellKnownFolderLinkingOutsideTheRepositoryCountsAsMissing(@TempDir Path repo, @TempDir Path outside)
            throws IOException {
        stubFeeds();
        Files.writeString(outside.resolve("security.txt"), VALID_SECURITY_TXT);
        link(repo.resolve(".well-known"), outside);

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, null));

        assertThat(report.disclosure().securityTxt()).isEqualTo("missing");
        assertThat(report.disclosure().securityTxtExpires()).isNull();
    }

    @Test
    void aLinkInsideTheRepositoryStillCounts(@TempDir Path repo) throws IOException {
        stubFeeds();
        Files.writeString(repo.resolve("SECURITY.md"), "Email security@example.com\n");
        Files.createDirectories(repo.resolve(".github"));
        link(repo.resolve(".github/SECURITY.md"), Path.of("..", "SECURITY.md"));

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, null));

        assertThat(report.disclosure().securityMd()).isEqualTo("found");
        assertThat(report.disclosure().securityMdPath()).isEqualTo(".github/SECURITY.md");
    }

    @Test
    void anUnreadableFolderHasNoSecurityMd(@TempDir Path repo) throws IOException {
        Assumptions.assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
                "needs POSIX permissions");
        stubFeeds();
        Path docs = Files.createDirectories(repo.resolve("docs"));
        Files.writeString(docs.resolve("SECURITY.md"), "Email security@example.com\n");
        Files.writeString(repo.resolve("SECURITY.md"), "Ask on our forum.\n");
        Set<PosixFilePermission> before = Files.getPosixFilePermissions(docs);
        Files.setPosixFilePermissions(docs, Set.of());
        try {
            Assumptions.assumeFalse(Files.isReadable(docs), "permissions are not enforced for this user");

            Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, null, null));

            assertThat(report.disclosure().securityMd()).isEqualTo("no-contact");
            assertThat(report.disclosure().securityMdPath()).isEqualTo("SECURITY.md");
        } finally {
            Files.setPosixFilePermissions(docs, before);
        }
    }

    @Test
    void anUnreachableUrlIsANoteNotAFinding(@TempDir Path repo) {
        stubFeeds();
        URI url = server.baseUri().resolve("/.well-known/security.txt"); // not stubbed: 404

        Report report = checkWithSecurityTxt().run(sbom, inRepo(repo, url, null));

        assertThat(report.disclosure().securityTxt()).isEqualTo("unreachable");
        assertThat(report.findings()).noneMatch(f -> f.id().equals("disclosure:security-txt"));
        assertThat(report.dataSources()).contains(
                DataSourceStatus.optional("security-txt", "error", null, "HTTP 404 from 127.0.0.1; security.txt not checked"));
        assertThat(report.result().complete()).isTrue();
    }

    @Test
    void offlineNeverFetchesTheSecurityTxtUrl(@TempDir Path repo) {
        stubFeeds();
        server.on("GET", "/.well-known/security.txt", 200, VALID_SECURITY_TXT);
        URI url = server.baseUri().resolve("/.well-known/security.txt");
        CheckOptions offline = new CheckOptions(FailOnRule.defaults(), false, true, "bom.json", Caller.unknown(),
                CheckOptions.DEFAULT_TIMEOUT, repo, url, null);

        Report report = checkWithSecurityTxt().run(sbom, offline);

        // Spec §9 ties --offline to air-gapped use: the URL is not fetched, and that is a note, not a finding.
        assertThat(server.requests()).noneMatch(r -> r.path().equals("/.well-known/security.txt"));
        assertThat(report.disclosure().securityTxt()).isEqualTo("not-checked");
        assertThat(report.disclosure().securityTxtSource()).isEqualTo(url.toString());
        assertThat(report.findings()).noneMatch(f -> f.id().equals("disclosure:security-txt"));
        assertThat(report.dataSources()).contains(
                DataSourceStatus.optional("security-txt", "skipped", null, "offline mode; security.txt not checked"));
    }

    @Test
    void withoutASecurityTxtClientTheUrlIsNotChecked(@TempDir Path repo) {
        stubFeeds();
        URI url = server.baseUri().resolve("/.well-known/security.txt");

        Report report = check.run(sbom, inRepo(repo, url, null)); // the 3-argument constructor: no client

        assertThat(server.requests()).noneMatch(r -> r.path().equals("/.well-known/security.txt"));
        assertThat(report.disclosure().securityTxt()).isEqualTo("not-checked");
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-txt", "skipped", null,
                "fetching a security.txt URL is not configured; security.txt not checked"));
    }

    @Test
    void withoutARepositoryTheDisclosureCheckDoesNotRun() {
        stubFeeds();

        Report report = checkWithSecurityTxt().run(sbom, inRepo(null, null, null));

        assertThat(report.disclosure()).isNull();
        assertThat(report.findings()).noneMatch(f -> f.kind() == FindingKind.DISCLOSURE);
    }

    @Test
    void refusesAPlainHttpUrlToAnotherHost(@TempDir Path repo) {
        stubFeeds();

        assertThatThrownBy(() -> checkWithSecurityTxt().run(sbom,
                inRepo(repo, URI.create("http://example.com/.well-known/security.txt"), null)))
                .isInstanceOfSatisfying(WitnyxException.class, e -> assertThat(e.code()).isEqualTo(ErrorCode.CONFIG));
        // Refused at the top of run(), before OSV, KEV or any other request.
        assertThat(server.requests()).isEmpty();
    }

    private static final String SECURITY_MD_PATH = "/witnyx/.github/HEAD/SECURITY.md";

    /** A check of the repository with the SECURITY.md URL that applies when it has none of its own. */
    private static CheckOptions withSecurityMdUrl(Path repo, URI securityMdUrl, boolean offline) {
        return new CheckOptions(FailOnRule.defaults(), false, offline, "bom.json", Caller.unknown(),
                CheckOptions.DEFAULT_TIMEOUT, repo, null, securityMdUrl, null);
    }

    @Test
    void theSecurityMdUrlStandsInWhenTheRepositoryHasNone(@TempDir Path repo) {
        stubFeeds();
        server.on("GET", SECURITY_MD_PATH, 200, "# Security policy\n\nEmail security@example.com\n");
        URI url = server.baseUri().resolve(SECURITY_MD_PATH);

        Report report = checkWithSecurityTxt().run(sbom, withSecurityMdUrl(repo, url, false));

        assertThat(report.disclosure().securityMd()).isEqualTo("found");
        assertThat(report.disclosure().securityMdPath()).isEqualTo(url.toString());
        assertThat(report.findings()).noneMatch(f -> f.id().equals("disclosure:security-md"));
        assertThat(report.nextActions()).noneMatch(a -> a.contains("SECURITY.md"));
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-md", "ok", null, null));
        com.witnyx.core.testing.SchemaAssert.assertValid(com.witnyx.core.report.Schemas.resource("report"),
                new com.witnyx.core.report.JsonReportWriter().write(report));
    }

    @Test
    void aSecurityMdUrlWithoutAContactIsAFindingThatNamesNoRepositoryFile(@TempDir Path repo) {
        stubFeeds();
        server.on("GET", SECURITY_MD_PATH, 200, "# Security policy\n\nAsk on our forum.\n");
        URI url = server.baseUri().resolve(SECURITY_MD_PATH);

        Report report = checkWithSecurityTxt().run(sbom, withSecurityMdUrl(repo, url, false));

        assertThat(report.disclosure().securityMd()).isEqualTo("no-contact");
        assertThat(report.disclosure().securityMdPath()).isEqualTo(url.toString());
        // A pull request cannot change that file, so the fix names none; SARIF then points at the SBOM.
        assertThat(report.findings()).filteredOn(f -> f.id().equals("disclosure:security-md")).singleElement()
                .satisfies(f -> assertThat(f.fix().files()).isEmpty());
        assertThat(report.nextActions()).contains("Add a security contact (email address or URL) to " + url);
    }

    @Test
    void aSecurityMdOfTheRepositoryWinsEvenWithoutAContactAndTheUrlIsNotFetched(@TempDir Path repo)
            throws IOException {
        stubFeeds();
        server.on("GET", SECURITY_MD_PATH, 200, "Email security@example.com\n");
        Files.createDirectories(repo.resolve("docs"));
        Files.writeString(repo.resolve("docs/security.md"), "Ask on our forum.\n");

        Report report = checkWithSecurityTxt().run(sbom,
                withSecurityMdUrl(repo, server.baseUri().resolve(SECURITY_MD_PATH), false));

        assertThat(server.requests()).noneMatch(r -> r.path().equals(SECURITY_MD_PATH));
        assertThat(report.disclosure().securityMd()).isEqualTo("no-contact");
        assertThat(report.disclosure().securityMdPath()).isEqualTo("docs/security.md");
        assertThat(report.dataSources()).extracting(DataSourceStatus::name).doesNotContain("security-md");
    }

    @Test
    void offlineTheSecurityMdUrlIsNotFetchedAndNoFindingIsMade(@TempDir Path repo) {
        stubFeeds();
        server.on("GET", SECURITY_MD_PATH, 200, "Email security@example.com\n");
        URI url = server.baseUri().resolve(SECURITY_MD_PATH);

        Report report = checkWithSecurityTxt().run(sbom, withSecurityMdUrl(repo, url, true));

        assertThat(server.requests()).noneMatch(r -> r.path().equals(SECURITY_MD_PATH));
        assertThat(report.disclosure().securityMd()).isEqualTo("unreadable");
        assertThat(report.disclosure().securityMdPath()).isEqualTo(url.toString());
        assertThat(report.findings()).noneMatch(f -> f.id().equals("disclosure:security-md"));
        assertThat(report.dataSources()).contains(
                DataSourceStatus.optional("security-md", "skipped", null, "offline mode; SECURITY.md not checked"));
    }

    @Test
    void aSecurityMdUrlThatCannotBeFetchedIsANoteNotAFinding(@TempDir Path repo) {
        stubFeeds();
        URI url = server.baseUri().resolve(SECURITY_MD_PATH); // not stubbed: 404

        Report report = checkWithSecurityTxt().run(sbom, withSecurityMdUrl(repo, url, false));

        assertThat(report.disclosure().securityMd()).isEqualTo("unreadable");
        assertThat(report.disclosure().securityMdPath()).isEqualTo(url.toString());
        assertThat(report.findings()).noneMatch(f -> f.id().equals("disclosure:security-md"));
        assertThat(report.result().complete()).isTrue();
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-md", "error", null,
                "HTTP 404 from 127.0.0.1; SECURITY.md not checked"));
    }

    @Test
    void withoutAClientTheSecurityMdUrlIsNotFetched(@TempDir Path repo) {
        stubFeeds();
        URI url = server.baseUri().resolve(SECURITY_MD_PATH);

        Report report = check.run(sbom, withSecurityMdUrl(repo, url, false)); // the 3-argument constructor: no client

        assertThat(server.requests()).noneMatch(r -> r.path().equals(SECURITY_MD_PATH));
        assertThat(report.disclosure().securityMd()).isEqualTo("unreadable");
        assertThat(report.dataSources()).contains(DataSourceStatus.optional("security-md", "skipped", null,
                "fetching a SECURITY.md URL is not configured; SECURITY.md not checked"));
    }

    @Test
    void refusesAPlainHttpSecurityMdUrlBeforeAnyRequest(@TempDir Path repo) {
        stubFeeds();

        assertThatThrownBy(() -> checkWithSecurityTxt().run(sbom,
                withSecurityMdUrl(repo, URI.create("http://example.com/SECURITY.md"), false)))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("SECURITY.md URL must use https: http://example.com/SECURITY.md");
                });
        assertThat(server.requests()).isEmpty();
    }

    /**
     * The report names the security.txt and SECURITY.md URLs as given, in every format and in an upload, so one with
     * user info, a query or a fragment is refused at the top of run(), whichever way it came: the flag, a config built
     * without the loader, or the SECURITY.md URL. The refusal shows none of it either.
     */
    @Test
    void aUrlThatCouldCarryATokenNeverReachesTheReport(@TempDir Path repo) {
        stubFeeds();
        URI withUserInfo = URI.create(server.baseUri().resolve(SECURITY_MD_PATH).toString()
                .replace("://", "://user:s3cr3t@"));
        URI withQuery = server.baseUri().resolve("/.well-known/security.txt?token=s3cr3t");
        URI withFragment = server.baseUri().resolve("/.well-known/security.txt#s3cr3t");
        Map<String, CheckOptions> runs = new LinkedHashMap<>();
        runs.put("SECURITY.md URL with user info", withSecurityMdUrl(repo, withUserInfo, false));
        runs.put("SECURITY.md URL with a query, offline", withSecurityMdUrl(repo, withQuery, true));
        runs.put("security.txt flag with a fragment", inRepo(repo, withFragment, null));
        runs.put("security.txt in a config with a query", inRepo(repo, null, configWithUrl(withQuery)));

        runs.forEach((name, options) -> assertThatThrownBy(() -> checkWithSecurityTxt().run(sbom, options))
                .as(name)
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).contains("must not contain a user name, password, query or fragment")
                            .doesNotContain("s3cr3t");
                }));
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void aFutureDatedApprovalDoesNotStopTheBuildFailing() {
        stubFeeds();

        Report report = check.run(sbom, withConfig(notAffected(
                log4Shell("CVE-2021-44228", "Jane Doe <jane@example.com>", "2030-01-01", "2030-12-31"))));

        assertThat(report.result().exitCode()).isEqualTo(1);
        assertThat(report.findings()).filteredOn(f -> f.kind() == FindingKind.EXPLOITED).singleElement()
                .satisfies(f -> {
                    assertThat(f.status()).isEqualTo(FindingStatus.PENDING_REVIEW);
                    assertThat(f.details()).containsEntry("assessmentProblem", "approvedOn 2030-01-01 is in the future");
                });
    }

    @Test
    void anAgentCallerGetsTheFourAgentNotes() {
        stubFeeds();
        Caller agent = Caller.agent("claude-code", "env:CLAUDECODE");

        Report report = check.run(sbom, new CheckOptions(Set.of(FailOnRule.EXPLOITED), false, false, "bom.json",
                agent));

        assertThat(report.caller()).isEqualTo(agent);
        assertThat(report.agentNotes()).isEqualTo(AgentNotes.STANDARD);
    }

    @Test
    void everyOtherCallerGetsNoAgentNotes() {
        stubFeeds();

        for (Caller caller : List.of(Caller.human(null), Caller.human("flag:--no-agent"),
                Caller.ci("github-actions", "env:GITHUB_ACTIONS"), Caller.ci(null, "env:CI"), Caller.unknown())) {
            Report report = check.run(sbom, new CheckOptions(Set.of(FailOnRule.EXPLOITED), false, false, "bom.json",
                    caller));

            assertThat(report.caller()).isEqualTo(caller);
            assertThat(report.agentNotes()).as("agent notes for %s", caller).isEmpty();
        }
    }

    @Test
    void failsOnAKnownMaliciousPackageAndSaysToRemoveIt() {
        // @angular/core stands in for a malicious package: OSV answers with an OpenSSF MAL- record for it.
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{},{\"vulns\":[{\"id\":\"MAL-2025-20690\"}]}]}");
        server.on("GET", "/v1/vulns/MAL-2025-20690", 200, """
                {"id": "MAL-2025-20690", "summary": "Malicious code in @angular/core (npm)",
                 "affected": [{"package": {"ecosystem": "npm", "name": "@angular/core"},
                               "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}
                """);
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        Report report = check.run(sbom, options(FailOnRule.EXPLOITED, false, false));

        assertThat(withoutQuality(report)).singleElement().satisfies(f -> {
            assertThat(f.id()).isEqualTo("MAL-2025-20690");
            assertThat(f.severity()).isEqualTo(Severity.CRITICAL);
            assertThat(f.details()).containsEntry("malicious", true);
        });
        assertThat(report.result().triggeredBy()).containsExactly("exploited");
        assertThat(report.result().exitCode()).isEqualTo(1);
        assertThat(report.summary().exploited()).isZero();
        assertThat(report.regulatoryNote()).isNull();
        assertThat(report.nextActions()).containsExactly(
                "Remove @angular/core 17.0.0, a known malicious package (MAL-2025-20690), and check the machines "
                        + "that installed it");
        assertThat(report.nextActionsAbout(only(report, "MAL-2025-20690"))).containsExactlyElementsOf(
                report.nextActions());
    }

    @Test
    void saysToReviewAnAssessmentThatExpiresWithinThirtyDays() {
        stubFeeds();

        Report report = check.run(sbom, withConfig(new WitnyxConfig(null, null, null, List.of(
                log4Shell("CVE-2021-44228", "Jane Doe <jane@example.com>", "2026-11-01", "2026-12-01")),
                "config/witnyx.yml")));

        assertThat(report.result().exitCode()).isZero();
        assertThat(report.nextActions()).contains("Review the not-affected assessment of CVE-2021-44228 for "
                + "org.apache.logging.log4j:log4j-core in config/witnyx.yml: it expires on 2026-12-01");
        assertThat(report.nextActionsAbout(only(report, "CVE-2021-44228"))).containsExactly("Review the not-affected "
                + "assessment of CVE-2021-44228 for org.apache.logging.log4j:log4j-core in config/witnyx.yml: it "
                + "expires on 2026-12-01");
    }

    @Test
    void anAssessmentWithMoreThanThirtyDaysLeftNeedsNoStep() {
        stubFeeds();

        Report report = check.run(sbom, withConfig(notAffected(
                log4Shell("CVE-2021-44228", "Jane Doe <jane@example.com>", "2026-11-01", "2027-05-01"))));

        assertThat(report.nextActions()).noneMatch(action -> action.startsWith("Review the not-affected"));
    }
}
