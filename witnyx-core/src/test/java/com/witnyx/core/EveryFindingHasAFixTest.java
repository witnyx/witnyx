package com.witnyx.core;

import com.witnyx.core.feeds.FileCache;
import com.witnyx.core.feeds.HttpTransport;
import com.witnyx.core.feeds.SecurityTxtClient;
import com.witnyx.core.feeds.eol.EolClient;
import com.witnyx.core.feeds.euvd.EuvdClient;
import com.witnyx.core.feeds.kev.KevClient;
import com.witnyx.core.feeds.osv.OsvClient;
import com.witnyx.core.policy.FailOnRule;
import com.witnyx.core.report.DataSourceStatus;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.JsonReportWriter;
import com.witnyx.core.report.Report;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.SbomLoader;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.StringJoiner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

/**
 * Spec §12.2 and Plan 3B ruling 9: every finding of a real run has a fix and a docs link. Each test SBOM runs
 * through every check against stub feeds. OSV gives log4j-core Log4Shell, which names a fixed version, and every
 * other component two flaws that name none, one of them on CISA's exploited list.
 */
class EveryFindingHasAFixTest {

    private static final Instant NOW = Instant.parse("2026-11-14T09:12:03Z");
    private static final String LOG4SHELL = "GHSA-jfh8-c2jp-5v3q";
    /** A flaw with no CVE and no fixed version. */
    private static final String UNFIXED = "OSV-2099-0001";
    /** A flaw with no fixed version whose CVE, Log4Shell's, is in the CISA KEV sample. */
    private static final String UNFIXED_EXPLOITED = "OSV-2099-0002";

    @TempDir
    Path dir;

    private StubHttpServer server;
    private Path repo;

    @BeforeEach
    void setUp() throws IOException {
        server = StubHttpServer.start();
        server.on("GET", "/v1/vulns/" + LOG4SHELL, 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        server.on("GET", "/v1/vulns/" + UNFIXED, 200, "{\"id\": \"" + UNFIXED + "\"}");
        server.on("GET", "/v1/vulns/" + UNFIXED_EXPLOITED, 200,
                "{\"id\": \"" + UNFIXED_EXPLOITED + "\", \"aliases\": [\"CVE-2021-44228\"]}");
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));
        server.on("GET", "/euvd.json", 200, TestResources.text("/euvd/kev-dump-sample.json"));
        server.on("GET", "/eol.json", 200, TestResources.text("/eol/products-full-sample.json"));
        // Root manifests that mention no package, so every Maven and npm component falls back to them.
        repo = Files.createDirectories(dir.resolve("repo"));
        Files.writeString(repo.resolve("pom.xml"), "<project/>");
        Files.writeString(repo.resolve("package.json"), "{\"name\": \"app\"}");
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    @ParameterizedTest
    @ValueSource(strings = {"bsi-complete-1.6.json", "bsi-complete-1.6.xml", "bsi-gaps-1.5.json",
            "cyclonedx-1.4-tools-array.json", "cyclonedx-1.4-tools.xml", "cyclonedx-1.6-minimal.json",
            "cyclonedx-1.6-minimal.xml", "cyclonedx-eol.json", "spdx-2.3-bsi.json", "spdx-2.3-github.json",
            "generators/syft-1.6.json", "generators/syft-1.6.xml", "generators/syft-2.3.spdx.json",
            "generators/cdxgen-1.6.json", "generators/cdxgen-1.4.xml", "generators/maven-1.4.json",
            "generators/maven-1.6.xml", "generators/gradle-1.6.json", "generators/gradle-1.4.xml",
            "generators/npm-1.6.json", "generators/npm-1.6.xml", "generators/unknown-1.6.json"})
    void everyFindingHasAFixAndADocsUrl(String file) {
        Report report = run(file);

        assertThat(report.dataSources()).filteredOn(s -> s.name().equals("osv"))
                .extracting(DataSourceStatus::status).containsExactly("ok");
        assertThat(report.findings()).isNotEmpty().allSatisfy(f -> {
            assertThat(f.fix()).as("fix of %s", f.id()).isNotNull();
            assertThat(f.fix().action()).as("fix action of %s", f.id())
                    .isIn(Fix.UPGRADE, Fix.INVESTIGATE, "improve-sbom", "add-file", "edit-file");
            assertThat(f.docsUrl()).as("docs URL of %s", f.id())
                    .isEqualTo("https://docs.witnyx.dev/findings/" + f.kind().id());
        });
        SchemaAssert.assertValid(Schemas.resource("report"), new JsonReportWriter().write(report));
    }

    @Test
    void anInvestigateFixNamesTheManifestFilesAsAnUpgradeDoes() {
        Report report = run("cyclonedx-1.6-minimal.json");

        assertThat(report.findings()).filteredOn(f -> f.kind() == FindingKind.EXPLOITED)
                .extracting(f -> f.component().purl(), Finding::fix)
                .containsExactlyInAnyOrder(
                        tuple("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                                new Fix(Fix.UPGRADE, "2.15.0", List.of("pom.xml"))),
                        tuple("pkg:npm/%40angular/core@17.0.0",
                                new Fix(Fix.INVESTIGATE, null, List.of("package.json"))));
        assertThat(report.findings()).filteredOn(f -> f.kind() == FindingKind.VULNERABILITY).singleElement()
                .satisfies(f -> {
                    assertThat(f.id()).isEqualTo(UNFIXED);
                    assertThat(f.fix()).isEqualTo(new Fix(Fix.INVESTIGATE, null, List.of("package.json")));
                });
    }

    private Report run(String file) {
        Sbom sbom = new SbomLoader().load(TestResources.text("/sboms/" + file).getBytes(StandardCharsets.UTF_8), file);
        stubOsv(sbom);
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        FileCache cache = new FileCache(dir.resolve("cache"));
        ReleaseCheck check = new ReleaseCheck(new OsvClient(http, server.baseUri()),
                new KevClient(http, server.baseUri().resolve("/kev.json"), cache, clock),
                new EuvdClient(http, server.baseUri().resolve("/euvd.json"), cache, clock, 1),
                new EolClient(http, server.baseUri().resolve("/eol.json"), cache, clock),
                new SecurityTxtClient(http), clock);
        return check.run(sbom, new CheckOptions(FailOnRule.defaults(), false, false, file, null,
                CheckOptions.DEFAULT_TIMEOUT, repo, null, null));
    }

    /** One querybatch answer per checkable package URL, in the order ReleaseCheck asks for them. */
    private void stubOsv(Sbom sbom) {
        Set<Purl> checkable = new LinkedHashSet<>();
        for (Component c : sbom.components()) {
            if (c.hasVersionedPurl()) {
                checkable.add(c.purl());
            }
        }
        StringJoiner results = new StringJoiner(",", "{\"results\":[", "]}");
        for (Purl purl : checkable) {
            results.add("log4j-core".equals(purl.name())
                    ? "{\"vulns\":[{\"id\":\"" + LOG4SHELL + "\"}]}"
                    : "{\"vulns\":[{\"id\":\"" + UNFIXED + "\"},{\"id\":\"" + UNFIXED_EXPLOITED + "\"}]}");
        }
        server.on("POST", "/v1/querybatch", 200, results.toString());
    }
}
