package com.witnyx.core.feeds.osv;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.feeds.FeedException;
import com.witnyx.core.feeds.HttpTransport;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OsvClientTest {

    private StubHttpServer server;
    private OsvClient client;

    @BeforeEach
    void setUp() throws IOException {
        server = StubHttpServer.start();
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        client = new OsvClient(http, server.baseUri());
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    @Test
    void queriesVulnerabilityIdsPerPackage() throws Exception {
        server.on("POST", "/v1/querybatch", 200,
                "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-jfh8-c2jp-5v3q\",\"modified\":\"2025-01-01T00:00:00Z\"}]},{}]}");
        Purl log4j = Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
        Purl lodash = Purl.parse("pkg:npm/lodash@4.17.21");

        Map<Purl, Set<String>> ids = client.queryIds(List.of(log4j, lodash));

        assertThat(ids.get(log4j)).containsExactly("GHSA-jfh8-c2jp-5v3q");
        assertThat(ids.get(lodash)).isEmpty();
        assertThat(server.requests().getFirst().body())
                .contains("\"purl\":\"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1\"");
    }

    @Test
    void sendsThePackageUrlWithoutItsQualifiers() throws Exception {
        // OSV answers distro=debian-12, as syft writes it, with no vulnerabilities at all, and ignores epoch=1.
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{}]}");

        client.queryIds(List.of(Purl.parse("pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12")));

        assertThat(server.requests().getFirst().body())
                .contains("\"purl\":\"pkg:deb/debian/openssl@3.0.11-1~deb12u2\"")
                .doesNotContain("distro");
    }

    @Test
    void followsPageTokens() throws Exception {
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{\"vulns\":[{\"id\":\"OSV-1\"}],\"next_page_token\":\"t1\"}]}")
                .on("POST", "/v1/querybatch", 200, "{\"results\":[{\"vulns\":[{\"id\":\"OSV-2\"}]}]}");
        Purl django = Purl.parse("pkg:pypi/django@1.11.0");

        assertThat(client.queryIds(List.of(django)).get(django)).containsExactly("OSV-1", "OSV-2");
        assertThat(server.requests()).hasSize(2);
        assertThat(server.requests().get(1).body()).contains("\"page_token\":\"t1\"");
    }

    @Test
    void sendsNothingForAnEmptyList() throws Exception {
        assertThat(client.queryIds(List.of())).isEmpty();
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void fetchesAndParsesVulnerabilityDetails() throws Exception {
        server.on("GET", "/v1/vulns/GHSA-jfh8-c2jp-5v3q", 200, TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));

        OsvVulnerability v = client.fetch(List.of("GHSA-jfh8-c2jp-5v3q")).get("GHSA-jfh8-c2jp-5v3q");

        assertThat(v.cveIds()).containsExactly("CVE-2021-44228");
        assertThat(v.databaseSeverity()).isEqualTo("CRITICAL");
        assertThat(v.cvssVectors()).hasSize(1);
        assertThat(v.fixedVersionFor(Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"))).isEqualTo("2.15.0");
        assertThat(v.fixedVersionFor(Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core@2.11.0"))).isEqualTo("2.12.2");
        assertThat(v.fixedVersionFor(Purl.parse("pkg:maven/org.example/other@1.0"))).isNull();
    }

    @Test
    void ignoresFixedCommitsFromGitRanges() throws Exception {
        server.on("GET", "/v1/vulns/OSV-GIT-1", 200, "{\"id\":\"OSV-GIT-1\",\"affected\":[{"
                + "\"package\":{\"ecosystem\":\"PyPI\",\"name\":\"django\",\"purl\":\"pkg:pypi/django\"},"
                + "\"ranges\":["
                + "{\"type\":\"GIT\",\"events\":[{\"introduced\":\"0\"},{\"fixed\":\"9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e\"}]},"
                + "{\"type\":\"ECOSYSTEM\",\"events\":[{\"introduced\":\"1.11\"},{\"fixed\":\"1.11.29\"}]}"
                + "]}]}");

        OsvVulnerability v = client.fetch(List.of("OSV-GIT-1")).get("OSV-GIT-1");

        assertThat(v.affected()).hasSize(1);
        assertThat(v.affected().getFirst().fixedVersions()).containsExactly("1.11.29");
        assertThat(v.fixedVersionFor(Purl.parse("pkg:pypi/django@1.11.0"))).isEqualTo("1.11.29");
    }

    @Test
    void keepsTheRangesAndListedVersionsOfEachEntry() {
        OsvVulnerability v = OsvClient.parseVulnerability(TestResources.json("/osv/DEBIAN-CVE-2023-5363.json"));

        OsvAffected bookworm = v.affected().getFirst();
        assertThat(bookworm.ecosystem()).isEqualTo("Debian:12");
        assertThat(bookworm.purl()).isEqualTo("pkg:deb/debian/openssl?arch=source&distro=bookworm");
        assertThat(bookworm.fixedVersions()).containsExactly("3.0.11-1~deb12u2");
        assertThat(bookworm.ranges()).containsExactly(new OsvAffected.Range("ECOSYSTEM", List.of(
                new OsvAffected.Event("introduced", "0"), new OsvAffected.Event("fixed", "3.0.11-1~deb12u2"))));
        assertThat(bookworm.versions()).contains("3.0.11-1~deb12u1").hasSize(4);
        assertThat(v.affected()).extracting(OsvAffected::ecosystem).containsExactly("Debian:12", "Debian:13", "Debian:14");
    }

    @Test
    void keepsEveryRangeTypeAndEveryEventKind() throws Exception {
        OsvVulnerability v = OsvClient.parseVulnerability(new ObjectMapper().readTree("""
                {"id": "OSV-GIT-2", "affected": [{"ranges": [{"type": "GIT", "events": [
                  {"introduced": "abc"}, {"limit": "def"}, {"odd": 1}]}]}]}
                """));

        assertThat(v.affected().getFirst().ranges()).containsExactly(new OsvAffected.Range("GIT", List.of(
                new OsvAffected.Event("introduced", "abc"), new OsvAffected.Event("limit", "def"),
                new OsvAffected.Event("odd", null))));
        assertThat(v.affected().getFirst().fixedVersions()).isEmpty();
        assertThat(v.affected().getFirst().versions()).isEmpty();
    }

    @Test
    void failsWhenOsvIsUnavailable() {
        server.on("POST", "/v1/querybatch", 503, "");

        assertThatThrownBy(() -> client.queryIds(List.of(Purl.parse("pkg:npm/a@1"))))
                .isInstanceOf(FeedException.class);
    }

    @Test
    void rejectsAResponseWithoutResults() {
        server.on("POST", "/v1/querybatch", 200, "{}");

        assertThatThrownBy(() -> client.queryIds(List.of(Purl.parse("pkg:npm/a@1"))))
                .isInstanceOf(FeedException.class)
                .hasMessageContaining("unexpected querybatch response");
    }

    @Test
    void rejectsAShortResultsArray() {
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{}]}");

        assertThatThrownBy(() -> client.queryIds(List.of(Purl.parse("pkg:npm/a@1"), Purl.parse("pkg:npm/b@1"))))
                .isInstanceOf(FeedException.class)
                .hasMessageContaining("unexpected querybatch response");
    }

    @Test
    void failsWhenPagingDoesNotFinish() {
        server.on("POST", "/v1/querybatch", 200, "{\"results\":[{\"vulns\":[{\"id\":\"OSV-1\"}],\"next_page_token\":\"t\"}]}");

        assertThatThrownBy(() -> client.queryIds(List.of(Purl.parse("pkg:npm/a@1"))))
                .isInstanceOf(FeedException.class)
                .hasMessageContaining("paging did not finish");
    }

    @Test
    void rejectsARecordWithoutAnId() {
        server.on("GET", "/v1/vulns/OSV-X", 200, "{}");

        assertThatThrownBy(() -> client.fetch(List.of("OSV-X")))
                .isInstanceOf(FeedException.class)
                .hasMessageContaining("without an id for OSV-X");
    }

    @Test
    void stopsAtTheFirstRecordThatCannotBeFetched() {
        server.on("GET", "/v1/vulns/GHSA-good", 200, "{\"id\":\"GHSA-good\"}");
        // GHSA-missing has no stub, so the server answers 404, which is not retried.

        assertThatThrownBy(() -> client.fetch(List.of("GHSA-good", "GHSA-missing")))
                .isInstanceOf(FeedException.class)
                .hasMessageContaining("HTTP 404");
    }

    @Test
    void noticesTheFirstFailureWithoutWaitingForSlowerRecords() {
        server.onDelayed("GET", "/v1/vulns/GHSA-slow", Duration.ofSeconds(10), 200, "{\"id\":\"GHSA-slow\"}");
        // GHSA-missing has no stub, so the server answers 404 at once, which is not retried.
        long start = System.nanoTime();

        assertThatThrownBy(() -> client.fetch(List.of("GHSA-slow", "GHSA-missing")))
                .isInstanceOf(FeedException.class)
                .hasMessage("HTTP 404 from 127.0.0.1");
        // In submission order the slow record would be waited for first, until its 5 s request timeout.
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(3));
    }

    @Test
    void returnsEveryRecordWhateverOrderTheyArriveIn() throws Exception {
        server.onDelayed("GET", "/v1/vulns/OSV-1", Duration.ofMillis(300), 200, "{\"id\":\"OSV-1\"}");
        server.on("GET", "/v1/vulns/OSV-2", 200, "{\"id\":\"OSV-2\"}");

        assertThat(client.fetch(List.of("OSV-1", "OSV-2"))).containsOnlyKeys("OSV-1", "OSV-2");
    }

    @Test
    void rejectsAParallelismBelowOne() {
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));

        assertThatThrownBy(() -> new OsvClient(http, server.baseUri(), 0))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("parallelism");
    }

    @Test
    void readsAtMost16MiBOfAQueryBatchAnswer() {
        server.on("POST", "/v1/querybatch", 200, " ".repeat(16 * 1024 * 1024 + 1));

        assertThatThrownBy(() -> client.queryIds(List.of(Purl.parse("pkg:npm/a@1"))))
                .isInstanceOf(FeedException.class)
                .hasMessage("response from 127.0.0.1 is larger than 16 MiB");
    }

    @Test
    void readsAtMost4MiBOfARecord() {
        server.on("GET", "/v1/vulns/OSV-BIG", 200, " ".repeat(4 * 1024 * 1024 + 1));

        assertThatThrownBy(() -> client.fetch(List.of("OSV-BIG")))
                .isInstanceOf(FeedException.class)
                .hasMessage("response from 127.0.0.1 is larger than 4 MiB");
    }
}
