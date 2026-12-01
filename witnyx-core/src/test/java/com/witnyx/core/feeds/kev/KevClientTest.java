package com.witnyx.core.feeds.kev;

import com.witnyx.core.feeds.Deadline;
import com.witnyx.core.feeds.FeedException;
import com.witnyx.core.feeds.FileCache;
import com.witnyx.core.feeds.HttpTransport;
import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class KevClientTest {

    private static final Instant NOW = Instant.parse("2026-11-14T09:12:03Z");

    @TempDir
    Path cacheDir;

    private StubHttpServer server;
    private KevClient client;

    @BeforeEach
    void setUp() throws IOException {
        server = StubHttpServer.start();
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        URI url = server.baseUri().resolve("/kev.json");
        client = new KevClient(http, url, new FileCache(cacheDir), Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    private void cacheAged(Duration age) throws IOException {
        Path file = cacheDir.resolve(KevClient.CACHE_KEY);
        Files.writeString(file, TestResources.text("/kev/kev-sample.json"));
        Files.setLastModifiedTime(file, FileTime.from(NOW.minus(age)));
    }

    @Test
    void downloadsParsesAndCaches() throws Exception {
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        KevCatalog catalog = client.load(false);

        assertThat(catalog.fromCache()).isFalse();
        assertThat(catalog.catalogVersion()).isEqualTo("2026.11.13");
        assertThat(catalog.find("CVE-2021-44228")).hasValueSatisfying(e -> {
            assertThat(e.dateAdded()).isEqualTo("2021-12-10");
            assertThat(e.knownRansomwareUse()).isTrue();
        });
        assertThat(catalog.find("cve-2021-45046")).hasValueSatisfying(e -> assertThat(e.knownRansomwareUse()).isFalse());
        assertThat(catalog.find("CVE-1999-0001")).isEmpty();
        assertThat(cacheDir.resolve(KevClient.CACHE_KEY)).exists();
    }

    @Test
    void usesAFreshCacheWithoutDownloading() throws Exception {
        cacheAged(Duration.ofHours(1));

        KevCatalog catalog = client.load(false);

        assertThat(catalog.fromCache()).isTrue();
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void fallsBackToACacheUpToSevenDaysOld() throws Exception {
        cacheAged(Duration.ofDays(3));
        server.on("GET", "/kev.json", 500, "");

        KevCatalog catalog = client.load(false);

        assertThat(catalog.fromCache()).isTrue();
        assertThat(catalog.fetchedAt()).isEqualTo(NOW.minus(Duration.ofDays(3)));
    }

    @Test
    void saysWhyAStaleCopyIsUsed() throws Exception {
        cacheAged(Duration.ofDays(3));
        server.on("GET", "/kev.json", 503, "");

        KevCatalog catalog = client.load(false);

        assertThat(catalog.fallbackReason()).contains("HTTP 503");
    }

    @Test
    void aFreshDownloadHasNoFallbackReason() throws Exception {
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        assertThat(client.load(false).fallbackReason()).isNull();
    }

    @Test
    void downloadsAgainWhenTheCacheIsDatedInTheFuture() throws Exception {
        cacheAged(Duration.ofHours(-2));
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        KevCatalog catalog = client.load(false);

        assertThat(catalog.fromCache()).isFalse();
        assertThat(server.requests()).hasSize(1);
    }

    @Test
    void failsWhenTheCacheIsTooOld() throws Exception {
        cacheAged(Duration.ofDays(8));
        server.on("GET", "/kev.json", 500, "");

        assertThatThrownBy(() -> client.load(false)).isInstanceOf(FeedException.class);
    }

    @Test
    void offlineUsesTheCacheWhateverItsAge() throws Exception {
        cacheAged(Duration.ofDays(30));

        assertThat(client.load(true).fromCache()).isTrue();
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void offlineWithoutACacheFails() {
        assertThatThrownBy(() -> client.load(true)).isInstanceOf(FeedException.class);
    }

    private void corruptCacheAged(Duration age) throws IOException {
        Path file = cacheDir.resolve(KevClient.CACHE_KEY);
        Files.writeString(file, "{not json");
        Files.setLastModifiedTime(file, FileTime.from(NOW.minus(age)));
    }

    @Test
    void aCorruptFreshCacheIsReplacedByADownload() throws Exception {
        corruptCacheAged(Duration.ofHours(1));
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        KevCatalog catalog = client.load(false);

        assertThat(catalog.fromCache()).isFalse();
        assertThat(Files.readString(cacheDir.resolve(KevClient.CACHE_KEY)))
                .isEqualTo(TestResources.text("/kev/kev-sample.json"));
    }

    @Test
    void offlineWithACorruptCacheFails() throws Exception {
        corruptCacheAged(Duration.ofHours(1));

        assertThatThrownBy(() -> client.load(true))
                .isInstanceOf(FeedException.class)
                .hasMessage("No usable cached CISA KEV data available for offline use");
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void aCorruptStaleCacheRethrowsTheDownloadError() throws Exception {
        corruptCacheAged(Duration.ofDays(3));
        server.on("GET", "/kev.json", 500, "");

        assertThatThrownBy(() -> client.load(false))
                .isInstanceOf(FeedException.class)
                .hasMessageContaining("HTTP 500");
    }

    @Test
    void rejectsAnInvalidDownloadAndDoesNotCacheIt() {
        server.on("GET", "/kev.json", 200, "{\"title\":\"not a catalogue\"}");

        assertThatThrownBy(() -> client.load(false)).isInstanceOf(FeedException.class);
        assertThat(cacheDir.resolve(KevClient.CACHE_KEY)).doesNotExist();
    }

    @Test
    void refreshDownloadsWhateverTheAgeOfTheCachedCopy() throws Exception {
        Path file = cacheDir.resolve(KevClient.CACHE_KEY);
        Files.writeString(file, "{\"vulnerabilities\":[]}");
        Files.setLastModifiedTime(file, FileTime.from(NOW.minus(Duration.ofMinutes(10))));
        server.on("GET", "/kev.json", 200, TestResources.text("/kev/kev-sample.json"));

        KevCatalog catalog = client.refresh(Deadline.NONE);

        assertThat(catalog.fromCache()).isFalse();
        assertThat(catalog.byCve()).containsOnlyKeys("CVE-2021-44228", "CVE-2021-45046");
        assertThat(file).hasContent(TestResources.text("/kev/kev-sample.json"));
    }

    @Test
    void aRefreshThatCannotBeParsedKeepsTheCachedCopy() throws Exception {
        cacheAged(Duration.ofDays(30));
        server.on("GET", "/kev.json", 200, "{\"catalogVersion\":\"2026.11.15\"}");

        assertThatThrownBy(() -> client.refresh(Deadline.NONE)).isInstanceOf(FeedException.class)
                .hasMessage("CISA KEV data has no \"vulnerabilities\" list");
        assertThat(cacheDir.resolve(KevClient.CACHE_KEY)).hasContent(TestResources.text("/kev/kev-sample.json"));
    }

    @Test
    void readsAtMost16MiB() {
        server.on("GET", "/kev.json", 200, " ".repeat(16 * 1024 * 1024 + 1));

        assertThatThrownBy(() -> client.load(false)).isInstanceOf(FeedException.class)
                .hasMessage("response from 127.0.0.1 is larger than 16 MiB");
    }
}
