package com.witnyx.core.feeds.euvd;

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

class EuvdClientTest {

    private static final Instant NOW = Instant.parse("2026-11-14T09:12:03Z");

    @TempDir
    Path cacheDir;

    private StubHttpServer server;
    private HttpTransport http;
    private URI url;

    @BeforeEach
    void setUp() throws IOException {
        server = StubHttpServer.start();
        http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0, Duration.ofSeconds(5));
        url = server.baseUri().resolve("/euvd.json");
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    private EuvdClient client(int minEntries) {
        return new EuvdClient(http, url, new FileCache(cacheDir), Clock.fixed(NOW, ZoneOffset.UTC), minEntries);
    }

    private void cacheAged(Duration age) throws IOException {
        Path file = cacheDir.resolve(EuvdClient.CACHE_KEY);
        Files.writeString(file, TestResources.text("/euvd/kev-dump-sample.json"));
        Files.setLastModifiedTime(file, FileTime.from(NOW.minus(age)));
    }

    @Test
    void downloadsParsesAndCaches() throws Exception {
        server.on("GET", "/euvd.json", 200, TestResources.text("/euvd/kev-dump-sample.json"));

        EuvdIndex index = client(1).load(false, Deadline.NONE);

        assertThat(index.fromCache()).isFalse();
        assertThat(index.find("cve-2021-44228")).hasValueSatisfying(e -> {
            assertThat(e.euvdId()).isEqualTo("EUVD-2021-34768");
            assertThat(e.sources()).containsExactly("cisa_kev");
        });
        assertThat(index.find("CVE-2017-0144")).hasValueSatisfying(e -> assertThat(e.sources()).contains("eukev_kev"));
        assertThat(cacheDir.resolve(EuvdClient.CACHE_KEY)).exists();
    }

    @Test
    void usesAFreshCacheWithoutDownloading() throws Exception {
        cacheAged(Duration.ofHours(2));

        assertThat(client(1).load(false, Deadline.NONE).fromCache()).isTrue();
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void fallsBackToAStaleCopyAndSaysWhy() throws Exception {
        cacheAged(Duration.ofDays(3));
        server.on("GET", "/euvd.json", 503, "");

        EuvdIndex index = client(1).load(false, Deadline.NONE);

        assertThat(index.fromCache()).isTrue();
        assertThat(index.fallbackReason()).contains("HTTP 503");
    }

    @Test
    void rejectsADownloadThatIsTooSmall() {
        server.on("GET", "/euvd.json", 200, TestResources.text("/euvd/kev-dump-sample.json"));

        assertThatThrownBy(() -> client(1000).load(false, Deadline.NONE))
                .isInstanceOf(FeedException.class)
                .hasMessageContaining("only 3 entries");
        assertThat(cacheDir.resolve(EuvdClient.CACHE_KEY)).doesNotExist();
    }

    @Test
    void rejectsDuplicates() {
        server.on("GET", "/euvd.json", 200,
                "[{\"cveId\":\"CVE-2021-44228\",\"euvdId\":\"EUVD-2021-1\"},{\"cveId\":\"CVE-2021-44228\",\"euvdId\":\"EUVD-2021-2\"}]");
        assertThatThrownBy(() -> client(1).load(false, Deadline.NONE)).hasMessageContaining("twice");
    }

    @Test
    void rejectsMalformedIds() {
        server.on("GET", "/euvd.json", 200, "[{\"cveId\":\"not-a-cve\",\"euvdId\":\"EUVD-2021-1\"}]");
        assertThatThrownBy(() -> client(1).load(false, Deadline.NONE)).hasMessageContaining("valid cveId");
    }

    @Test
    void offlineWithoutACacheFails() {
        assertThatThrownBy(() -> client(1).load(true, Deadline.NONE)).isInstanceOf(FeedException.class);
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void refreshDownloadsWhateverTheAgeOfTheCachedCopy() throws Exception {
        Path file = cacheDir.resolve(EuvdClient.CACHE_KEY);
        Files.writeString(file, "[]");
        Files.setLastModifiedTime(file, FileTime.from(NOW.minus(Duration.ofMinutes(10))));
        server.on("GET", "/euvd.json", 200, TestResources.text("/euvd/kev-dump-sample.json"));

        EuvdIndex index = client(1).refresh(Deadline.NONE);

        assertThat(index.fromCache()).isFalse();
        assertThat(index.byCve()).hasSize(3);
        assertThat(file).hasContent(TestResources.text("/euvd/kev-dump-sample.json"));
    }

    @Test
    void aRefreshBelowTheMinimumSizeKeepsTheCachedCopy() throws Exception {
        Path file = cacheDir.resolve(EuvdClient.CACHE_KEY);
        Files.writeString(file, "[]");
        Files.setLastModifiedTime(file, FileTime.from(NOW.minus(Duration.ofDays(30))));
        server.on("GET", "/euvd.json", 200, TestResources.text("/euvd/kev-dump-sample.json"));

        assertThatThrownBy(() -> client(1000).refresh(Deadline.NONE)).isInstanceOf(FeedException.class)
                .hasMessage("ENISA data has only 3 entries; expected at least 1000");
        assertThat(file).hasContent("[]");
    }

    @Test
    void readsAtMost16MiB() {
        server.on("GET", "/euvd.json", 200, " ".repeat(16 * 1024 * 1024 + 1));

        assertThatThrownBy(() -> client(1).load(false, Deadline.NONE)).isInstanceOf(FeedException.class)
                .hasMessage("response from 127.0.0.1 is larger than 16 MiB");
    }
}
