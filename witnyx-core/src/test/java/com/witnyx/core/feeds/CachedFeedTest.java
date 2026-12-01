package com.witnyx.core.feeds;

import com.witnyx.core.testing.StubHttpServer;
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
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CachedFeedTest {

    private static final Instant NOW = Instant.parse("2026-11-14T09:12:03Z");
    private static final Duration FRESH = Duration.ofHours(24);
    private static final Duration STALE_LIMIT = Duration.ofDays(7);
    private static final String KEY = "sample.txt";
    private static final int MAX_BYTES = 16;

    @TempDir
    Path cacheDir;

    private StubHttpServer server;
    private CachedFeed<String> feed;

    @BeforeEach
    void setUp() throws IOException {
        server = StubHttpServer.start();
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        URI url = server.baseUri().resolve("/feed.txt");
        feed = new CachedFeed<>(http, url, new FileCache(cacheDir), KEY, Clock.fixed(NOW, ZoneOffset.UTC), FRESH,
                STALE_LIMIT, "sample", MAX_BYTES);
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    private static String parse(String body, Instant fetchedAt, boolean fromCache) throws FeedException {
        if ("bad".equals(body)) {
            throw new FeedException(URI.create("http://localhost/"), "unusable", false, null);
        }
        return body;
    }

    private CachedFeed.Loaded<String> load(boolean offline) throws FeedException {
        return feed.load(offline, Deadline.NONE, CachedFeedTest::parse);
    }

    private void cacheAged(String content, Duration age) throws IOException {
        Path file = cacheDir.resolve(KEY);
        Files.writeString(file, content);
        Files.setLastModifiedTime(file, FileTime.from(NOW.minus(age)));
    }

    @Test
    void parsesAndCachesAFreshDownload() throws Exception {
        server.on("GET", "/feed.txt", 200, "hello");

        CachedFeed.Loaded<String> loaded = load(false);

        assertThat(loaded.value()).isEqualTo("hello");
        assertThat(loaded.fallbackReason()).isNull();
        assertThat(cacheDir.resolve(KEY)).hasContent("hello");
    }

    @Test
    void usesACacheYoungerThanFreshWithoutDownloading() throws Exception {
        cacheAged("cached", Duration.ofHours(2));

        assertThat(load(false).value()).isEqualTo("cached");
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void offlineUsesACacheOfAnyAge() throws Exception {
        cacheAged("ancient", Duration.ofDays(90));

        CachedFeed.Loaded<String> loaded = load(true);

        assertThat(loaded.value()).isEqualTo("ancient");
        assertThat(loaded.fallbackReason()).isNull();
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void aFailedDownloadFallsBackToACacheInsideTheStaleLimit() throws Exception {
        cacheAged("stale", Duration.ofDays(3));
        server.on("GET", "/feed.txt", 503, "");

        CachedFeed.Loaded<String> loaded = load(false);

        assertThat(loaded.value()).isEqualTo("stale");
        assertThat(loaded.fallbackReason()).contains("HTTP 503");
    }

    @Test
    void aFailedDownloadRethrowsWhenTheCacheIsOlderThanTheStaleLimit() throws Exception {
        cacheAged("too old", Duration.ofDays(8));
        server.on("GET", "/feed.txt", 503, "");

        assertThatThrownBy(() -> load(false)).isInstanceOf(FeedException.class).hasMessageContaining("HTTP 503");
    }

    @Test
    void anUnparseableFreshCacheIsReplacedByADownload() throws Exception {
        cacheAged("bad", Duration.ofHours(2));
        server.on("GET", "/feed.txt", 200, "good");

        CachedFeed.Loaded<String> loaded = load(false);

        assertThat(loaded.value()).isEqualTo("good");
        assertThat(cacheDir.resolve(KEY)).hasContent("good");
    }

    @Test
    void offlineWithoutACacheSaysSo() {
        assertThatThrownBy(() -> load(true)).isInstanceOf(FeedException.class)
                .hasMessageContaining("No cached sample data available for offline use");
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void offlineWithAnUnparseableCacheSaysSo() throws Exception {
        cacheAged("bad", Duration.ofHours(1));

        assertThatThrownBy(() -> load(true)).isInstanceOf(FeedException.class)
                .hasMessageContaining("No usable cached sample data available for offline use");
    }

    @Test
    void aBodyTheParserRejectsIsNotCached() {
        server.on("GET", "/feed.txt", 200, "bad");

        assertThatThrownBy(() -> load(false)).isInstanceOf(FeedException.class);
        assertThat(cacheDir.resolve(KEY)).doesNotExist();
    }

    @Test
    void resolvesTheFallbackReasonOntoTheValue() {
        assertThat(new CachedFeed.Loaded<>("data", null).resolve((value, reason) -> value + " / " + reason))
                .isEqualTo("data");
        assertThat(new CachedFeed.Loaded<>("data", "HTTP 503").resolve((value, reason) -> value + " / " + reason))
                .isEqualTo("data / HTTP 503");
    }

    private String refresh() throws FeedException {
        return feed.refresh(Deadline.NONE, CachedFeedTest::parse);
    }

    @Test
    void refreshDownloadsEvenWhenTheCachedCopyIsFresh() throws Exception {
        cacheAged("old", Duration.ofMinutes(5));
        server.on("GET", "/feed.txt", 200, "new");

        assertThat(refresh()).isEqualTo("new");
        assertThat(cacheDir.resolve(KEY)).hasContent("new");
        assertThat(server.requests()).hasSize(1);
    }

    @Test
    void refreshReplacesACopyOlderThanTheStaleLimit() throws Exception {
        cacheAged("old", Duration.ofDays(30));
        server.on("GET", "/feed.txt", 200, "new");

        assertThat(refresh()).isEqualTo("new");
        assertThat(cacheDir.resolve(KEY)).hasContent("new");
    }

    @Test
    void aFailedRefreshLeavesTheCachedCopy() throws Exception {
        cacheAged("old", Duration.ofDays(2));
        server.on("GET", "/feed.txt", 404, "gone");

        assertThatThrownBy(this::refresh).isInstanceOf(FeedException.class).hasMessageContaining("HTTP 404");
        assertThat(cacheDir.resolve(KEY)).hasContent("old");
        assertThat(Files.getLastModifiedTime(cacheDir.resolve(KEY)).toInstant())
                .isEqualTo(NOW.minus(Duration.ofDays(2)));
    }

    @Test
    void anUnusableRefreshIsNotStored() throws Exception {
        cacheAged("old", Duration.ofDays(2));
        server.on("GET", "/feed.txt", 200, "bad");

        assertThatThrownBy(this::refresh).isInstanceOf(FeedException.class).hasMessage("unusable");
        assertThat(cacheDir.resolve(KEY)).hasContent("old");
    }

    @Test
    void aDownloadOverTheCapIsAFailedDownload() throws Exception {
        cacheAged("old", Duration.ofDays(2));
        server.on("GET", "/feed.txt", 200, "x".repeat(MAX_BYTES + 1));

        // Like any failed download: the stale copy is used and the reason kept, and nothing is cached.
        CachedFeed.Loaded<String> loaded = load(false);

        assertThat(loaded.value()).isEqualTo("old");
        assertThat(loaded.fallbackReason()).isEqualTo("response from 127.0.0.1 is larger than 16 bytes");
        assertThat(cacheDir.resolve(KEY)).hasContent("old");
        assertThatThrownBy(this::refresh).isInstanceOf(FeedException.class)
                .hasMessage("response from 127.0.0.1 is larger than 16 bytes");
        assertThat(server.requests()).extracting(r -> r.headers().get("Accept"))
                .containsOnly(List.of("application/json"));
    }

    @Test
    void aCacheThatCannotBeWrittenFailsTheRefresh() throws Exception {
        Files.createDirectories(cacheDir.resolve(KEY).resolve("inside"));
        server.on("GET", "/feed.txt", 200, "new");

        assertThatThrownBy(this::refresh).isInstanceOf(FeedException.class)
                .hasMessageStartingWith("Could not save the sample data in " + cacheDir + ": ");
    }
}
