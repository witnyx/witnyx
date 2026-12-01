package com.witnyx.core.feeds.eol;

import com.witnyx.core.feeds.Deadline;
import com.witnyx.core.feeds.FeedException;
import com.witnyx.core.feeds.FileCache;
import com.witnyx.core.feeds.HttpTransport;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EolClientTest {

    private static final Instant NOW = Instant.parse("2026-11-14T09:12:03Z");

    @TempDir
    Path cacheDir;

    private StubHttpServer server;
    private EolClient client;

    @BeforeEach
    void setUp() throws IOException {
        server = StubHttpServer.start();
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        client = new EolClient(http, server.baseUri().resolve("/eol.json"), new FileCache(cacheDir),
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    private void cacheAged(Duration age) throws IOException {
        Path file = cacheDir.resolve(EolClient.CACHE_KEY);
        Files.writeString(file, TestResources.text("/eol/products-full-sample.json"));
        Files.setLastModifiedTime(file, FileTime.from(NOW.minus(age)));
    }

    @Test
    void downloadsParsesAndCaches() throws Exception {
        server.on("GET", "/eol.json", 200, TestResources.text("/eol/products-full-sample.json"));

        EolCatalog catalog = client.load(false, Deadline.NONE);

        assertThat(catalog.fromCache()).isFalse();
        assertThat(catalog.bySlug()).containsOnlyKeys("spring-framework", "log4j", "example-framework");
        assertThat(catalog.slugByPurl())
                .containsEntry("pkg:maven/org.springframework/spring-core", "spring-framework")
                .containsEntry("pkg:maven/org.apache.logging.log4j/log4j-core", "log4j")
                .hasSize(4);
        EolProduct spring = catalog.product("spring-framework").orElseThrow();
        assertThat(spring.label()).isEqualTo("Spring Framework");
        assertThat(spring.link()).isEqualTo("https://endoflife.date/spring-framework");
        assertThat(spring.releases()).filteredOn(r -> r.name().equals("6.0")).singleElement().satisfies(r -> {
            assertThat(r.releaseDate()).isEqualTo(LocalDate.of(2022, 11, 16));
            assertThat(r.isEol()).isTrue();
            assertThat(r.eolFrom()).isEqualTo(LocalDate.of(2024, 6, 30));
            assertThat(r.eoesFrom()).isEqualTo(LocalDate.of(2025, 8, 31));
            assertThat(r.latest()).isEqualTo("6.0.23");
        });
        assertThat(catalog.product("log4j").orElseThrow().releases())
                .filteredOn(r -> r.name().equals("1")).singleElement()
                .satisfies(r -> assertThat(r.latest()).isNull());
        assertThat(cacheDir.resolve(EolClient.CACHE_KEY)).exists();
    }

    @Test
    void usesAFreshCacheWithoutDownloading() throws Exception {
        cacheAged(Duration.ofHours(5));

        assertThat(client.load(false, Deadline.NONE).fromCache()).isTrue();
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void fallsBackToAStaleCopyAndSaysWhy() throws Exception {
        cacheAged(Duration.ofDays(2));
        server.on("GET", "/eol.json", 503, "");

        EolCatalog catalog = client.load(false, Deadline.NONE);

        assertThat(catalog.fromCache()).isTrue();
        assertThat(catalog.fallbackReason()).contains("HTTP 503");
    }

    @Test
    void rejectsAnotherSchemaVersion() {
        server.on("GET", "/eol.json", 200, "{\"schema_version\":\"2.0.0\",\"result\":[]}");

        assertThatThrownBy(() -> client.load(false, Deadline.NONE))
                .isInstanceOf(FeedException.class)
                .hasMessageContaining("schema_version 2.0.0");
    }

    @Test
    void rejectsSomethingThatIsNotJson() {
        server.on("GET", "/eol.json", 200, "<html>Not found</html>");

        assertThatThrownBy(() -> client.load(false, Deadline.NONE)).hasMessageContaining("not valid JSON");
    }

    @Test
    void offlineWithoutACacheFails() {
        assertThatThrownBy(() -> client.load(true, Deadline.NONE)).isInstanceOf(FeedException.class);
    }

    @Test
    void keysIgnoreVersionsQualifiersAndCase() {
        assertThat(EolProductMap.key(Purl.parse("pkg:nuget/Microsoft.AspNetCore.App@8.0.1?arch=x64")))
                .isEqualTo("pkg:nuget/microsoft.aspnetcore.app");
    }

    @Test
    void refreshDownloadsWhateverTheAgeOfTheCachedCopy() throws Exception {
        Path file = cacheDir.resolve(EolClient.CACHE_KEY);
        Files.writeString(file, "{}");
        Files.setLastModifiedTime(file, FileTime.from(NOW.minus(Duration.ofMinutes(10))));
        server.on("GET", "/eol.json", 200, TestResources.text("/eol/products-full-sample.json"));

        EolCatalog catalog = client.refresh(Deadline.NONE);

        assertThat(catalog.fromCache()).isFalse();
        assertThat(catalog.bySlug()).containsOnlyKeys("spring-framework", "log4j", "example-framework");
        assertThat(file).hasContent(TestResources.text("/eol/products-full-sample.json"));
    }

    @Test
    void aRefreshWithAnUnsupportedSchemaKeepsTheCachedCopy() throws Exception {
        Path file = cacheDir.resolve(EolClient.CACHE_KEY);
        Files.writeString(file, "{}");
        server.on("GET", "/eol.json", 200, "{\"schema_version\":\"2.0.0\",\"result\":[]}");

        assertThatThrownBy(() -> client.refresh(Deadline.NONE)).isInstanceOf(FeedException.class)
                .hasMessage("endoflife.date data has unsupported schema_version 2.0.0");
        assertThat(file).hasContent("{}");
    }

    @Test
    void readsAtMost32MiB() {
        server.on("GET", "/eol.json", 200, " ".repeat(32 * 1024 * 1024 + 1));

        assertThatThrownBy(() -> client.load(false, Deadline.NONE)).isInstanceOf(FeedException.class)
                .hasMessage("response from 127.0.0.1 is larger than 32 MiB");
    }
}
