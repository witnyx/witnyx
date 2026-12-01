package com.witnyx.core.feeds;

import com.witnyx.core.CheckOptions;
import com.witnyx.core.ReleaseCheck;
import com.witnyx.core.feeds.eol.EolClient;
import com.witnyx.core.feeds.euvd.EuvdClient;
import com.witnyx.core.feeds.kev.KevClient;
import com.witnyx.core.feeds.osv.OsvClient;
import com.witnyx.core.policy.FailOnRule;
import com.witnyx.core.report.Caller;
import com.witnyx.core.report.DataSourceStatus;
import com.witnyx.core.report.Report;
import com.witnyx.core.sbom.SbomLoader;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

class CachedSourceTest {

    @Test
    void listsTheThreeCachedSourcesWithTheClientsCacheKeys() {
        assertThat(CachedSource.ALL).containsExactly(
                new CachedSource("cisa-kev", KevClient.CACHE_KEY),
                new CachedSource("enisa-euvd", EuvdClient.CACHE_KEY),
                new CachedSource("endoflife-date", EolClient.CACHE_KEY));
    }

    /** Offline with an empty cache: nothing is requested, and each cached source is reported by its name. */
    @Test
    void theNamesAreTheReportsDataSourceNames(@TempDir Path cacheDir) {
        HttpTransport http = new HttpTransport(HttpClient.newHttpClient(), "witnyx/test", d -> { }, 0,
                Duration.ofSeconds(5));
        Clock clock = Clock.fixed(Instant.parse("2026-11-15T12:00:00Z"), ZoneOffset.UTC);
        FileCache cache = new FileCache(cacheDir);
        URI nowhere = URI.create("http://127.0.0.1:9/");
        ReleaseCheck check = new ReleaseCheck(new OsvClient(http, nowhere), new KevClient(http, nowhere, cache, clock),
                new EuvdClient(http, nowhere, cache, clock), new EolClient(http, nowhere, cache, clock), clock);

        Report report = check.run(new SbomLoader().load(TestResources.text("/sboms/cyclonedx-1.6-minimal.json")
                        .getBytes(StandardCharsets.UTF_8), "bom.json"),
                new CheckOptions(FailOnRule.defaults(), false, true, "bom.json", Caller.unknown()));

        assertThat(report.dataSources()).extracting(DataSourceStatus::name)
                .containsSubsequence(CachedSource.ALL.stream().map(CachedSource::name).toList());
    }
}
