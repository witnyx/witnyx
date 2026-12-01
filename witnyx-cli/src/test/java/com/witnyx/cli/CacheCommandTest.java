package com.witnyx.cli;

import com.witnyx.core.feeds.CachedSource;
import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class CacheCommandTest {

    private static final String OSV_NOTE = "osv: not cached; OSV is queried live, so a check with --offline is "
            + "incomplete and --offline --strict never exits 0.";

    @TempDir
    Path dir;

    private CliHarness cli;

    @BeforeEach
    void setUp() throws IOException {
        cli = new CliHarness(dir);
    }

    @AfterEach
    void tearDown() {
        cli.close();
    }

    private Path copy(CachedSource source) {
        return cli.cacheDir().resolve(source.cacheKey());
    }

    /** Writes a cached copy with this content, dated {@code age} ago. */
    private Path cached(CachedSource source, String content, Duration age) throws IOException {
        Path file = copy(source);
        Files.createDirectories(file.getParent());
        Files.writeString(file, content);
        Files.setLastModifiedTime(file, FileTime.from(Instant.now().minus(age)));
        return file;
    }

    /**
     * cache update into {@code cacheDir} against the harness's stub, with the feed {@code option} pointed at
     * {@code path} instead of its usual route (CliHarness.cacheArgs cannot be used: picocli refuses an option given
     * twice). A null option keeps every usual route.
     */
    private String[] update(Path cacheDir, String option, String path) {
        List<String> args = new ArrayList<>(List.of("cache", "update", "--cache-dir", cacheDir.toString()));
        Map<String, String> routes = Map.of("--kev-url", "/kev.json", "--euvd-url", "/euvd.json",
                "--eol-url", "/eol.json");
        for (Map.Entry<String, String> route : routes.entrySet()) {
            args.add(route.getKey());
            args.add(cli.server().baseUri().resolve(route.getKey().equals(option) ? path : route.getValue())
                    .toString());
        }
        return args.toArray(String[]::new);
    }

    @Test
    void downloadsTheThreeSourcesAndCountsTheirEntries() {
        CliHarness.Run run = cli.run(cli.cacheArgs("cache", "update"));

        assertThat(run.exitCode()).isZero();
        assertThat(run.out().lines()).containsExactly(
                "Cache folder: " + cli.cacheDir(),
                "cisa-kev: updated, 2 vulnerabilities",
                "enisa-euvd: updated, 1000 vulnerabilities",
                "endoflife-date: updated, 3 products",
                OSV_NOTE);
        assertThat(run.err()).isEmpty();
        assertThat(copy(CachedSource.CISA_KEV)).hasContent(TestResources.text("/kev/kev-sample.json"));
        assertThat(copy(CachedSource.ENISA_EUVD)).isRegularFile();
        assertThat(copy(CachedSource.ENDOFLIFE_DATE)).hasContent(TestResources.text("/eol/products-full-sample.json"));
        assertThat(cli.server().requests()).extracting(StubHttpServer.Recorded::path)
                .containsExactly("/kev.json", "/euvd.json", "/eol.json");
    }

    @Test
    void replacesCachedCopiesWhateverTheirAge() throws IOException {
        Path fresh = cached(CachedSource.CISA_KEV, "{\"vulnerabilities\":[]}", Duration.ofMinutes(10));
        Path stale = cached(CachedSource.ENDOFLIFE_DATE, "{}", Duration.ofDays(30));

        assertThat(cli.run(cli.cacheArgs("cache", "update")).exitCode()).isZero();
        assertThat(fresh).hasContent(TestResources.text("/kev/kev-sample.json"));
        assertThat(stale).hasContent(TestResources.text("/eol/products-full-sample.json"));
    }

    @Test
    void aFailedSourceKeepsItsCopyWhileTheOthersAreUpdated() throws IOException {
        Path old = cached(CachedSource.CISA_KEV, "old", Duration.ofDays(2));
        // Retry-After: 0 lets the transport retry the 500 at once instead of backing off for seconds.
        cli.server().on("GET", "/kev-down.json", 500, "unavailable", Map.of("Retry-After", "0"));

        CliHarness.Run run = cli.run(update(cli.cacheDir(), "--kev-url", "/kev-down.json"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err().lines()).containsExactly(
                "error WX-NET-KEV: cisa-kev was not updated: HTTP 500 from 127.0.0.1",
                "hint: The cached copy from before is kept. Run witnyx cache update again later.");
        assertThat(run.out().lines())
                .contains("enisa-euvd: updated, 1000 vulnerabilities", "endoflife-date: updated, 3 products", OSV_NOTE)
                .noneMatch(line -> line.startsWith("cisa-kev"));
        assertThat(old).hasContent("old");
        assertThat(copy(CachedSource.ENDOFLIFE_DATE)).hasContent(TestResources.text("/eol/products-full-sample.json"));
    }

    @ParameterizedTest
    @CsvSource({"--euvd-url, WX-NET-EUVD, enisa-euvd", "--eol-url, WX-NET-EOL, endoflife-date"})
    void eachSourceFailsWithItsOwnCode(String option, String code, String name) {
        cli.server().on("GET", "/gone.json", 404, "gone");

        CliHarness.Run run = cli.run(update(cli.cacheDir(), option, "/gone.json"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err().lines()).containsExactly(
                "error " + code + ": " + name + " was not updated: HTTP 404 from 127.0.0.1",
                "hint: There is no cached copy yet. Run witnyx cache update again later.");
    }

    @Test
    void anInvalidDownloadIsRefusedAndTheOldCopyKept() throws IOException {
        Path old = cached(CachedSource.ENISA_EUVD, "[]", Duration.ofDays(3));
        FileTime before = Files.getLastModifiedTime(old);
        cli.server().on("GET", "/euvd-short.json", 200,
                "[{\"cveId\":\"CVE-2021-44228\",\"euvdId\":\"EUVD-2021-34768\",\"sources\":[\"cisa_kev\"]}]");

        CliHarness.Run run = cli.run(update(cli.cacheDir(), "--euvd-url", "/euvd-short.json"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("error WX-NET-EUVD: enisa-euvd was not updated: "
                + "ENISA data has only 1 entries; expected at least 1000");
        assertThat(old).hasContent("[]");
        assertThat(Files.getLastModifiedTime(old)).isEqualTo(before);
    }

    @Test
    void rejectsATimeoutBelowOneSecond() {
        CliHarness.Run run = cli.run(cli.cacheArgs("cache", "update", "--timeout", "0"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("error WX-CONFIG: --timeout must be at least 1 second.");
        assertThat(run.out()).isEmpty();
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void aHostileCacheFolderNameIsEscaped() {
        Path hostile = dir.resolve("cache" + (char) 0x202E + "lmth.exe");

        CliHarness.Run run = cli.run(update(hostile, null, null));

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).doesNotContain(String.valueOf((char) 0x202E))
                .containsIgnoringCase("cache" + "\\" + "u202e" + "lmth.exe");
        assertThat(hostile.resolve(CachedSource.CISA_KEV.cacheKey())).isRegularFile();
    }

    @Test
    void cacheWithoutASubcommandIsAUsageError() {
        CliHarness.Run run = cli.run("cache");

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("Missing required subcommand");
    }

    @Test
    void theHelpShowsTheCacheOptionsButNotTheTestUrls() {
        CliHarness.Run run = cli.run("cache", "update", "--help");

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).contains("--cache-dir", "--timeout")
                .doesNotContain("--kev-url", "--euvd-url", "--eol-url");
        assertThat(cli.run("--help").out()).containsPattern("(?m)^\\s+cache\\s");
    }

    @Test
    void aTimeoutBelowOneSecondIsExactlyTheErrorAndItsHint() {
        CliHarness.Run run = cli.run(cli.cacheArgs("cache", "update", "--timeout", "0"));

        assertThat(run.err().lines()).containsExactly(
                "error WX-CONFIG: --timeout must be at least 1 second.",
                "hint: Use a whole number of seconds, for example --timeout 120.");
    }

    @Test
    void aTimeoutThatIsNotANumberIsAUsageError() {
        CliHarness.Run run = cli.run(cli.cacheArgs("cache", "update", "--timeout", "abc"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err()).contains("Invalid value for option '--timeout': 'abc' is not an int").contains("Usage:");
        assertThat(run.out()).isEmpty();
        assertThat(cli.server().requests()).isEmpty();
    }
}
