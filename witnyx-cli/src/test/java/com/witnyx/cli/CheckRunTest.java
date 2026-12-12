package com.witnyx.cli;

import com.witnyx.core.agent.AgentNotes;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.feeds.eol.EolClient;
import com.witnyx.core.feeds.euvd.EuvdClient;
import com.witnyx.core.feeds.kev.KevClient;
import com.witnyx.core.feeds.osv.OsvClient;
import com.witnyx.core.report.Caller;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.RegulatoryNote;
import com.witnyx.core.report.Report;
import com.witnyx.core.sbom.SbomHints;
import com.witnyx.core.sbom.SbomLoader;
import com.witnyx.core.testing.TestResources;
import com.witnyx.core.testing.TestSbomHints;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The one check pipeline that check and the MCP tools share (Plan 5 ruling 6). */
class CheckRunTest {

    private static final Clock CLOCK = Clock.systemUTC();

    @TempDir
    Path dir;

    private CliHarness cli;

    @BeforeEach
    void setUp() {
        cli = new CliHarness(dir);
    }

    @AfterEach
    void tearDown() {
        cli.close();
    }

    /** The four feeds on the harness's stub, which answers Log4Shell for the first package. */
    private FeedUrls feeds() {
        URI base = cli.server().baseUri();
        return FeedUrls.of(base, base.resolve("/kev.json"), base.resolve("/euvd.json"), base.resolve("/eol.json"));
    }

    /** A request on {@code sbom} in the test's folder, with the stub's feeds, a 30-second budget and nothing else. */
    private CheckRequest request(SbomSource sbom, Caller caller) {
        return new CheckRequest(sbom, dir, null, null, null, null, null, null, null, false, false,
                Duration.ofSeconds(30), cli.cacheDir(), feeds(), caller);
    }

    /** Like {@link #request}, offline, with these settings. */
    private CheckRequest offline(SbomSource sbom, Path configFile, String failOn, URI securityTxtUrl,
                                 String productName, String productVersion) {
        return new CheckRequest(sbom, dir, configFile, failOn, securityTxtUrl, null, productName, productVersion,
                null, false, true, Duration.ofSeconds(30), cli.cacheDir(), feeds(), Caller.human(null));
    }

    private Path sbomFile() {
        return TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
    }

    @Test
    void aGivenPathIsLoadedWithoutARequestThenChecked() {
        Path sbom = sbomFile();

        CheckRun.Loaded loaded = CheckRun.load(request(new SbomSource.Given(sbom.toString()), Caller.human(null)));

        assertThat(loaded.sbomName()).isEqualTo(sbom.toString());
        assertThat(cli.server().requests()).isEmpty();

        Report report = loaded.run(CLOCK);

        assertThat(report.sbom().path()).isEqualTo(sbom.toString());
        assertThat(report.sbom().componentCount()).isEqualTo(loaded.componentCount()).isPositive();
        assertThat(report.result().exitCode()).isEqualTo(1);
        assertThat(report.findings())
                .anyMatch(f -> f.kind() == FindingKind.EXPLOITED && f.id().equals("CVE-2021-44228"));
        assertThat(report.caller()).isEqualTo(Caller.human(null));
        assertThat(report.agentNotes()).isEmpty();
        assertThat(cli.server().requests()).anyMatch(r -> r.path().equals("/v1/querybatch"));
    }

    @Test
    void anAgentCallerIsRecordedAndGetsTheAgentNotes() {
        Caller agent = Caller.agent("test-client", "mcp");

        Report report = CheckRun.load(request(new SbomSource.Given(sbomFile().toString()), agent)).run(CLOCK);

        assertThat(report.caller()).isEqualTo(agent);
        assertThat(report.agentNotes()).containsExactlyElementsOf(AgentNotes.STANDARD);
        assertThat(report.regulatoryNote()).isEqualTo(RegulatoryNote.standard());
    }

    @Test
    void discoveryNamesTheSbomItFound() {
        Path sbom = sbomFile();
        List<Path> announced = new ArrayList<>();

        CheckRun.Loaded loaded = CheckRun.load(request(new SbomSource.Discover(), Caller.human(null)), announced::add);

        assertThat(announced).containsExactly(sbom);
        assertThat(loaded.sbomName()).isEqualTo(sbom.toString());
        assertThat(loaded.run(CLOCK).sbom().path()).isEqualTo(sbom.toString());
    }

    @Test
    void theFoundSbomIsReadAfterItIsNamed() {
        Path sbom = sbomFile();

        // What the file holds when check names it is what is read: here, nothing.
        assertThatThrownBy(() -> CheckRun.load(request(new SbomSource.Discover(), Caller.human(null)), found -> {
            try {
                Files.writeString(found, "");
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        })).isInstanceOfSatisfying(WitnyxException.class, e -> {
            assertThat(e.code()).isEqualTo(ErrorCode.SBOM_PARSE);
            assertThat(e.getMessage()).isEqualTo(sbom + " is empty.");
        });
    }

    @Test
    void aFileInTheRepositoryIsReadAndNamedByItsPath() {
        Path sbom = sbomFile();

        CheckRun.Loaded loaded = CheckRun.load(request(new SbomSource.InRepository(dir, sbom), Caller.human(null)));

        assertThat(loaded.sbomName()).isEqualTo(sbom.toString());
        assertThat(loaded.run(CLOCK).sbom().path()).isEqualTo(sbom.toString());
    }

    /** Skips the test where the file system cannot make symbolic links. */
    private static void link(Path link, Path target) {
        try {
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }
    }

    /**
     * An MCP tool checks its sbom argument against its root, then reads it (Plan 5 ruling 12). A link swapped in
     * after that check, for the file or for a folder on the way to it, must not lead outside the root.
     */
    @Test
    void aLinkSwappedInAfterTheCheckIsNotFollowed(@TempDir Path outside) throws IOException {
        Files.writeString(outside.resolve("bom.json"), "s3cr3t-token");
        Path file = sbomFile();
        Path target = Files.createDirectories(dir.resolve("target"));
        Path nested = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", target, "bom.json");
        // Both were regular files inside the root when the tool checked them; now they lead outside it.
        Files.delete(file);
        link(file, outside.resolve("bom.json"));
        Files.move(target, dir.resolve("target-moved"));
        link(target, outside);

        for (Path swapped : List.of(file, nested)) {
            assertThatThrownBy(() -> CheckRun.load(
                    request(new SbomSource.InRepository(dir, swapped), Caller.human(null))))
                    .isInstanceOfSatisfying(WitnyxException.class, e -> {
                        assertThat(e.code()).isEqualTo(ErrorCode.SBOM_NOT_FOUND);
                        assertThat(e.getMessage())
                                .isEqualTo(swapped + " resolves outside the repository, so it was not read.")
                                .doesNotContain("s3cr3t");
                    });
        }
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void bytesAreNamedByTheirLabelAndGetNoPath() {
        byte[] bytes = TestResources.text("/sboms/cyclonedx-1.6-minimal.json").getBytes(StandardCharsets.UTF_8);

        CheckRun.Loaded loaded = CheckRun.load(
                request(new SbomSource.Bytes(bytes, "standard input"), Caller.human(null)));

        assertThat(loaded.sbomName()).isNull();
        assertThat(loaded.run(CLOCK).sbom().path()).isNull();
        assertThatThrownBy(() -> CheckRun.load(
                request(new SbomSource.Bytes(new byte[0], "standard input"), Caller.human(null))))
                .hasMessage("standard input is empty.");
    }

    /** The config file, the security.txt URL, the rules, then the SBOM: the first wrong one is the error. */
    @Test
    void theSettingsAreCheckedInOrderBeforeTheSbom() {
        SbomSource missing = new SbomSource.Given(dir.resolve("missing.json").toString());
        Path missingConfig = dir.resolve("missing.yml");
        URI plainHttp = URI.create("http://example.com/.well-known/security.txt");

        assertThatThrownBy(() -> CheckRun.load(offline(missing, missingConfig, "sometimes", plainHttp, null, null)))
                .hasMessage("Config file not found: " + missingConfig + ".");
        assertThatThrownBy(() -> CheckRun.load(offline(missing, null, "sometimes", plainHttp, null, null)))
                .hasMessage("security.txt URL must use https: " + plainHttp);
        assertThatThrownBy(() -> CheckRun.load(offline(missing, null, "sometimes", null, null, null)))
                .hasMessage("Unknown value 'sometimes' in --fail-on.");
        assertThatThrownBy(() -> CheckRun.load(offline(missing, null, null, null, null, null)))
                .hasMessage("SBOM file not found: " + dir.resolve("missing.json"));
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void theRulesComeFromFailOnThenTheConfigThenTheDefault() throws IOException {
        SbomSource sbom = new SbomSource.Given(sbomFile().toString());

        assertThat(CheckRun.load(offline(sbom, null, null, null, null, null)).run(CLOCK).result().failOn())
                .containsExactly("exploited");
        Files.writeString(dir.resolve(".witnyx.yml"), "version: 1\nfailOn: [none]\n");
        assertThat(CheckRun.load(offline(sbom, null, " ", null, null, null)).run(CLOCK).result().failOn())
                .containsExactly("none");
        assertThat(CheckRun.load(offline(sbom, null, "eol", null, null, null)).run(CLOCK).result().failOn())
                .containsExactly("eol");
    }

    @Test
    void aProductNameOrVersionGivenBeatsTheConfig() throws IOException {
        Path config = Files.writeString(dir.resolve("other.yml"),
                "version: 1\nproduct:\n  name: shop-backend\n  version: \"9.9\"\n");
        SbomSource sbom = new SbomSource.Given(sbomFile().toString());

        Report report = CheckRun.load(offline(sbom, config, null, null, "shop", " ")).run(CLOCK);

        assertThat(report.product().name()).isEqualTo("shop");
        assertThat(report.product().version()).isEqualTo("9.9");
    }

    @Test
    void offlineSendsNoRequest() {
        Report report = CheckRun.load(offline(new SbomSource.Given(sbomFile().toString()), null, null, null, null,
                null)).run(CLOCK);

        assertThat(report.result().complete()).isFalse();
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void feedUrlsArePublicByDefaultAndLoopbackOnlyWhenGiven() {
        assertThat(FeedUrls.of(null, null, null, null)).isEqualTo(FeedUrls.defaults());
        assertThat(FeedUrls.defaults()).isEqualTo(new FeedUrls(OsvClient.DEFAULT_BASE, KevClient.DEFAULT_URL,
                EuvdClient.DEFAULT_URL, EolClient.DEFAULT_URL));
        URI local = URI.create("http://127.0.0.1:8080/");
        assertThat(FeedUrls.of(local, null, null, null).osv()).isEqualTo(local);
        URI elsewhere = URI.create("https://example.com/feed.json");
        assertThatThrownBy(() -> FeedUrls.of(null, elsewhere, elsewhere, null))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage())
                            .isEqualTo("--kev-url accepts only a loopback address; it exists for tests.");
                });
    }

    /**
     * Issue #9: an MCP tool words the hints for an SBOM it cannot find or will not read, since - is a file name there.
     * The hints reach discovery, the loader and the read that waits for the SBOM.
     */
    @Test
    void theCallerWordsTheHintsForAnSbomItCannotFindOrRead() throws IOException {
        SbomHints hints = TestSbomHints.TOOL;
        Path folder = Files.createDirectories(dir.resolve("folder.cdx.json"));
        Path bom = dir.resolve("bom.json");

        assertThatThrownBy(() -> CheckRun.load(request(new SbomSource.InRepository(dir, folder), Caller.human(null)),
                hints, found -> {
                })).isInstanceOfSatisfying(WitnyxException.class, e -> assertThat(e.hint()).isEqualTo(hints.notRead()));
        Files.delete(folder);
        assertThatThrownBy(() -> CheckRun.load(request(new SbomSource.Discover(), Caller.human(null)), hints,
                found -> {
                })).isInstanceOfSatisfying(WitnyxException.class,
                e -> assertThat(e.hint()).isEqualTo(hints.none() + " " + SbomLoader.GENERATE_HINT));
        assertThatThrownBy(() -> CheckRun.readInRepository(dir, bom, Duration.ofMillis(200), hints, (repo, file) -> {
            try {
                Thread.sleep(Duration.ofSeconds(30));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return null;
        })).isInstanceOfSatisfying(WitnyxException.class, e -> {
            assertThat(e.code()).isEqualTo(ErrorCode.TIMEOUT);
            assertThat(e.hint()).isEqualTo(hints.notRead());
        });
    }

    /**
     * The race the regular-file check cannot close (Plan 4A follow-up T2-3): a FIFO swapped in after the check and
     * before the open. The reader here opens the FIFO the way the swap would make it, and blocks.
     */
    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void aFifoInPlaceOfTheFoundSbomTimesOutInsteadOfBlocking() throws IOException {
        SbomInputTest.assumeFifos(dir);
        Path fifo = SbomInputTest.mkfifo(dir.resolve("bom.json"));
        long started = System.nanoTime();

        try {
            assertThatThrownBy(() -> CheckRun.readInRepository(dir, fifo, Duration.ofSeconds(1),
                    SbomHints.COMMAND_LINE, (repo, file) -> new SbomLoader().load(file)))
                    .isInstanceOfSatisfying(WitnyxException.class, e -> {
                        assertThat(e.code()).isEqualTo(ErrorCode.TIMEOUT);
                        assertThat(e.getMessage()).isEqualTo(fifo + " could not be read within 1 second.");
                        assertThat(e.hint()).isEqualTo("A found SBOM is read only when it is a regular file inside "
                                + "the repository. Pass the SBOM's path, or - to read it from standard input.");
                        assertThat(e.retryable()).isFalse();
                    });
            assertThat(Duration.ofNanos(System.nanoTime() - started))
                    .isBetween(Duration.ofSeconds(1), Duration.ofSeconds(5));
        } finally {
            release(fifo);
        }
    }

    /**
     * Opens the FIFO for writing and closes it, on a daemon thread, so the reader still blocked on it sees the end of
     * the file and its thread ends.
     */
    private static void release(Path fifo) {
        Thread.ofPlatform().daemon().start(() -> {
            try (OutputStream out = Files.newOutputStream(fifo)) {
                out.flush();
            } catch (IOException e) {
                // nothing left to release
            }
        });
    }
}
