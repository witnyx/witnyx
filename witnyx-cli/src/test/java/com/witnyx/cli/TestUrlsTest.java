package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The hidden test URL options accept only loopback hosts (Plan 4A ruling 2). */
class TestUrlsTest {

    private static final List<String> CHECK_OPTIONS = List.of("--osv-url", "--kev-url", "--euvd-url", "--eol-url");
    private static final List<String> CACHE_OPTIONS = List.of("--kev-url", "--euvd-url", "--eol-url");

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

    private static String message(String option) {
        return option + " accepts only a loopback address; it exists for tests.";
    }

    private static String hint(String option) {
        return "Leave out " + option + "; without it Witnyx uses the public service.";
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost:8080/", "http://LocalHost/kev.json", "http://127.0.0.1:1234/",
            "http://127.5.6.7/", "http://[::1]:8080/v1/"})
    void acceptsALoopbackHost(String url) {
        URI uri = URI.create(url);

        assertThat(TestUrls.requireLoopback("--osv-url", uri)).isSameAs(uri);
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://api.osv.dev", "https://example.com/kev.json", "http://10.0.0.1/",
            "http://192.168.1.10:8080/", "http://0.0.0.0/", "http://[fe80::1]/", "http://localhost.example.com/",
            "http://127.0.0.1.example.com/", "file:///tmp/kev.json"})
    void refusesAnyOtherHost(String url) {
        assertThatThrownBy(() -> TestUrls.requireLoopback("--kev-url", URI.create(url)))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo(message("--kev-url"));
                    assertThat(e.hint()).isEqualTo(hint("--kev-url"));
                    assertThat(e.retryable()).isFalse();
                });
    }

    @Test
    void theMessageNamesTheOptionGiven() {
        for (String option : CHECK_OPTIONS) {
            assertThatThrownBy(() -> TestUrls.requireLoopback(option, URI.create("https://example.com/")))
                    .hasMessage(message(option));
        }
    }

    @Test
    void aHostIsParsedAsALiteralWithOrWithoutBrackets() {
        assertThat(TestUrls.isLoopback("::1")).isTrue();
        assertThat(TestUrls.isLoopback("[::1]")).isTrue();
        assertThat(TestUrls.isLoopback("127.0.0.1")).isTrue();
        assertThat(TestUrls.isLoopback("10.0.0.1")).isFalse();
        assertThat(TestUrls.isLoopback(null)).isFalse();
    }

    @Test
    void anOptionNotGivenIsThePublicDefault() {
        URI standard = URI.create("https://api.osv.dev");

        assertThat(TestUrls.orDefault("--osv-url", null, standard)).isSameAs(standard);
    }

    /**
     * {@code command}, the cache, and each of {@code options} on the harness's stub, except {@code elsewhere}, which
     * names 0.0.0.0: not a loopback address, and a request to it would not leave this machine either.
     */
    private String[] args(List<String> command, List<String> options, String elsewhere) {
        List<String> args = new ArrayList<>(command);
        args.addAll(List.of("--cache-dir", cli.cacheDir().toString()));
        for (String option : options) {
            args.add(option);
            args.add(option.equals(elsewhere) ? "http://0.0.0.0:" + cli.server().baseUri().getPort() + "/"
                    : cli.server().baseUri().toString());
        }
        return args.toArray(String[]::new);
    }

    @Test
    void checkRefusesEachTestUrlOptionOffLoopback() {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

        for (String option : CHECK_OPTIONS) {
            CliHarness.Run run = cli.run(args(List.of("check", sbom.toString(), "--repo-dir", dir.toString()),
                    CHECK_OPTIONS, option));

            assertThat(run.exitCode()).as(option).isEqualTo(2);
            assertThat(run.err().lines()).as(option)
                    .containsExactly("error WX-CONFIG: " + message(option), "hint: " + hint(option));
            assertThat(run.out()).as(option).isEmpty();
        }
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void inAgentModeTheRefusalIsTheErrorDocument() throws IOException {
        Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

        CliHarness.Run run = cli.run(CliHarness.env(Map.of("CLAUDECODE", "1")),
                args(List.of("check", sbom.toString(), "--repo-dir", dir.toString()), CHECK_OPTIONS, "--osv-url"));

        assertThat(run.exitCode()).isEqualTo(2);
        JsonNode error = AgentModeTest.onlyDocument(run.out()).path("error");
        assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(error.path("message").asText()).isEqualTo(message("--osv-url"));
        assertThat(run.err().lines()).containsExactly("witnyx: error WX-CONFIG: " + message("--osv-url"));
        assertThat(cli.server().requests()).isEmpty();
    }

    @Test
    void cacheUpdateRefusesEachTestUrlOptionOffLoopback() {
        for (String option : CACHE_OPTIONS) {
            CliHarness.Run run = cli.run(args(List.of("cache", "update"), CACHE_OPTIONS, option));

            assertThat(run.exitCode()).as(option).isEqualTo(2);
            assertThat(run.err().lines()).as(option)
                    .containsExactly("error WX-CONFIG: " + message(option), "hint: " + hint(option));
            assertThat(run.out()).as(option).isEmpty();
        }
        assertThat(cli.server().requests()).isEmpty();
        assertThat(cli.cacheDir()).doesNotExist();
    }
}
