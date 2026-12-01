package com.witnyx.cli;

import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.feeds.CachedSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import picocli.CommandLine;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

class VersionCommandTest {

    private static final Instant NOW = Instant.parse("2026-11-15T12:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

    @TempDir
    Path dir;

    private final StringWriter out = new StringWriter();
    private final StringWriter err = new StringWriter();

    /** Runs with the clock fixed at NOW. CliHarness.run builds its own command line, so it cannot set the clock. */
    private int run(String... args) {
        CommandLine cmd = Main.commandLine(CliHarness.plain());
        VersionCommand version = cmd.getSubcommands().get("version").getCommand();
        version.clock = CLOCK;
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(err));
        return cmd.execute(args);
    }

    private void cached(CachedSource source, Duration age) throws IOException {
        Path file = dir.resolve(source.cacheKey());
        Files.writeString(file, "{}");
        Files.setLastModifiedTime(file, FileTime.from(NOW.minus(age)));
    }

    @Test
    void printsTheVersionTheCacheFolderAndTheAgeOfEachSource() throws IOException {
        cached(CachedSource.CISA_KEV, Duration.ofMinutes(30));
        cached(CachedSource.ENDOFLIFE_DATE, Duration.ofDays(3));

        assertThat(run("version", "--cache-dir", dir.toString())).isZero();
        assertThat(out.toString().lines()).containsExactly(
                "witnyx " + WitnyxVersion.get(),
                "Cache folder: " + dir,
                "cisa-kev: less than an hour old",
                "enisa-euvd: not cached",
                "endoflife-date: 3 days old");
        assertThat(err.toString()).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
            "PT0S, less than an hour old",
            "PT59M59S, less than an hour old",
            "PT1H, 1 hour old",
            "PT5H, 5 hours old",
            "PT47H59M, 47 hours old",
            "PT48H, 2 days old",
            "P30D, 30 days old",
            "-PT4M, less than an hour old",
            "-PT2H, dated in the future"})
    void describesTheAgeOfACopy(String age, String expected) {
        assertThat(VersionCommand.age(NOW.minus(Duration.parse(age)), CLOCK)).isEqualTo(expected);
    }

    @Test
    void anEmptyCacheSaysNotCached() {
        assertThat(run("version", "--cache-dir", dir.resolve("none").toString())).isZero();
        assertThat(out.toString().lines()).endsWith(
                "cisa-kev: not cached", "enisa-euvd: not cached", "endoflife-date: not cached");
    }

    @Test
    void aHostileCacheFolderNameIsEscaped() {
        Path hostile = dir.resolve("cache" + (char) 0x202E + "lmth.exe");

        assertThat(run("version", "--cache-dir", hostile.toString())).isZero();
        assertThat(out.toString()).doesNotContain(String.valueOf((char) 0x202E))
                .containsIgnoringCase("cache" + "\\" + "u202e" + "lmth.exe")
                .contains("cisa-kev: not cached");
    }

    @Test
    void hasHelp() {
        assertThat(run("version", "--help")).isZero();
        assertThat(out.toString()).contains("--cache-dir");
    }
}
