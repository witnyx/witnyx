package com.witnyx.core.feeds;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FileCacheTest {

    private static final Instant NOW = Instant.parse("2026-11-14T09:12:03Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

    @TempDir
    Path dir;

    @Test
    void writesAndReadsBack() {
        FileCache cache = new FileCache(dir);

        cache.write("data.json", "{}");

        assertThat(cache.read("data.json")).hasValueSatisfying(e -> assertThat(e.content()).isEqualTo("{}"));
    }

    @Test
    void leavesNoTempFileWhenAWriteFails() throws IOException {
        Path blocked = dir.resolve("data.json");
        Files.createDirectories(blocked.resolve("inside"));

        new FileCache(dir).write("data.json", "{}");

        try (Stream<Path> files = Files.list(dir)) {
            assertThat(files.map(p -> p.getFileName().toString())).noneMatch(name -> name.endsWith(".tmp"));
        }
    }

    @Test
    void aFileFromTheLastFewMinutesOfClockSkewCountsAsNew() throws IOException {
        FileCache.Entry entry = entryDated(NOW.plus(Duration.ofMinutes(4)));

        assertThat(entry.age(CLOCK)).isEqualTo(Duration.ZERO);
    }

    @Test
    void aFileDatedFurtherInTheFutureNeverCountsAsFresh() throws IOException {
        FileCache.Entry entry = entryDated(NOW.plus(Duration.ofHours(2)));

        assertThat(entry.age(CLOCK)).isEqualTo(FileCache.FOREVER);
    }

    @Test
    void reportsTheAgeOfAnOrdinaryFile() throws IOException {
        FileCache.Entry entry = entryDated(NOW.minus(Duration.ofHours(3)));

        assertThat(entry.age(CLOCK)).isEqualTo(Duration.ofHours(3));
    }

    private FileCache.Entry entryDated(Instant modified) throws IOException {
        Path file = dir.resolve("dated.json");
        Files.writeString(file, "{}");
        Files.setLastModifiedTime(file, FileTime.from(modified));
        return new FileCache(dir).read("dated.json").orElseThrow();
    }

    @Test
    void storeWritesAndReplacesACopy() throws IOException {
        FileCache cache = new FileCache(dir.resolve("nested"));

        cache.store("data.json", "{\"a\":1}");
        cache.store("data.json", "{\"a\":2}");

        assertThat(dir.resolve("nested").resolve("data.json")).hasContent("{\"a\":2}");
    }

    @Test
    void storeThrowsWhenItCannotWriteAndLeavesNoTempFile() throws IOException {
        Files.createDirectories(dir.resolve("data.json").resolve("inside"));

        assertThatThrownBy(() -> new FileCache(dir).store("data.json", "{}")).isInstanceOf(IOException.class);
        try (Stream<Path> files = Files.list(dir)) {
            assertThat(files.map(p -> p.getFileName().toString())).noneMatch(name -> name.endsWith(".tmp"));
        }
    }

    @Test
    void fetchedAtIsTheModificationTimeOfTheCopy() throws IOException {
        Path file = dir.resolve("data.json");
        Files.writeString(file, "{}");
        Files.setLastModifiedTime(file, FileTime.from(NOW.minus(Duration.ofHours(5))));

        assertThat(new FileCache(dir).fetchedAt("data.json")).hasValue(NOW.minus(Duration.ofHours(5)));
    }

    @Test
    void fetchedAtIsEmptyWithoutACopy() throws IOException {
        Files.createDirectories(dir.resolve("folder.json"));

        assertThat(new FileCache(dir).fetchedAt("missing.json")).isEmpty();
        assertThat(new FileCache(dir).fetchedAt("folder.json")).isEmpty();
    }

    @Test
    void dirIsTheFolderItWasGiven() {
        assertThat(new FileCache(dir).dir()).isEqualTo(dir);
    }
}
