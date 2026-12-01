package com.witnyx.core.feeds;

import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;

/** Best-effort on-disk cache for public data. A file's modification time is its fetch time. */
public final class FileCache {

    /** Files dated this far in the future still count as new (clocks on CI runners drift). */
    static final Duration CLOCK_SKEW = Duration.ofMinutes(5);

    /** The age of a file dated further in the future: it is never fresh and never a usable fallback. */
    public static final Duration FOREVER = Duration.ofDays(365_000);

    public record Entry(String content, Instant fetchedAt) {

        /** How old the entry is. A file dated in the future counts as new within the clock skew, else as infinitely old. */
        public Duration age(Clock clock) {
            Duration age = Duration.between(fetchedAt, clock.instant());
            if (!age.isNegative()) {
                return age;
            }
            return age.negated().compareTo(CLOCK_SKEW) <= 0 ? Duration.ZERO : FOREVER;
        }
    }

    private final Path dir;

    public FileCache(Path dir) {
        this.dir = dir;
    }

    public Optional<Entry> read(String key) {
        Path file = dir.resolve(key);
        try {
            if (!Files.isRegularFile(file)) {
                return Optional.empty();
            }
            return Optional.of(new Entry(Files.readString(file), Files.getLastModifiedTime(file).toInstant()));
        } catch (IOException e) {
            return Optional.empty();
        }
    }

    /** Like {@link #store}, but a failure is ignored: the cache is an optimisation and never fails a check. */
    public void write(String key, String content) {
        try {
            store(key, content);
        } catch (IOException e) {
            // The cache is an optimisation; failing to write it never fails a check.
        }
    }

    /**
     * Saves {@code content} under {@code key}: a temporary file in the cache folder, then a move over the old copy.
     * When anything fails, the old copy is unchanged and no temporary file is left behind.
     */
    public void store(String key, String content) throws IOException {
        Files.createDirectories(dir);
        Path tmp = Files.createTempFile(dir, key, ".tmp");
        try {
            Files.writeString(tmp, content);
            try {
                Files.move(tmp, dir.resolve(key), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, dir.resolve(key), StandardCopyOption.REPLACE_EXISTING);
            }
            tmp = null;
        } finally {
            if (tmp != null) {
                try {
                    Files.deleteIfExists(tmp);
                } catch (IOException ignored) {
                    // Nothing more can be done; the next write replaces it.
                }
            }
        }
    }

    /** When the copy under {@code key} was fetched: its modification time. Empty when there is no such file. */
    public Optional<Instant> fetchedAt(String key) {
        Path file = dir.resolve(key);
        try {
            return Files.isRegularFile(file)
                    ? Optional.of(Files.getLastModifiedTime(file).toInstant())
                    : Optional.empty();
        } catch (IOException e) {
            return Optional.empty();
        }
    }

    /** The cache folder. */
    public Path dir() {
        return dir;
    }

    /** $XDG_CACHE_HOME/witnyx, else the platform's usual cache folder. */
    public static Path defaultDir() {
        String xdg = System.getenv("XDG_CACHE_HOME");
        if (xdg != null && !xdg.isBlank()) {
            return Path.of(xdg, "witnyx");
        }
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String home = System.getProperty("user.home");
        if (os.contains("win")) {
            String local = System.getenv("LOCALAPPDATA");
            return Path.of(local != null ? local : home, "witnyx", "cache");
        }
        if (os.contains("mac")) {
            return Path.of(home, "Library", "Caches", "witnyx");
        }
        return Path.of(home, ".cache", "witnyx");
    }
}
