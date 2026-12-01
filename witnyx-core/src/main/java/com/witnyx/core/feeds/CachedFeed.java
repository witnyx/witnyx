package com.witnyx.core.feeds;

import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.function.BiFunction;

/**
 * One public data file kept in the on-disk cache. It is used without downloading while younger than {@code fresh}
 * (or at any age when offline). When a download fails, a cached copy up to {@code staleLimit} old is used and the
 * reason is kept. A cached copy that cannot be parsed counts as missing. A failed download is never cached.
 */
public final class CachedFeed<T> {

    /** Parses a downloaded or cached body; throws when the data is unusable. */
    @FunctionalInterface
    public interface Parser<T> {
        T parse(String body, Instant fetchedAt, boolean fromCache) throws FeedException;
    }

    /** The parsed data, and why a stale cached copy was used (null when it was not). */
    public record Loaded<T>(T value, String fallbackReason) {

        /** The value, with the fallback reason attached by {@code withFallbackReason} when a stale copy was used. */
        public T resolve(BiFunction<T, String, T> withFallbackReason) {
            return fallbackReason == null ? value : withFallbackReason.apply(value, fallbackReason);
        }
    }

    private final HttpTransport http;
    private final URI url;
    private final FileCache cache;
    private final String cacheKey;
    private final Clock clock;
    private final Duration fresh;
    private final Duration staleLimit;
    private final String label;
    private final int maxBytes;

    /**
     * @param label    how error messages name the data, e.g. "CISA KEV" or "ENISA"
     * @param maxBytes the largest download read (Plan 4A ruling 7); a larger one fails like any other download
     */
    public CachedFeed(HttpTransport http, URI url, FileCache cache, String cacheKey, Clock clock, Duration fresh,
                      Duration staleLimit, String label, int maxBytes) {
        this.http = http;
        this.url = url;
        this.cache = cache;
        this.cacheKey = cacheKey;
        this.clock = clock;
        this.fresh = fresh;
        this.staleLimit = staleLimit;
        this.label = label;
        this.maxBytes = maxBytes;
    }

    public Loaded<T> load(boolean offline, Deadline deadline, Parser<T> parser) throws FeedException {
        Optional<FileCache.Entry> cached = cache.read(cacheKey);
        boolean unusable = false;
        if (cached.isPresent() && (offline || cached.get().age(clock).compareTo(fresh) < 0)) {
            Optional<T> usable = parseCached(cached.get(), parser);
            if (usable.isPresent()) {
                return new Loaded<>(usable.get(), null);
            }
            // An unreadable cache is treated as absent.
            cached = Optional.empty();
            unusable = true;
        }
        if (offline) {
            throw new FeedException(url, (unusable ? "No usable cached " : "No cached ") + label
                    + " data available for offline use", false, null);
        }
        try {
            String body = http.get(url, deadline, HttpTransport.JSON, maxBytes);
            T value = parser.parse(body, clock.instant(), false);
            cache.write(cacheKey, body);
            return new Loaded<>(value, null);
        } catch (FeedException e) {
            if (cached.isPresent() && cached.get().age(clock).compareTo(staleLimit) <= 0) {
                Optional<T> stale = parseCached(cached.get(), parser);
                if (stale.isPresent()) {
                    return new Loaded<>(stale.get(), e.getMessage());
                }
            }
            throw e;
        }
    }

    /**
     * Downloads and parses the data whatever the age of the cached copy, then stores it ({@code cache update}, Plan
     * 3B ruling 14). The body is stored only after it parses, so a failed download, an unusable body or a failed
     * write leaves the cached copy as it was.
     */
    public T refresh(Deadline deadline, Parser<T> parser) throws FeedException {
        String body = http.get(url, deadline, HttpTransport.JSON, maxBytes);
        T value = parser.parse(body, clock.instant(), false);
        try {
            cache.store(cacheKey, body);
        } catch (IOException e) {
            throw new FeedException(url, "Could not save the " + label + " data in " + cache.dir() + ": "
                    + e.getMessage(), false, null);
        }
        return value;
    }

    private static <T> Optional<T> parseCached(FileCache.Entry entry, Parser<T> parser) {
        try {
            return Optional.of(parser.parse(entry.content(), entry.fetchedAt(), true));
        } catch (FeedException e) {
            return Optional.empty();
        }
    }
}
