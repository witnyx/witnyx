package com.witnyx.core.feeds.euvd;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.feeds.CachedFeed;
import com.witnyx.core.feeds.Deadline;
import com.witnyx.core.feeds.FeedException;
import com.witnyx.core.feeds.FileCache;
import com.witnyx.core.feeds.HttpTransport;
import com.witnyx.core.json.JsonFields;

import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Loads ENISA's consolidated exploited list (spike S1): one download, fresh for 24 h, with a copy up to 7 days old
 * used when the download fails. A download is used only if every entry is well formed, no CVE repeats, and it is
 * not suspiciously small; a partial list is never used.
 */
public final class EuvdClient {

    public static final URI DEFAULT_URL = URI.create("https://euvdservices.enisa.europa.eu/api/kev/dump");
    public static final String CACHE_KEY = "enisa-euvd-kev.json";
    public static final int DEFAULT_MIN_ENTRIES = 1000;
    static final Duration FRESH = Duration.ofHours(24);
    static final Duration STALE_LIMIT = Duration.ofDays(7);
    /** The largest download read: 16 MiB, against about 0.3 MB today (Plan 4A ruling 7). */
    static final int MAX_BYTES = 16 * 1024 * 1024;

    private static final Pattern CVE = Pattern.compile("CVE-\\d{4}-\\d{4,}", Pattern.CASE_INSENSITIVE);
    private static final Pattern EUVD = Pattern.compile("EUVD-\\d{4}-\\d+");

    private final URI url;
    private final CachedFeed<EuvdIndex> feed;
    private final int minEntries;
    private final ObjectMapper mapper = new ObjectMapper();

    public EuvdClient(HttpTransport http, URI url, FileCache cache, Clock clock) {
        this(http, url, cache, clock, DEFAULT_MIN_ENTRIES);
    }

    public EuvdClient(HttpTransport http, URI url, FileCache cache, Clock clock, int minEntries) {
        this.url = url;
        this.feed = new CachedFeed<>(http, url, cache, CACHE_KEY, clock, FRESH, STALE_LIMIT, "ENISA", MAX_BYTES);
        this.minEntries = minEntries;
    }

    public EuvdIndex load(boolean offline, Deadline deadline) throws FeedException {
        return feed.load(offline, deadline, this::parse).resolve(EuvdIndex::withFallbackReason);
    }

    /** Downloads the list whatever the age of the cached copy, and caches it (Plan 3B ruling 14). */
    public EuvdIndex refresh(Deadline deadline) throws FeedException {
        return feed.refresh(deadline, this::parse);
    }

    private EuvdIndex parse(String body, Instant fetchedAt, boolean fromCache) throws FeedException {
        JsonNode root;
        try {
            root = mapper.readTree(body);
        } catch (IOException e) {
            throw new FeedException(url, "ENISA data is not valid JSON: " + e.getMessage(), false, null);
        }
        if (root == null || !root.isArray()) {
            throw new FeedException(url, "ENISA data is not a JSON array", false, null);
        }
        Map<String, EuvdEntry> byCve = new HashMap<>();
        for (JsonNode node : root) {
            String cve = JsonFields.textOrNull(node, "cveId");
            String euvd = JsonFields.textOrNull(node, "euvdId");
            if (cve == null || euvd == null || !CVE.matcher(cve).matches() || !EUVD.matcher(euvd).matches()) {
                throw new FeedException(url, "ENISA data has an entry without a valid cveId and euvdId", false, null);
            }
            String key = cve.toUpperCase(Locale.ROOT);
            EuvdEntry entry = new EuvdEntry(key, euvd, JsonFields.textOrNull(node, "dateAdded"),
                    JsonFields.texts(node.path("sources")));
            if (byCve.put(key, entry) != null) {
                throw new FeedException(url, "ENISA data lists " + key + " twice", false, null);
            }
        }
        if (byCve.size() < minEntries) {
            throw new FeedException(url, "ENISA data has only " + byCve.size() + " entries; expected at least "
                    + minEntries, false, null);
        }
        return new EuvdIndex(byCve, fetchedAt, fromCache, null);
    }
}
