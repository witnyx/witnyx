package com.witnyx.core.feeds.kev;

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

/** Loads CISA's KEV catalogue: fresh for 24 h; a copy up to 7 days old is used when the download fails. */
public final class KevClient {

    public static final URI DEFAULT_URL =
            URI.create("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
    public static final String CACHE_KEY = "cisa-kev.json";

    static final Duration FRESH = Duration.ofHours(24);
    static final Duration STALE_LIMIT = Duration.ofDays(7);
    /** The largest download read: 16 MiB, against about 1.8 MB today (Plan 4A ruling 7). */
    static final int MAX_BYTES = 16 * 1024 * 1024;

    private final URI url;
    private final CachedFeed<KevCatalog> feed;
    private final ObjectMapper mapper = new ObjectMapper();

    public KevClient(HttpTransport http, URI url, FileCache cache, Clock clock) {
        this.url = url;
        this.feed = new CachedFeed<>(http, url, cache, CACHE_KEY, clock, FRESH, STALE_LIMIT, "CISA KEV", MAX_BYTES);
    }

    public KevCatalog load(boolean offline) throws FeedException {
        return load(offline, Deadline.NONE);
    }

    public KevCatalog load(boolean offline, Deadline deadline) throws FeedException {
        return feed.load(offline, deadline, this::parse).resolve(KevCatalog::withFallbackReason);
    }

    /** Downloads the catalogue whatever the age of the cached copy, and caches it (Plan 3B ruling 14). */
    public KevCatalog refresh(Deadline deadline) throws FeedException {
        return feed.refresh(deadline, this::parse);
    }

    private KevCatalog parse(String body, Instant fetchedAt, boolean fromCache) throws FeedException {
        JsonNode root;
        try {
            root = mapper.readTree(body);
        } catch (IOException e) {
            throw new FeedException(url, "CISA KEV data is not valid JSON: " + e.getMessage(), false, null);
        }
        JsonNode vulnerabilities = root == null ? null : root.get("vulnerabilities");
        if (vulnerabilities == null || !vulnerabilities.isArray()) {
            throw new FeedException(url, "CISA KEV data has no \"vulnerabilities\" list", false, null);
        }
        Map<String, KevEntry> byCve = new HashMap<>();
        for (JsonNode v : vulnerabilities) {
            String cve = JsonFields.textOrNull(v, "cveID");
            if (cve == null) {
                continue;
            }
            String id = cve.toUpperCase(Locale.ROOT);
            byCve.put(id, new KevEntry(id, JsonFields.textOrNull(v, "dateAdded"),
                    "Known".equalsIgnoreCase(JsonFields.textOrNull(v, "knownRansomwareCampaignUse"))));
        }
        return new KevCatalog(byCve, JsonFields.textOrNull(root, "catalogVersion"), fetchedAt, fromCache);
    }
}
