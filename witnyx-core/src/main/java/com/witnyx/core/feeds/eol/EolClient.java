package com.witnyx.core.feeds.eol;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.feeds.CachedFeed;
import com.witnyx.core.feeds.Deadline;
import com.witnyx.core.feeds.FeedException;
import com.witnyx.core.feeds.FileCache;
import com.witnyx.core.feeds.HttpTransport;
import com.witnyx.core.json.JsonFields;
import com.witnyx.core.sbom.Purl;

import java.io.IOException;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Loads every endoflife.date product in one request (spike S2): fresh for 24 h, with a copy up to 7 days old used
 * when the download fails. Only schema 1.x is accepted; unknown fields are ignored.
 */
public final class EolClient {

    public static final URI DEFAULT_URL = URI.create("https://endoflife.date/api/v1/products/full");
    public static final String CACHE_KEY = "endoflife-products-full.json";
    static final Duration FRESH = Duration.ofHours(24);
    static final Duration STALE_LIMIT = Duration.ofDays(7);
    /** The largest download read: 32 MiB, against about 3.0 MB today (Plan 4A ruling 7). */
    static final int MAX_BYTES = 32 * 1024 * 1024;

    private final URI url;
    private final CachedFeed<EolCatalog> feed;
    private final ObjectMapper mapper = new ObjectMapper();

    public EolClient(HttpTransport http, URI url, FileCache cache, Clock clock) {
        this.url = url;
        this.feed = new CachedFeed<>(http, url, cache, CACHE_KEY, clock, FRESH, STALE_LIMIT, "end-of-life",
                MAX_BYTES);
    }

    public EolCatalog load(boolean offline, Deadline deadline) throws FeedException {
        return feed.load(offline, deadline, this::parse).resolve(EolCatalog::withFallbackReason);
    }

    /** Downloads every product whatever the age of the cached copy, and caches it (Plan 3B ruling 14). */
    public EolCatalog refresh(Deadline deadline) throws FeedException {
        return feed.refresh(deadline, this::parse);
    }

    private EolCatalog parse(String body, Instant fetchedAt, boolean fromCache) throws FeedException {
        JsonNode root;
        try {
            root = mapper.readTree(body);
        } catch (IOException e) {
            throw new FeedException(url, "endoflife.date data is not valid JSON: " + e.getMessage(), false, null);
        }
        String schema = root == null ? null : JsonFields.textOrNull(root, "schema_version");
        if (schema == null || !schema.startsWith("1.")) {
            throw new FeedException(url, "endoflife.date data has unsupported schema_version " + schema, false, null);
        }
        JsonNode result = root.get("result");
        if (result == null || !result.isArray()) {
            throw new FeedException(url, "endoflife.date data has no \"result\" list", false, null);
        }
        Map<String, EolProduct> bySlug = new HashMap<>();
        Map<String, String> slugByPurl = new HashMap<>();
        for (JsonNode p : result) {
            String slug = JsonFields.textOrNull(p, "name");
            if (slug == null) {
                continue;
            }
            List<EolRelease> releases = new ArrayList<>();
            for (JsonNode r : p.path("releases")) {
                String name = JsonFields.textOrNull(r, "name");
                if (name != null) {
                    releases.add(new EolRelease(name, date(r, "releaseDate"), r.path("isEol").asBoolean(false),
                            date(r, "eolFrom"), date(r, "eoesFrom"), JsonFields.textOrNull(r.path("latest"), "name")));
                }
            }
            String label = Objects.requireNonNullElse(JsonFields.textOrNull(p, "label"), slug);
            bySlug.put(slug, new EolProduct(slug, label, JsonFields.textOrNull(p.path("links"), "html"), releases));
            for (JsonNode identifier : p.path("identifiers")) {
                if ("purl".equals(JsonFields.textOrNull(identifier, "type"))) {
                    Purl.tryParse(JsonFields.textOrNull(identifier, "id"))
                            .ifPresent(purl -> slugByPurl.putIfAbsent(EolProductMap.key(purl), slug));
                }
            }
        }
        if (bySlug.isEmpty()) {
            throw new FeedException(url, "endoflife.date data lists no products", false, null);
        }
        return new EolCatalog(bySlug, slugByPurl, fetchedAt, fromCache, null);
    }

    private static LocalDate date(JsonNode node, String field) {
        String text = JsonFields.textOrNull(node, field);
        if (text == null) {
            return null;
        }
        try {
            return LocalDate.parse(text);
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
