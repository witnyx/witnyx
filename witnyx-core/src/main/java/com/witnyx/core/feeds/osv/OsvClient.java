package com.witnyx.core.feeds.osv;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.witnyx.core.feeds.Deadline;
import com.witnyx.core.feeds.FeedException;
import com.witnyx.core.feeds.HttpTransport;
import com.witnyx.core.json.JsonFields;
import com.witnyx.core.sbom.Purl;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;

/** Client for https://api.osv.dev. Only package URLs (with versions) are sent. */
public final class OsvClient {

    public static final URI DEFAULT_BASE = URI.create("https://api.osv.dev");

    static final int BATCH_LIMIT = 1000;
    /** The largest querybatch answer read (Plan 4A ruling 7). */
    static final int MAX_BATCH_BYTES = 16 * 1024 * 1024;
    /** The largest vulnerability record read (Plan 4A ruling 7). */
    static final int MAX_RECORD_BYTES = 4 * 1024 * 1024;
    private static final int MAX_PAGES = 20;

    private final HttpTransport http;
    private final URI base;
    private final int parallelism;
    private final ObjectMapper mapper = new ObjectMapper();

    public OsvClient(HttpTransport http, URI base) {
        this(http, base, 8);
    }

    public OsvClient(HttpTransport http, URI base, int parallelism) {
        if (parallelism < 1) {
            throw new IllegalArgumentException("parallelism must be at least 1, was " + parallelism);
        }
        this.http = http;
        this.base = base;
        this.parallelism = parallelism;
    }

    /** OSV vulnerability IDs for each package URL, in input order. */
    public Map<Purl, Set<String>> queryIds(Collection<Purl> purls) throws FeedException {
        return queryIds(purls, Deadline.NONE);
    }

    public Map<Purl, Set<String>> queryIds(Collection<Purl> purls, Deadline deadline) throws FeedException {
        List<Purl> list = List.copyOf(new LinkedHashSet<>(purls));
        Map<Purl, Set<String>> result = new LinkedHashMap<>();
        for (int from = 0; from < list.size(); from += BATCH_LIMIT) {
            List<Purl> chunk = list.subList(from, Math.min(list.size(), from + BATCH_LIMIT));
            String[] tokens = new String[chunk.size()];
            List<Integer> pending = new ArrayList<>();
            for (int i = 0; i < chunk.size(); i++) {
                pending.add(i);
                result.put(chunk.get(i), new LinkedHashSet<>());
            }
            for (int page = 0; !pending.isEmpty() && page < MAX_PAGES; page++) {
                ObjectNode body = mapper.createObjectNode();
                ArrayNode queries = body.putArray("queries");
                for (int i : pending) {
                    ObjectNode query = queries.addObject();
                    query.putObject("package").put("purl", chunk.get(i).canonical());
                    if (tokens[i] != null) {
                        query.put("page_token", tokens[i]);
                    }
                }
                JsonNode results = parse(http.postJson(base.resolve("/v1/querybatch"), body.toString(), deadline,
                        MAX_BATCH_BYTES)).path("results");
                if (!results.isArray() || results.size() != pending.size()) {
                    throw new FeedException(base, "OSV returned an unexpected querybatch response", false, null);
                }
                List<Integer> next = new ArrayList<>();
                for (int k = 0; k < pending.size(); k++) {
                    int i = pending.get(k);
                    JsonNode r = results.path(k);
                    Set<String> ids = result.get(chunk.get(i));
                    for (JsonNode vuln : r.path("vulns")) {
                        String id = JsonFields.textOrNull(vuln, "id");
                        if (id != null) {
                            ids.add(id);
                        }
                    }
                    String token = JsonFields.textOrNull(r, "next_page_token");
                    if (token != null) {
                        tokens[i] = token;
                        next.add(i);
                    }
                }
                pending = next;
            }
            if (!pending.isEmpty()) {
                throw new FeedException(base, "OSV paging did not finish after " + MAX_PAGES + " pages", false, null);
            }
        }
        return result;
    }

    /** Full records for the given IDs, fetched with bounded parallelism. */
    public Map<String, OsvVulnerability> fetch(Collection<String> ids) throws FeedException {
        return fetch(ids, Deadline.NONE);
    }

    /**
     * Full records for the given IDs, fetched with bounded parallelism. Results are taken as they complete, so the
     * first failure stops the lookup at once and cancels the requests still running (Plan 4A ruling 9). The map has
     * no order; callers look records up by ID.
     */
    public Map<String, OsvVulnerability> fetch(Collection<String> ids, Deadline deadline) throws FeedException {
        Map<String, OsvVulnerability> out = new ConcurrentHashMap<>();
        Semaphore permits = new Semaphore(parallelism);
        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            CompletionService<Void> done = new ExecutorCompletionService<>(pool);
            int submitted = 0;
            for (String id : new LinkedHashSet<>(ids)) {
                done.submit(() -> {
                    permits.acquire();
                    try {
                        URI uri = base.resolve("/v1/vulns/" + URLEncoder.encode(id, StandardCharsets.UTF_8));
                        OsvVulnerability record = parseVulnerability(parse(http.get(uri, deadline, HttpTransport.JSON,
                                MAX_RECORD_BYTES)));
                        if (record.id() == null) {
                            throw new FeedException(uri, "OSV returned a record without an id for " + id, false, null);
                        }
                        out.put(id, record);
                    } finally {
                        permits.release();
                    }
                    return null;
                });
                submitted++;
            }
            for (int i = 0; i < submitted; i++) {
                try {
                    done.take().get();
                } catch (ExecutionException e) {
                    pool.shutdownNow();
                    if (e.getCause() instanceof FeedException feedException) {
                        throw feedException;
                    }
                    throw new FeedException(base, "OSV lookup failed: " + e.getCause(), false, null);
                } catch (InterruptedException e) {
                    pool.shutdownNow();
                    Thread.currentThread().interrupt();
                    throw new FeedException(base, "Interrupted", false, null);
                }
            }
        }
        return out;
    }

    static OsvVulnerability parseVulnerability(JsonNode v) {
        List<String> vectors = new ArrayList<>();
        for (JsonNode severity : v.path("severity")) {
            String type = JsonFields.textOrNull(severity, "type");
            String score = JsonFields.textOrNull(severity, "score");
            if (type != null && type.startsWith("CVSS_") && score != null) {
                vectors.add(score);
            }
        }
        List<OsvAffected> affected = new ArrayList<>();
        for (JsonNode a : v.path("affected")) {
            JsonNode pkg = a.path("package");
            List<String> fixed = new ArrayList<>();
            List<OsvAffected.Range> ranges = new ArrayList<>();
            for (JsonNode range : a.path("ranges")) {
                String rangeType = JsonFields.textOrNull(range, "type");
                List<OsvAffected.Event> events = new ArrayList<>();
                for (JsonNode event : range.path("events")) {
                    // An event has one field: "introduced", "fixed", "last_affected" or "limit".
                    event.properties().stream().findFirst().ifPresent(field -> events.add(new OsvAffected.Event(
                            field.getKey(), JsonFields.textOrNull(event, field.getKey()))));
                }
                ranges.add(new OsvAffected.Range(rangeType, events));
                if ("ECOSYSTEM".equals(rangeType) || "SEMVER".equals(rangeType)) {
                    events.stream().filter(e -> "fixed".equals(e.kind()) && e.version() != null)
                            .forEach(e -> fixed.add(e.version()));
                }
            }
            affected.add(new OsvAffected(JsonFields.textOrNull(pkg, "ecosystem"), JsonFields.textOrNull(pkg, "name"),
                    JsonFields.textOrNull(pkg, "purl"), fixed, ranges, JsonFields.texts(a.path("versions"))));
        }
        return new OsvVulnerability(JsonFields.textOrNull(v, "id"), JsonFields.texts(v.path("aliases")),
                JsonFields.texts(v.path("upstream")), JsonFields.textOrNull(v.path("database_specific"), "severity"),
                vectors, affected);
    }

    private JsonNode parse(String body) throws FeedException {
        try {
            return mapper.readTree(body);
        } catch (IOException e) {
            throw new FeedException(base, "OSV returned invalid JSON: " + e.getMessage(), false, null);
        }
    }
}
