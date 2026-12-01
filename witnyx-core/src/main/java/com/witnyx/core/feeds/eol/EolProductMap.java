package com.witnyx.core.feeds.eol;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.json.JsonFields;
import com.witnyx.core.sbom.Purl;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Finds the endoflife.date product for a package URL: an exact override, else endoflife.date's own identifier,
 * else the longest {@code *} prefix override (spike S2). An override whose product is JSON null means "no
 * product": when it wins, nothing is found. Keys are lower-case {@code pkg:type/namespace/name}.
 */
public final class EolProductMap {

    /** Marks an override that says "this package has no endoflife.date product". */
    private static final String NO_PRODUCT = "";
    private static final String RESOURCE = "/com/witnyx/core/eol/eol-map.json";

    private final Map<String, String> exact;
    private final List<Map.Entry<String, String>> prefixes;

    private EolProductMap(Map<String, String> exact, List<Map.Entry<String, String>> prefixes) {
        this.exact = exact;
        this.prefixes = prefixes;
    }

    /** The overrides shipped with Witnyx. */
    public static EolProductMap bundled() {
        try (InputStream in = EolProductMap.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource " + RESOURCE);
            }
            return parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static EolProductMap parse(String json) {
        JsonNode root;
        try {
            root = new ObjectMapper().readTree(json);
        } catch (IOException e) {
            throw new IllegalArgumentException("eol-map is not valid JSON: " + e.getMessage(), e);
        }
        Map<String, String> exact = new HashMap<>();
        List<Map.Entry<String, String>> prefixes = new ArrayList<>();
        for (JsonNode override : root.path("overrides")) {
            String pattern = JsonFields.textOrNull(override, "purl");
            JsonNode productNode = override.get("product");
            boolean noProduct = productNode != null && productNode.isNull();
            String product = noProduct ? NO_PRODUCT : JsonFields.textOrNull(override, "product");
            if (pattern == null || product == null || !pattern.startsWith("pkg:")) {
                throw new IllegalArgumentException("Invalid eol-map entry: " + override);
            }
            String lower = pattern.toLowerCase(Locale.ROOT);
            if (lower.endsWith("*")) {
                prefixes.add(Map.entry(lower.substring(0, lower.length() - 1), product));
            } else {
                exact.put(lower, product);
            }
        }
        prefixes.sort(Comparator.comparingInt((Map.Entry<String, String> e) -> e.getKey().length()).reversed());
        return new EolProductMap(Map.copyOf(exact), List.copyOf(prefixes));
    }

    public Optional<EolProduct> productFor(Purl purl, EolCatalog catalog) {
        String key = key(purl);
        String slug = exact.get(key);
        if (slug == null) {
            slug = catalog.slugByPurl().get(key);
        }
        if (slug == null) {
            slug = prefixes.stream()
                    .filter(e -> key.startsWith(e.getKey()))
                    .map(Map.Entry::getValue)
                    .findFirst()
                    .orElse(null);
        }
        return slug == null || slug.equals(NO_PRODUCT) ? Optional.empty() : catalog.product(slug);
    }

    /** Every product slug this map points to, sorted. */
    public Set<String> products() {
        Set<String> slugs = new TreeSet<>(exact.values());
        prefixes.forEach(e -> slugs.add(e.getValue()));
        slugs.remove(NO_PRODUCT);
        return slugs;
    }

    /** The lookup key: the package URL without version, qualifiers or subpath, lower-cased. */
    public static String key(Purl purl) {
        return purl.withoutVersion().canonical().toLowerCase(Locale.ROOT);
    }
}
