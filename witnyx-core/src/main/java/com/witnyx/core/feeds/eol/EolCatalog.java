package com.witnyx.core.feeds.eol;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * endoflife.date's products as loaded for one run.
 *
 * @param slugByPurl     endoflife.date's own purl identifiers, keyed by {@link EolProductMap#key}
 * @param fallbackReason why a stale cached copy is used instead of a fresh download; null otherwise
 */
public record EolCatalog(Map<String, EolProduct> bySlug, Map<String, String> slugByPurl, Instant fetchedAt,
                         boolean fromCache, String fallbackReason) {

    public EolCatalog {
        bySlug = Map.copyOf(bySlug);
        slugByPurl = Map.copyOf(slugByPurl);
    }

    public Optional<EolProduct> product(String slug) {
        return Optional.ofNullable(bySlug.get(slug));
    }

    public EolCatalog withFallbackReason(String reason) {
        return new EolCatalog(bySlug, slugByPurl, fetchedAt, fromCache, reason);
    }
}
