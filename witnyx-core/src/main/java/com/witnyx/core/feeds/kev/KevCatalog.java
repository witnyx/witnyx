package com.witnyx.core.feeds.kev;

import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * CISA's catalogue as loaded for one run.
 *
 * @param fromCache      true when the data came from the on-disk cache
 * @param fallbackReason why a stale cached copy is used instead of a fresh download; null otherwise
 */
public record KevCatalog(Map<String, KevEntry> byCve, String catalogVersion, Instant fetchedAt, boolean fromCache,
                         String fallbackReason) {

    public KevCatalog {
        byCve = Map.copyOf(byCve);
    }

    public KevCatalog(Map<String, KevEntry> byCve, String catalogVersion, Instant fetchedAt, boolean fromCache) {
        this(byCve, catalogVersion, fetchedAt, fromCache, null);
    }

    public Optional<KevEntry> find(String cve) {
        return Optional.ofNullable(byCve.get(cve.toUpperCase(Locale.ROOT)));
    }

    public KevCatalog withFallbackReason(String reason) {
        return new KevCatalog(byCve, catalogVersion, fetchedAt, fromCache, reason);
    }
}
