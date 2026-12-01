package com.witnyx.core.feeds.euvd;

import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * ENISA's exploited list as loaded for one run, keyed by upper-case CVE ID.
 *
 * @param fallbackReason why a stale cached copy is used instead of a fresh download; null otherwise
 */
public record EuvdIndex(Map<String, EuvdEntry> byCve, Instant fetchedAt, boolean fromCache, String fallbackReason) {

    public EuvdIndex {
        byCve = Map.copyOf(byCve);
    }

    public Optional<EuvdEntry> find(String cve) {
        return Optional.ofNullable(byCve.get(cve.toUpperCase(Locale.ROOT)));
    }

    public EuvdIndex withFallbackReason(String reason) {
        return new EuvdIndex(byCve, fetchedAt, fromCache, reason);
    }
}
