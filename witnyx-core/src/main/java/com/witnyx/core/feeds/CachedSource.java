package com.witnyx.core.feeds;

import com.witnyx.core.feeds.eol.EolClient;
import com.witnyx.core.feeds.euvd.EuvdClient;
import com.witnyx.core.feeds.kev.KevClient;

import java.util.List;
import java.util.Objects;

/**
 * A public data file kept in the on-disk cache (spec §9: {@code cache update} and {@code version}).
 *
 * @param name     the source's name in the report's {@code dataSources}
 * @param cacheKey the file name in the cache folder
 */
public record CachedSource(String name, String cacheKey) {

    public static final CachedSource CISA_KEV = new CachedSource("cisa-kev", KevClient.CACHE_KEY);
    public static final CachedSource ENISA_EUVD = new CachedSource("enisa-euvd", EuvdClient.CACHE_KEY);
    public static final CachedSource ENDOFLIFE_DATE = new CachedSource("endoflife-date", EolClient.CACHE_KEY);

    /** Every cached source, in the order of the report's {@code dataSources}. OSV is queried live and has no copy. */
    public static final List<CachedSource> ALL = List.of(CISA_KEV, ENISA_EUVD, ENDOFLIFE_DATE);

    public CachedSource {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(cacheKey, "cacheKey");
    }
}
