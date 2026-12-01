package com.witnyx.core.feeds.euvd;

import java.util.List;

/**
 * One entry of ENISA's consolidated exploited list ({@code /api/kev/dump}). {@code sources} names the catalogues
 * that list it, such as "cisa_kev" and "eukev_kev"; {@code dateAdded} is ISO yyyy-MM-dd or null.
 */
public record EuvdEntry(String cveId, String euvdId, String dateAdded, List<String> sources) {

    public EuvdEntry {
        sources = sources == null ? List.of() : List.copyOf(sources);
    }
}
