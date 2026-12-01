package com.witnyx.core.feeds.eol;

import java.util.List;

/** One endoflife.date product. {@code slug} is its ID ("spring-framework"); {@code link} is its web page or null. */
public record EolProduct(String slug, String label, String link, List<EolRelease> releases) {

    public EolProduct {
        releases = releases == null ? List.of() : List.copyOf(releases);
    }
}
