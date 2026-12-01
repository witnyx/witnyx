package com.witnyx.core.feeds.eol;

import java.time.LocalDate;

/**
 * One release cycle from endoflife.date. Dates are null when unknown. {@code isEol} is endoflife.date's own flag
 * at build time; Witnyx uses it only when {@code eolFrom} is null (spike S2). {@code latest} is the newest
 * version in the cycle, or null.
 */
public record EolRelease(String name, LocalDate releaseDate, boolean isEol, LocalDate eolFrom, LocalDate eoesFrom,
                         String latest) {
}
