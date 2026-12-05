package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;

import java.util.Objects;

/**
 * The product's support period as declared, and what the end-of-life check compared with it (Plan X6). The report
 * has it only when a support period is declared ({@code product.supportUntil} or {@code --support-until}).
 *
 * @param until     the declared end, as written: a month, YYYY-MM, or a day, YYYY-MM-DD
 * @param compared  the components compared with it: those whose release cycle endoflife.date lists with an end date,
 *                  or as past its end; null, and left out of the JSON, when no end-of-life data was loaded
 * @param endBefore those among them whose end of life comes on or before the period's last day, the components whose
 *                  findings carry {@code details.beforeSupportPeriodEnd}; null when {@code compared} is
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonPropertyOrder({"until", "compared", "endBefore"})
public record SupportPeriod(String until, Integer compared, Integer endBefore) {

    public SupportPeriod {
        Objects.requireNonNull(until, "until");
        if ((compared == null) != (endBefore == null)) {
            throw new IllegalArgumentException("compared and endBefore are both set or both null");
        }
    }

    /** A declared period that was not compared, because no end-of-life data was loaded. */
    public static SupportPeriod notCompared(String until) {
        return new SupportPeriod(until, null, null);
    }

    /** Whether components were compared with it: end-of-life data was loaded. */
    public boolean wasCompared() {
        return compared != null;
    }
}
