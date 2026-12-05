package com.witnyx.core.policy;

import java.time.DateTimeException;
import java.time.LocalDate;
import java.time.YearMonth;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The end of the product's support period, as {@code product.supportUntil} in .witnyx.yml or {@code --support-until}
 * declares it (Plan X6): a month, YYYY-MM, or a day, YYYY-MM-DD. Witnyx never sets it, suggests one or judges it; the
 * end-of-life check only compares each component's end of life with it.
 *
 * @param text    the value as written, without surrounding spaces; the report shows it as it is
 * @param lastDay the last day the period covers: the last day of the month, or the day given, so {@code 2031-12}
 *                covers all of December 2031
 */
public record SupportUntil(String text, LocalDate lastDay) {

    /** What a value must look like, for messages. */
    public static final String FORMAT = "use YYYY-MM or YYYY-MM-DD";

    // Four-digit years only: LocalDate.parse also takes a signed year of up to nine digits.
    private static final Pattern MONTH = Pattern.compile("([0-9]{4})-([0-9]{2})");
    private static final Pattern DAY = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}");

    public SupportUntil {
        Objects.requireNonNull(text, "text");
        Objects.requireNonNull(lastDay, "lastDay");
    }

    /**
     * The value of {@code text}, surrounding spaces ignored; empty when it is not a month or a day that exists, such
     * as {@code 2031-13} or {@code 2031-02-30}.
     */
    public static Optional<SupportUntil> parse(String text) {
        if (text == null) {
            return Optional.empty();
        }
        String value = text.strip();
        try {
            Matcher month = MONTH.matcher(value);
            if (month.matches()) {
                YearMonth ym = YearMonth.of(Integer.parseInt(month.group(1)), Integer.parseInt(month.group(2)));
                return Optional.of(new SupportUntil(value, ym.atEndOfMonth()));
            }
            if (DAY.matcher(value).matches()) {
                return Optional.of(new SupportUntil(value, LocalDate.parse(value)));
            }
        } catch (DateTimeException e) {
            // a month or a day that does not exist: not a value
        }
        return Optional.empty();
    }

    /**
     * Whether an end of life on {@code eolFrom} comes before the support period ends: on or before its last day.
     * A component whose end of life is {@code 2031-12-31} is unsupported on the last day of a period that runs to
     * {@code 2031-12}; one whose end is {@code 2032-01-01} covers it.
     */
    public boolean comesBeforeEnd(LocalDate eolFrom) {
        return !eolFrom.isAfter(lastDay);
    }

    /** Whether the declared period has already ended on {@code today}: its last day is before today. */
    public boolean hasEnded(LocalDate today) {
        return lastDay.isBefore(today);
    }
}
