package com.witnyx.core.policy;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * One value of --fail-on (spec §8.1). {@code minimum} is the lowest acceptable completeness score of
 * {@code quality:<min %>}, a whole number from 0 to 100, and 0 for every other kind. Rules order by kind, in the
 * order of {@link Kind}, then by minimum; triggered rules are reported in that order. Every set this class hands
 * out is unmodifiable and iterates in that order.
 */
public record FailOnRule(Kind kind, int minimum) implements Comparable<FailOnRule> {

    /** The kinds of rule, in declaration order. */
    public enum Kind {
        EXPLOITED, CRITICAL, HIGH, EOL, QUALITY, NONE;

        /** The value as written on the command line, e.g. "exploited". */
        public String id() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    public static final FailOnRule EXPLOITED = new FailOnRule(Kind.EXPLOITED, 0);
    public static final FailOnRule CRITICAL = new FailOnRule(Kind.CRITICAL, 0);
    public static final FailOnRule HIGH = new FailOnRule(Kind.HIGH, 0);
    public static final FailOnRule EOL = new FailOnRule(Kind.EOL, 0);
    public static final FailOnRule NONE = new FailOnRule(Kind.NONE, 0);

    static final String SUPPORTED = "Supported values: exploited, critical, high, eol, quality:<min %>, none.";
    private static final String QUALITY_HINT = "Write quality:<min %>, for example quality:80.";
    private static final Pattern QUALITY_VALUE = Pattern.compile("quality:(\\d{1,3})%?");

    /** What can be wrong with a whole set of rules; {@link #combinationProblem} gives the message. */
    private enum Combination {
        TWO_QUALITY_RULES("Only one quality:<min %> rule is allowed."),
        NONE_COMBINED("'none' cannot be combined with other rules.");

        private final String message;

        Combination(String message) {
            this.message = message;
        }
    }

    public FailOnRule {
        Objects.requireNonNull(kind, "kind");
        if (kind == Kind.QUALITY ? minimum < 0 || minimum > 100 : minimum != 0) {
            throw new IllegalArgumentException("Invalid minimum " + minimum + " for fail-on rule " + kind.id());
        }
    }

    /** {@code quality:<min %>}; {@code minimum} is a whole number from 0 to 100. */
    public static FailOnRule quality(int minimum) {
        return new FailOnRule(Kind.QUALITY, minimum);
    }

    /** The value as written on the command line: "quality:80" for a quality rule, else the kind's id. */
    public String id() {
        return kind == Kind.QUALITY ? "quality:" + minimum : kind.id();
    }

    @Override
    public int compareTo(FailOnRule other) {
        int byKind = kind.compareTo(other.kind);
        return byKind != 0 ? byKind : Integer.compare(minimum, other.minimum);
    }

    /** The rules used when neither --fail-on nor the config file sets any: exploited only. */
    public static Set<FailOnRule> defaults() {
        return Collections.unmodifiableSortedSet(new TreeSet<>(List.of(EXPLOITED)));
    }

    /** Parses --fail-on. Null or blank means {@link #defaults()}. */
    public static Set<FailOnRule> parse(String csv) {
        if (csv == null || csv.isBlank()) {
            return defaults();
        }
        return parse(Arrays.asList(csv.split(",", -1)), "--fail-on");
    }

    /**
     * Parses a list of values, such as {@code failOn} in .witnyx.yml. Blank values are skipped; an empty
     * result is an error.
     *
     * @param source how error messages name where the values came from, e.g. "--fail-on"
     */
    public static Set<FailOnRule> parse(List<String> values, String source) {
        TreeSet<FailOnRule> rules = new TreeSet<>();
        for (String raw : values == null ? List.<String>of() : values) {
            String text = raw == null ? "" : raw.trim();
            if (text.isEmpty()) {
                continue;
            }
            rules.add(parseOne(text, source));
        }
        if (rules.isEmpty()) {
            throw new WitnyxException(ErrorCode.CONFIG, source + " has no values.", SUPPORTED, false);
        }
        Optional<Combination> problem = combination(rules);
        if (problem.isPresent()) {
            // The same two problems as combinationProblem, worded for where the values came from.
            throw switch (problem.get()) {
                case TWO_QUALITY_RULES -> new WitnyxException(ErrorCode.CONFIG,
                        source + " accepts only one quality:<min %> value.",
                        "Keep the one minimum you need, for example quality:80.", false);
                case NONE_COMBINED -> new WitnyxException(ErrorCode.CONFIG,
                        "'none' cannot be combined with other values in " + source + ".",
                        "Use either 'none' or a list of rules.", false);
            };
        }
        return Collections.unmodifiableSortedSet(rules);
    }

    /**
     * What is wrong with a set of rules as a whole, for callers that build the set by hand (CheckOptions): more than
     * one {@code quality:} minimum, or {@code none} together with another rule. The quality problem is named first.
     * Empty when the set is fine; the same rule twice is fine.
     */
    public static Optional<String> combinationProblem(Collection<FailOnRule> rules) {
        return combination(rules).map(c -> c.message);
    }

    private static Optional<Combination> combination(Collection<FailOnRule> rules) {
        if (rules.stream().filter(r -> r.kind == Kind.QUALITY).map(FailOnRule::minimum).distinct().count() > 1) {
            return Optional.of(Combination.TWO_QUALITY_RULES);
        }
        if (rules.contains(NONE) && rules.stream().anyMatch(r -> !r.equals(NONE))) {
            return Optional.of(Combination.NONE_COMBINED);
        }
        return Optional.empty();
    }

    private static FailOnRule parseOne(String text, String source) {
        String value = text.toLowerCase(Locale.ROOT);
        if (value.equals("quality")) {
            throw new WitnyxException(ErrorCode.CONFIG, "'" + text + "' in " + source + " needs a minimum score.",
                    QUALITY_HINT, false);
        }
        if (value.startsWith("quality:")) {
            Matcher m = QUALITY_VALUE.matcher(value);
            int minimum = m.matches() ? Integer.parseInt(m.group(1)) : -1;
            if (minimum < 0 || minimum > 100) {
                throw new WitnyxException(ErrorCode.CONFIG,
                        "'" + text + "' in " + source + " is not a whole number from 0 to 100.", QUALITY_HINT, false);
            }
            return quality(minimum);
        }
        for (Kind kind : Kind.values()) {
            if (kind != Kind.QUALITY && kind.id().equals(value)) {
                return new FailOnRule(kind, 0);
            }
        }
        throw new WitnyxException(ErrorCode.CONFIG, "Unknown value '" + text + "' in " + source + ".", SUPPORTED,
                false);
    }
}
