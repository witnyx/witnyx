package com.witnyx.core.feeds.osv;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * One "affected" entry of an OSV record: the package, every version that fixes it, its ranges and the versions it
 * lists as affected. {@code ranges} and {@code versions} are empty when not known.
 */
public record OsvAffected(String ecosystem, String name, String purl, List<String> fixedVersions, List<Range> ranges,
                          List<String> versions) {

    public OsvAffected {
        fixedVersions = fixedVersions == null ? List.of() : List.copyOf(fixedVersions);
        ranges = ranges == null ? List.of() : List.copyOf(ranges);
        versions = versions == null ? List.of() : List.copyOf(versions);
    }

    /** An entry whose ranges and listed versions are not known: it never {@link #rulesOut} a version. */
    public OsvAffected(String ecosystem, String name, String purl, List<String> fixedVersions) {
        this(ecosystem, name, purl, fixedVersions, List.of(), List.of());
    }

    /** One of {@code affected[].ranges}: its type ("ECOSYSTEM", "SEMVER", "GIT") and its events in OSV's order. */
    public record Range(String type, List<Event> events) {

        public Range {
            events = events == null ? List.of() : List.copyOf(events);
        }
    }

    /** One event of a range: its kind ("introduced", "fixed", "last_affected", "limit") and its version, or null. */
    public record Event(String kind, String version) {
    }

    /**
     * Whether this entry shows that the version is not affected, evaluated as OSV evaluates a range (the OSV schema's
     * "Evaluation"): the events in version order, where "introduced" at or below the version makes it affected, and
     * "fixed" at or below it or "last_affected" below it make it not affected again. False whenever the entry cannot
     * tell for sure: it has no range; a range is not of type ECOSYSTEM, has no event, or has an event other than
     * introduced, fixed and last_affected; or it lists the version as affected.
     *
     * @param order the version order of the entry's ecosystem
     */
    public boolean rulesOut(String version, Comparator<String> order) {
        if (ranges.isEmpty() || versions.stream().anyMatch(v -> v.equals(version) || order.compare(v, version) == 0)) {
            return false;
        }
        for (Range range : ranges) {
            if (!"ECOSYSTEM".equals(range.type()) || range.events().isEmpty() || affects(range, version, order)) {
                return false;
            }
        }
        return true;
    }

    /** True when the range affects the version, or when an event cannot be read. */
    private static boolean affects(Range range, String version, Comparator<String> order) {
        List<Event> events = new ArrayList<>(range.events());
        for (Event e : events) {
            boolean known = "introduced".equals(e.kind()) || "fixed".equals(e.kind())
                    || "last_affected".equals(e.kind());
            if (!known || e.version() == null) {
                return true;
            }
        }
        // "introduced": "0" stands for the lowest version of all, whatever the order says about the text "0".
        events.sort((a, b) -> isZero(a) || isZero(b) ? Boolean.compare(isZero(b), isZero(a))
                : order.compare(a.version(), b.version()));
        boolean affected = false;
        for (Event e : events) {
            int c = isZero(e) ? 1 : order.compare(version, e.version());
            switch (e.kind()) {
                case "introduced" -> affected = affected || c >= 0;
                case "fixed" -> affected = affected && c < 0;
                default -> affected = affected && c <= 0; // last_affected
            }
        }
        return affected;
    }

    private static boolean isZero(Event e) {
        return "introduced".equals(e.kind()) && "0".equals(e.version());
    }
}
