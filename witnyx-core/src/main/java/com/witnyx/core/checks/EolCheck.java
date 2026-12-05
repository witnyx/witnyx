package com.witnyx.core.checks;

import com.witnyx.core.feeds.eol.EolCatalog;
import com.witnyx.core.feeds.eol.EolProduct;
import com.witnyx.core.feeds.eol.EolProductMap;
import com.witnyx.core.feeds.eol.EolRelease;
import com.witnyx.core.policy.SupportUntil;
import com.witnyx.core.report.ComponentRef;
import com.witnyx.core.report.DocsUrls;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.ReportFindings;
import com.witnyx.core.report.Severity;
import com.witnyx.core.report.SupportPeriod;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.VersionComparator;

import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Components whose release cycle is past, or within 90 days of, its end of life (spec §7.2). When the product's
 * support period is declared, also those whose cycle ends on or before its last day, each finding of which carries
 * {@code details.beforeSupportPeriodEnd} (Plan X6).
 */
public final class EolCheck implements Check {

    public static final String DOCS_URL = DocsUrls.finding(FindingKind.EOL);
    static final int SOON_DAYS = ReportFindings.EOL_SOON_DAYS;

    private static final Pattern NUMERIC_CYCLE = Pattern.compile("\\d+(\\.\\d+)*");
    private static final Pattern LEADING_DIGITS = Pattern.compile("^(\\d+)");

    private final EolProductMap map;

    public EolCheck() {
        this(EolProductMap.bundled());
    }

    public EolCheck(EolProductMap map) {
        this.map = map;
    }

    /** One component matched to an endoflife.date product and release cycle. */
    private record Match(Component component, EolProduct product, EolRelease cycle) {
    }

    @Override
    public List<Finding> run(CheckContext context) {
        if (context.eol() == null) {
            return List.of();
        }
        LocalDate today = LocalDate.ofInstant(context.now(), ZoneOffset.UTC);
        Map<String, Finding> byKey = new LinkedHashMap<>();
        for (Match match : matches(context)) {
            finding(match.component(), match.product(), match.cycle(), today, context.supportUntil())
                    .ifPresent(f -> byKey.putIfAbsent(f.id() + "|" + match.component().purl().canonical(), f));
        }
        List<Finding> findings = new ArrayList<>(byKey.values());
        findings.sort(Comparator.comparing((Finding f) -> f.severity().ordinal())
                .thenComparing(Finding::id)
                .thenComparing(f -> f.component().purl()));
        return findings;
    }

    /**
     * The declared support period and what was compared with it (Plan X6), from the same matching as {@link #run}, so
     * the counts and the findings agree; null when no support period is declared. Without end-of-life data, only the
     * declared end. A component is compared when its release cycle has an end date, or is past its end by
     * endoflife.date's flag; one listed several times in the SBOM counts once, as it gets one finding.
     */
    public SupportPeriod supportPeriod(CheckContext context) {
        SupportUntil until = context.supportUntil();
        if (until == null) {
            return null;
        }
        if (context.eol() == null) {
            return SupportPeriod.notCompared(until.text());
        }
        LocalDate today = LocalDate.ofInstant(context.now(), ZoneOffset.UTC);
        Set<String> compared = new HashSet<>();
        Set<String> endBefore = new HashSet<>();
        for (Match match : matches(context)) {
            EolRelease cycle = match.cycle();
            if (cycle.eolFrom() == null && !isPastEndOfLife(cycle, today)) {
                continue; // no published end date: nothing to compare
            }
            String purl = match.component().purl().canonical();
            compared.add(purl);
            if (endsBefore(cycle, until, today)) {
                endBefore.add(purl);
            }
        }
        return new SupportPeriod(until.text(), compared.size(), endBefore.size());
    }

    /** The components with a package URL and a version whose product and release cycle endoflife.date lists. */
    private List<Match> matches(CheckContext context) {
        EolCatalog catalog = context.eol();
        List<Match> matches = new ArrayList<>();
        for (Component component : context.components()) {
            if (!component.hasVersionedPurl()) {
                continue;
            }
            Purl purl = component.purl();
            Optional<EolProduct> product = map.productFor(purl, catalog);
            if (product.isEmpty()) {
                continue;
            }
            cycleFor(purl.version(), product.get().releases())
                    .ifPresent(cycle -> matches.add(new Match(component, product.get(), cycle)));
        }
        return matches;
    }

    /**
     * Whether the cycle's end of life comes on or before the support period's last day. Without a published date, a
     * cycle past its end by endoflife.date's flag counts, since it has already ended; one that is not does not.
     */
    static boolean endsBefore(EolRelease cycle, SupportUntil until, LocalDate today) {
        return cycle.eolFrom() != null ? until.comesBeforeEnd(cycle.eolFrom()) : isPastEndOfLife(cycle, today);
    }

    private static Optional<Finding> finding(Component component, EolProduct product, EolRelease cycle,
                                             LocalDate today, SupportUntil until) {
        boolean past = isPastEndOfLife(cycle, today);
        boolean soon = !past && cycle.eolFrom() != null && !cycle.eolFrom().isAfter(today.plusDays(SOON_DAYS));
        boolean beforeSupportEnd = until != null && endsBefore(cycle, until, today);
        if (!past && !soon && !beforeSupportEnd) {
            return Optional.empty();
        }
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("product", product.label());
        details.put("productId", product.slug());
        details.put("cycle", cycle.name());
        if (cycle.eolFrom() != null) {
            details.put("eolFrom", cycle.eolFrom().toString());
        }
        if (cycle.eoesFrom() != null && cycle.eoesFrom().isAfter(today)) {
            details.put("extendedSupportUntil", cycle.eoesFrom().toString());
        }
        if (beforeSupportEnd) {
            details.put(ReportFindings.BEFORE_SUPPORT_PERIOD_END, until.text());
        }
        // Ruling 9: every finding has a fix. A past cycle with a supported release to move to is an upgrade; one
        // without, and a cycle that is still supported (its end is within 90 days, or before the support period
        // ends), is "investigate".
        Fix fix = Fix.investigate();
        if (past) {
            Optional<EolRelease> target = oldestSupportedAfter(cycle, product.releases(), today);
            if (target.isPresent()) {
                details.put("oldestSupported", target.get().name());
                String to = target.get().latest() != null ? target.get().latest() : target.get().name();
                fix = new Fix(Fix.UPGRADE, to, List.of());
            }
        }
        if (product.link() != null) {
            details.put("source", product.link());
        }
        return Optional.of(new Finding("eol:" + product.slug() + "@" + cycle.name(), FindingKind.EOL,
                past ? Severity.HIGH : Severity.INFO, FindingStatus.ACTIVE, ComponentRef.of(component), details, fix,
                DOCS_URL));
    }

    /** Past end of life by date when a date is known; otherwise by endoflife.date's own flag. */
    static boolean isPastEndOfLife(EolRelease release, LocalDate today) {
        return release.eolFrom() != null ? !release.eolFrom().isAfter(today) : release.isEol();
    }

    /**
     * The oldest supported release cycle newer than {@code current}; if there is none, the oldest supported cycle.
     * Cycle names are compared as versions, so a cycle without a published release date still counts. Only numeric
     * cycle names count: endoflife.date also lists moving names such as "lts", which are not a version to upgrade to.
     */
    static Optional<EolRelease> oldestSupportedAfter(EolRelease current, List<EolRelease> releases, LocalDate today) {
        Comparator<EolRelease> byName = Comparator.comparing(EolRelease::name, VersionComparator.INSTANCE);
        List<EolRelease> supported = releases.stream()
                .filter(r -> NUMERIC_CYCLE.matcher(r.name()).matches())
                .filter(r -> !isPastEndOfLife(r, today))
                .toList();
        Optional<EolRelease> newer = supported.stream().filter(r -> byName.compare(r, current) > 0).min(byName);
        return newer.isPresent() ? newer : supported.stream().min(byName);
    }

    /** The release whose numeric name is the longest whole-segment prefix of the version (spike S2). */
    static Optional<EolRelease> cycleFor(String version, List<EolRelease> releases) {
        List<String> parts = numericPrefix(version);
        EolRelease best = null;
        int bestLength = 0;
        for (EolRelease release : releases) {
            if (!NUMERIC_CYCLE.matcher(release.name()).matches()) {
                continue;
            }
            List<String> cycle = Arrays.stream(release.name().split("\\."))
                    .map(EolCheck::withoutLeadingZeros)
                    .toList();
            if (cycle.size() > parts.size() || cycle.size() <= bestLength) {
                continue;
            }
            if (parts.subList(0, cycle.size()).equals(cycle)) {
                best = release;
                bestLength = cycle.size();
            }
        }
        return Optional.ofNullable(best);
    }

    /**
     * The leading numeric segments of a version: a leading "v" is ignored; segments split on . - + _; a segment
     * that starts with digits and continues with letters ("0rc1") contributes its digits and ends the prefix.
     */
    static List<String> numericPrefix(String version) {
        String v = version.length() > 1 && (version.charAt(0) == 'v' || version.charAt(0) == 'V')
                ? version.substring(1) : version;
        List<String> parts = new ArrayList<>();
        for (String segment : v.split("[.\\-+_]")) {
            Matcher m = LEADING_DIGITS.matcher(segment);
            if (!m.find()) {
                break;
            }
            parts.add(withoutLeadingZeros(m.group(1)));
            if (m.end() < segment.length()) {
                break;
            }
        }
        return parts;
    }

    private static String withoutLeadingZeros(String digits) {
        return digits.replaceFirst("^0+(?=\\d)", "");
    }
}
