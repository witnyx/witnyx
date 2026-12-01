package com.witnyx.core.checks;

import com.witnyx.core.feeds.eol.EolCatalog;
import com.witnyx.core.feeds.eol.EolProduct;
import com.witnyx.core.feeds.eol.EolProductMap;
import com.witnyx.core.feeds.eol.EolRelease;
import com.witnyx.core.report.ComponentRef;
import com.witnyx.core.report.DocsUrls;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.Severity;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.VersionComparator;

import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Components whose release cycle is past, or within 90 days of, its end of life (spec §7.2). */
public final class EolCheck implements Check {

    public static final String DOCS_URL = DocsUrls.finding(FindingKind.EOL);
    static final int SOON_DAYS = 90;

    private static final Pattern NUMERIC_CYCLE = Pattern.compile("\\d+(\\.\\d+)*");
    private static final Pattern LEADING_DIGITS = Pattern.compile("^(\\d+)");

    private final EolProductMap map;

    public EolCheck() {
        this(EolProductMap.bundled());
    }

    public EolCheck(EolProductMap map) {
        this.map = map;
    }

    @Override
    public List<Finding> run(CheckContext context) {
        EolCatalog catalog = context.eol();
        if (catalog == null) {
            return List.of();
        }
        LocalDate today = LocalDate.ofInstant(context.now(), ZoneOffset.UTC);
        Map<String, Finding> byKey = new LinkedHashMap<>();
        for (Component component : context.components()) {
            if (!component.hasVersionedPurl()) {
                continue;
            }
            Purl purl = component.purl();
            Optional<EolProduct> product = map.productFor(purl, catalog);
            if (product.isEmpty()) {
                continue;
            }
            Optional<EolRelease> cycle = cycleFor(purl.version(), product.get().releases());
            if (cycle.isEmpty()) {
                continue;
            }
            finding(component, product.get(), cycle.get(), today)
                    .ifPresent(f -> byKey.putIfAbsent(f.id() + "|" + purl.canonical(), f));
        }
        List<Finding> findings = new ArrayList<>(byKey.values());
        findings.sort(Comparator.comparing((Finding f) -> f.severity().ordinal())
                .thenComparing(Finding::id)
                .thenComparing(f -> f.component().purl()));
        return findings;
    }

    private static Optional<Finding> finding(Component component, EolProduct product, EolRelease cycle,
                                             LocalDate today) {
        boolean past = isPastEndOfLife(cycle, today);
        boolean soon = !past && cycle.eolFrom() != null && !cycle.eolFrom().isAfter(today.plusDays(SOON_DAYS));
        if (!past && !soon) {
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
        // Ruling 9: every finding has a fix. A past cycle with a supported release to move to is an upgrade; one
        // without, and a cycle that is still supported (its end is within 90 days), is "investigate".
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
