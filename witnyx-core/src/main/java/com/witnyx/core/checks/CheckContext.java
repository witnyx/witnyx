package com.witnyx.core.checks;

import com.witnyx.core.checks.disclosure.DisclosureSources;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.feeds.eol.EolCatalog;
import com.witnyx.core.feeds.euvd.EuvdIndex;
import com.witnyx.core.feeds.kev.KevCatalog;
import com.witnyx.core.feeds.osv.OsvVulnerability;
import com.witnyx.core.policy.SupportUntil;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Everything the checks may read for one run. Data that could not be loaded is null (or, for vulnerabilities,
 * empty); each check decides what that means. Build it with {@link #of} and the {@code with…} methods.
 *
 * @param vulnerabilities OSV records per package URL (with version), as looked up for this run
 * @param kev             CISA's catalogue, or null when it could not be loaded
 * @param euvd            ENISA's exploited list, or null when it is not configured or could not be loaded
 * @param eol             endoflife.date's products, or null when not configured or could not be loaded
 * @param now             this run's timestamp, also the "aware at" time of every finding
 * @param quality         the SBOM quality result, or null when it could not be assessed
 * @param disclosure      SECURITY.md and security.txt as gathered, or null when no repository was given
 * @param supportUntil    when the product's support period ends, as declared; null when none is (Plan X6)
 */
public record CheckContext(List<Component> components, Map<Purl, List<OsvVulnerability>> vulnerabilities,
                           KevCatalog kev, EuvdIndex euvd, EolCatalog eol, Instant now, QualityResult quality,
                           DisclosureSources disclosure, SupportUntil supportUntil) {

    public CheckContext {
        components = List.copyOf(components);
        Map<Purl, List<OsvVulnerability>> copy = new LinkedHashMap<>();
        if (vulnerabilities != null) {
            vulnerabilities.forEach((purl, list) -> copy.put(purl, List.copyOf(list)));
        }
        vulnerabilities = Collections.unmodifiableMap(copy);
        Objects.requireNonNull(now, "now");
    }

    /** A context with no support period declared. */
    public CheckContext(List<Component> components, Map<Purl, List<OsvVulnerability>> vulnerabilities,
                        KevCatalog kev, EuvdIndex euvd, EolCatalog eol, Instant now, QualityResult quality,
                        DisclosureSources disclosure) {
        this(components, vulnerabilities, kev, euvd, eol, now, quality, disclosure, null);
    }

    public static CheckContext of(List<Component> components, Instant now) {
        return new CheckContext(components, Map.of(), null, null, null, now, null, null, null);
    }

    public CheckContext withVulnerabilities(Map<Purl, List<OsvVulnerability>> vulnerabilities) {
        return new CheckContext(components, vulnerabilities, kev, euvd, eol, now, quality, disclosure, supportUntil);
    }

    public CheckContext withKev(KevCatalog kev) {
        return new CheckContext(components, vulnerabilities, kev, euvd, eol, now, quality, disclosure, supportUntil);
    }

    public CheckContext withEuvd(EuvdIndex euvd) {
        return new CheckContext(components, vulnerabilities, kev, euvd, eol, now, quality, disclosure, supportUntil);
    }

    public CheckContext withEol(EolCatalog eol) {
        return new CheckContext(components, vulnerabilities, kev, euvd, eol, now, quality, disclosure, supportUntil);
    }

    public CheckContext withQuality(QualityResult quality) {
        return new CheckContext(components, vulnerabilities, kev, euvd, eol, now, quality, disclosure, supportUntil);
    }

    public CheckContext withDisclosure(DisclosureSources disclosure) {
        return new CheckContext(components, vulnerabilities, kev, euvd, eol, now, quality, disclosure, supportUntil);
    }

    public CheckContext withSupportUntil(SupportUntil supportUntil) {
        return new CheckContext(components, vulnerabilities, kev, euvd, eol, now, quality, disclosure, supportUntil);
    }

    /** OSV records for one package URL; empty when there are none or it was not looked up. */
    public List<OsvVulnerability> vulnerabilitiesOf(Purl purl) {
        return vulnerabilities.getOrDefault(purl, List.of());
    }

    /**
     * The OSV records of a component's package URL that apply to it, given its {@code distro} and {@code epoch}
     * ({@link OsvVulnerability#appliesTo}), in OSV's order; empty for a component without a package URL.
     */
    public List<OsvVulnerability> vulnerabilitiesOf(Component component) {
        Purl purl = component.purl();
        if (purl == null) {
            return List.of();
        }
        return vulnerabilitiesOf(purl).stream().filter(v -> v.appliesTo(purl, component.qualifiers())).toList();
    }
}
