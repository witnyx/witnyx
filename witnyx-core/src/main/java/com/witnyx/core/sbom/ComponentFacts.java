package com.witnyx.core.sbom;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What an SBOM says about one component at the locations BSI TR-03183-2 names (the R1 check in
 * docs/spikes/2026-11-14-r1-bsi-tr-03183-2.md). Values are raw and trimmed; nothing is judged here.
 *
 * @param ref                    bom-ref (CycloneDX) or SPDXID (SPDX); null when missing
 * @param primary                this is the product the SBOM describes
 * @param creators               values at the TR location: CycloneDX 1.6 manufacturer contact emails, then its urls;
 *                               SPDX originator contact unless it is a URL (only an email counts there), then homepage
 * @param creatorFallbacks       CycloneDX authors[].email, the free-text author and, for the product only,
 *                               metadata.manufacture contact emails and urls
 * @param properties             only properties whose name starts with "bsi:", every occurrence in document order
 *                               (a blank value is kept as ""); SPDX packageFileName is stored as
 *                               "bsi:component:filename", and an SPDX annotation of that name counts only when
 *                               packageFileName is absent
 * @param dependenciesListed     CycloneDX: dependencies[] has an entry for ref; SPDX: at least one outgoing edge
 * @param dependencyCompleteness CycloneDX: aggregate of the composition that lists ref (and also lists it under
 *                               assemblies when the component has nested components); null when none. With several
 *                               compositions the first wins, but any other aggregate replaces not_specified;
 *                               not_specified when only a not_specified composition lists ref under assemblies.
 *                               SPDX: always {@link #NOT_EXPRESSIBLE}
 * @param concludedLicenses      licences marked "concluded" (CycloneDX) or licenseConcluded (SPDX)
 * @param declaredLicenses       licences marked "declared" (CycloneDX) or licenseDeclared (SPDX)
 * @param unmarkedLicenses       CycloneDX licence ids or expressions without an acknowledgement
 * @param distributionSha512     SHA-512 at the TR location: CycloneDX distribution external reference; SPDX checksums
 * @param componentSha512        CycloneDX component.hashes SHA-512 (not the TR location; used for a hint)
 * @param sourceUris             CycloneDX source-distribution and vcs references; SPDX VCS-form downloadLocation,
 *                               or any downloadLocation of a package whose primaryPackagePurpose is SOURCE
 * @param deployableUris         CycloneDX distribution references; SPDX downloadLocation values that are neither
 *                               VCS form nor of a SOURCE package
 * @param otherIdentifiers       purls starting with "pkg:", CPEs starting with "cpe:/" or "cpe:2.3:", and non-blank
 *                               SWID tag IDs; values without the prefix of their kind are dropped
 * @param sourceSha512           CycloneDX source-distribution SHA-512
 * @param securityTxtUrls        CycloneDX rfc-9116 references
 * @param referenced             CycloneDX: the component points to another BOM (external reference type "bom")
 */
public record ComponentFacts(String ref, boolean primary, String name, String version,
                             List<String> creators, List<String> creatorFallbacks,
                             Map<String, List<String>> properties,
                             boolean dependenciesListed, String dependencyCompleteness,
                             List<String> concludedLicenses, List<String> declaredLicenses,
                             List<String> unmarkedLicenses,
                             List<String> distributionSha512, List<String> componentSha512,
                             List<String> sourceUris, List<String> deployableUris, List<String> otherIdentifiers,
                             List<String> sourceSha512, List<String> securityTxtUrls, boolean referenced) {

    /** SPDX 2.3 cannot say whether a dependency list is complete (R1 Q6). */
    public static final String NOT_EXPRESSIBLE = "not-expressible";

    public ComponentFacts {
        creators = copy(creators);
        creatorFallbacks = copy(creatorFallbacks);
        Map<String, List<String>> props = new LinkedHashMap<>();
        if (properties != null) {
            // The lambda parameter must not be called "name": that is a record component, and javac rejects it.
            properties.forEach((key, values) -> props.put(key, List.copyOf(values)));
        }
        properties = Collections.unmodifiableMap(props);
        concludedLicenses = copy(concludedLicenses);
        declaredLicenses = copy(declaredLicenses);
        unmarkedLicenses = copy(unmarkedLicenses);
        distributionSha512 = copy(distributionSha512);
        componentSha512 = copy(componentSha512);
        sourceUris = copy(sourceUris);
        deployableUris = copy(deployableUris);
        otherIdentifiers = copy(otherIdentifiers);
        sourceSha512 = copy(sourceSha512);
        securityTxtUrls = copy(securityTxtUrls);
    }

    /** Every value of one property, in document order; empty when it is absent. */
    public List<String> property(String name) {
        return properties.getOrDefault(name, List.of());
    }

    private static List<String> copy(List<String> values) {
        return values == null ? List.of() : List.copyOf(values);
    }

    /** Collects one component's values while an extractor walks a document. */
    static final class Builder {

        String ref;
        boolean primary;
        String name;
        String version;
        final List<String> creators = new ArrayList<>();
        final List<String> creatorFallbacks = new ArrayList<>();
        final Map<String, List<String>> properties = new LinkedHashMap<>();
        boolean dependenciesListed;
        String dependencyCompleteness;
        final List<String> concludedLicenses = new ArrayList<>();
        final List<String> declaredLicenses = new ArrayList<>();
        final List<String> unmarkedLicenses = new ArrayList<>();
        final List<String> distributionSha512 = new ArrayList<>();
        final List<String> componentSha512 = new ArrayList<>();
        final List<String> sourceUris = new ArrayList<>();
        final List<String> deployableUris = new ArrayList<>();
        final List<String> otherIdentifiers = new ArrayList<>();
        final List<String> sourceSha512 = new ArrayList<>();
        final List<String> securityTxtUrls = new ArrayList<>();
        boolean referenced;

        /** Adds the value unless it is null. */
        static void add(List<String> list, String value) {
            if (value != null) {
                list.add(value);
            }
        }

        void property(String propertyName, String value) {
            properties.computeIfAbsent(propertyName, k -> new ArrayList<>()).add(value);
        }

        /** Files a CycloneDX licence by its acknowledgement; values other than concluded/declared are ignored. */
        void license(String value, String acknowledgement) {
            if (acknowledgement == null) {
                unmarkedLicenses.add(value);
            } else if (acknowledgement.equals("concluded")) {
                concludedLicenses.add(value);
            } else if (acknowledgement.equals("declared")) {
                declaredLicenses.add(value);
            }
        }

        /** Files a CycloneDX external reference by its type (R1 component tables). */
        void externalReference(String type, String url, List<String> sha512) {
            if (type == null) {
                return;
            }
            switch (type) {
                case "distribution" -> {
                    add(deployableUris, url);
                    distributionSha512.addAll(sha512);
                }
                case "source-distribution" -> {
                    add(sourceUris, url);
                    sourceSha512.addAll(sha512);
                }
                case "vcs" -> add(sourceUris, url);
                case "rfc-9116" -> add(securityTxtUrls, url);
                case "bom" -> referenced = true;
                default -> {
                    // other reference types are not BSI fields
                }
            }
        }

        /** Keeps a purl only when it starts with "pkg:" (R1 "Other unique identifiers"). */
        void purl(String value) {
            if (startsWithIgnoreCase(value, "pkg:")) {
                otherIdentifiers.add(value);
            }
        }

        /** Keeps a CPE only when it starts with "cpe:/" (CPE 2.2) or "cpe:2.3:" (CPE 2.3). */
        void cpe(String value) {
            if (startsWithIgnoreCase(value, "cpe:/") || startsWithIgnoreCase(value, "cpe:2.3:")) {
                otherIdentifiers.add(value);
            }
        }

        /** Keeps a SWID tag ID when it is not blank. */
        void swidTagId(String value) {
            if (value != null && !value.isBlank()) {
                otherIdentifiers.add(value);
            }
        }

        private static boolean startsWithIgnoreCase(String value, String prefix) {
            return value != null && value.regionMatches(true, 0, prefix, 0, prefix.length());
        }

        ComponentFacts build() {
            return new ComponentFacts(ref, primary, name, version, creators, creatorFallbacks, properties,
                    dependenciesListed, dependencyCompleteness, concludedLicenses, declaredLicenses, unmarkedLicenses,
                    distributionSha512, componentSha512, sourceUris, deployableUris, otherIdentifiers, sourceSha512,
                    securityTxtUrls, referenced);
        }
    }
}
