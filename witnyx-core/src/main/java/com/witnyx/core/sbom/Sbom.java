package com.witnyx.core.sbom;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A format-independent view of an SBOM.
 *
 * @param sha256       hex SHA-256 of the file bytes, recorded as evidence
 * @param rootRef      reference of the product itself (CycloneDX metadata.component bom-ref, SPDX described package)
 * @param dependencies reference → references it depends on
 * @param tools        names of the tools that generated the SBOM
 * @param facts        raw values at the BSI TR-03183-2 locations, for the quality check; never null for an SBOM
 *                     read by {@link SbomLoader}
 * @param productPurl  the product's own package URL as the SBOM writes it, qualifiers included (CycloneDX
 *                     metadata.component.purl, the SPDX described package's purl); null when there is none or it is
 *                     not a package URL. {@code witnyx vex export} names the product with it (Plan X3).
 */
public record Sbom(SbomFormat format, String specVersion, String sha256, String productName, String productVersion,
                   String rootRef, List<Component> components, Map<String, List<String>> dependencies,
                   List<String> tools, SbomFacts facts, String productPurl) {

    public Sbom {
        components = components == null ? List.of() : List.copyOf(components);
        Map<String, List<String>> copy = new LinkedHashMap<>();
        if (dependencies != null) {
            dependencies.forEach((ref, on) -> copy.put(ref, List.copyOf(on)));
        }
        dependencies = Collections.unmodifiableMap(copy);
        tools = tools == null ? List.of() : List.copyOf(tools);
    }

    /** {@code raw} without surrounding spaces when it is a package URL; null otherwise. */
    static String purlOrNull(String raw) {
        if (raw == null) {
            return null;
        }
        String text = raw.strip();
        return Purl.tryParse(text).isPresent() ? text : null;
    }
}
