package com.witnyx.core.sbom;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One component from an SBOM. {@code purl} is null when the SBOM gives none or it cannot be parsed.
 * {@code qualifiers} holds its package URL's {@code distro} and {@code epoch}, and is never null.
 * Hash keys are normalised with {@link HashAlgorithms#normalize(String)}.
 */
public record Component(String ref, String name, String version, Purl purl, String supplier,
                        List<String> licenses, Map<String, String> hashes, PurlQualifiers qualifiers) {

    public Component {
        licenses = licenses == null ? List.of() : List.copyOf(licenses);
        hashes = hashes == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(hashes));
        qualifiers = qualifiers == null ? PurlQualifiers.NONE : qualifiers;
    }

    /** A component whose package URL has neither a {@code distro} nor an {@code epoch}. */
    public Component(String ref, String name, String version, Purl purl, String supplier, List<String> licenses,
                     Map<String, String> hashes) {
        this(ref, name, version, purl, supplier, licenses, hashes, PurlQualifiers.NONE);
    }

    /** Whether the component can be looked up in the public data: it has a package URL that names a version. */
    public boolean hasVersionedPurl() {
        return purl != null && purl.version() != null;
    }
}
