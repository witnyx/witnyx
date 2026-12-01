package com.witnyx.core.sbom;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One component from an SBOM. {@code purl} is null when the SBOM gives none or it cannot be parsed.
 * Hash keys are normalised with {@link HashAlgorithms#normalize(String)}.
 */
public record Component(String ref, String name, String version, Purl purl, String supplier,
                        List<String> licenses, Map<String, String> hashes) {

    public Component {
        licenses = licenses == null ? List.of() : List.copyOf(licenses);
        hashes = hashes == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(hashes));
    }

    /** Whether the component can be looked up in the public data: it has a package URL that names a version. */
    public boolean hasVersionedPurl() {
        return purl != null && purl.version() != null;
    }
}
