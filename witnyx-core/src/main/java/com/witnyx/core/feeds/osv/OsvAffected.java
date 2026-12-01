package com.witnyx.core.feeds.osv;

import java.util.List;

/** One "affected" entry of an OSV record: the package and every version that fixes it. */
public record OsvAffected(String ecosystem, String name, String purl, List<String> fixedVersions) {

    public OsvAffected {
        fixedVersions = fixedVersions == null ? List.of() : List.copyOf(fixedVersions);
    }
}
