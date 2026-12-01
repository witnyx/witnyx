package com.witnyx.core.feeds.osv;

import java.util.Locale;
import java.util.Map;

/** OSV ecosystem names (https://ossf.github.io/osv-schema/#affectedpackage-field) and the purl types they cover. */
public final class OsvEcosystems {

    private static final Map<String, String> PURL_TYPE_BY_ECOSYSTEM = Map.ofEntries(
            Map.entry("maven", "maven"),
            Map.entry("npm", "npm"),
            Map.entry("pypi", "pypi"),
            Map.entry("go", "golang"),
            Map.entry("nuget", "nuget"),
            Map.entry("crates.io", "cargo"),
            Map.entry("rubygems", "gem"),
            Map.entry("packagist", "composer"),
            Map.entry("pub", "pub"),
            Map.entry("hex", "hex"),
            Map.entry("swifturl", "swift"),
            Map.entry("cran", "cran"));

    private OsvEcosystems() {
    }

    /**
     * False only when the ecosystem is a known language ecosystem of a different purl type. Distribution
     * ecosystems ("Debian:12", "Alpine:v3.20") and unknown names are accepted.
     */
    public static boolean compatible(String ecosystem, String purlType) {
        if (ecosystem == null) {
            return true;
        }
        String base = ecosystem.split(":", 2)[0].trim().toLowerCase(Locale.ROOT);
        String type = PURL_TYPE_BY_ECOSYSTEM.get(base);
        return type == null || type.equals(purlType);
    }
}
