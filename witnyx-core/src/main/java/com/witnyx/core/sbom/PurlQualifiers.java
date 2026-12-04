package com.witnyx.core.sbom;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The two package URL qualifiers Witnyx reads, kept beside the {@link Purl}: {@code distro}, the distribution release
 * a Linux package was built for (syft writes {@code distro=debian-12}, {@code distro=rhel-8.7}), and {@code epoch},
 * the epoch of an RPM version (syft writes {@code epoch=1} and leaves it out of the version). They decide which of an
 * OSV record's entries apply and how versions compare, never which component a package URL names: {@link Purl}'s
 * equality and canonical form leave them out, so "not affected" matching, {@code diff} and end of life ignore them.
 * <p>
 * Each is null when the package URL does not give it, gives it empty or twice, or cannot decode it; an epoch must be
 * ASCII digits. Keys are read in any letter case, values are percent-decoded, and the subpath after {@code #} is
 * never read.
 */
public record PurlQualifiers(String distro, String epoch) {

    public static final PurlQualifiers NONE = new PurlQualifiers(null, null);

    /** The qualifiers of a package URL as written; {@link #NONE} for null or a text without qualifiers. */
    public static PurlQualifiers parse(String raw) {
        if (raw == null) {
            return NONE;
        }
        int hash = raw.indexOf('#');
        String s = hash >= 0 ? raw.substring(0, hash) : raw;
        int question = s.indexOf('?');
        if (question < 0) {
            return NONE;
        }
        Map<String, List<String>> values = new HashMap<>();
        for (String pair : s.substring(question + 1).split("&")) {
            int equals = pair.indexOf('=');
            if (equals > 0) {
                values.computeIfAbsent(pair.substring(0, equals).toLowerCase(Locale.ROOT), k -> new ArrayList<>())
                        .add(pair.substring(equals + 1));
            }
        }
        String epoch = single(values.get("epoch"));
        if (epoch != null && !epoch.chars().allMatch(c -> c >= '0' && c <= '9')) {
            epoch = null;
        }
        return new PurlQualifiers(single(values.get("distro")), epoch);
    }

    /**
     * The version as rpm and dpkg compare it: for an {@code rpm} or {@code deb} package URL whose version has no
     * epoch of its own, the epoch in front ({@code 1:1.1.1k-9.el8_7}); otherwise the version unchanged. An epoch of
     * 0 changes nothing, as rpm and dpkg read a missing epoch as 0. Null when the package URL has no version.
     */
    public String fullVersion(Purl purl) {
        String version = purl.version();
        if (version == null || epoch == null || epoch.chars().allMatch(c -> c == '0')
                || !("rpm".equals(purl.type()) || "deb".equals(purl.type())) || hasEpoch(version)) {
            return version;
        }
        return epoch + ":" + version;
    }

    private static boolean hasEpoch(String version) {
        int colon = version.indexOf(':');
        return colon > 0 && version.substring(0, colon).chars().allMatch(c -> c >= '0' && c <= '9');
    }

    private static String single(List<String> raw) {
        if (raw == null || raw.size() != 1) {
            return null;
        }
        try {
            String value = Purl.decode(raw.getFirst());
            return value.isEmpty() ? null : value;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
