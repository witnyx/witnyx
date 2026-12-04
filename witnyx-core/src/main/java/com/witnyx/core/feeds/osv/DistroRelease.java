package com.witnyx.core.feeds.osv;

import com.witnyx.core.sbom.Purl;

import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The distribution release a Linux package was built for, read from its package URL's {@code distro} qualifier, as
 * OSV names it in {@code affected[].package.ecosystem}: the distribution ("Debian") and the release ("12").
 * <p>
 * The qualifier is read as SBOM tools write it: {@code <id>-<version>} with the os-release ID ({@code debian-12},
 * {@code debian-12.7}, {@code ubuntu-22.04}, {@code alpine-3.20.3}, {@code rhel-8.7}, {@code rocky-9.3},
 * {@code almalinux-9.3}), a Debian or Ubuntu codename ({@code bookworm}, {@code jammy}), or the version alone, with the
 * distribution taken from the package URL's namespace ({@code pkg:apk/alpine/...?distro=3.20.3}). Debian, Red Hat,
 * Rocky Linux and AlmaLinux releases are the major version; Ubuntu's are {@code 22.04}; Alpine's are {@code v3.20}.
 * Any other distribution, and a release such as {@code sid} or {@code edge}, gives none.
 */
record DistroRelease(String distribution, String release) {

    /** os-release IDs and package URL namespaces, as OSV names the distribution. */
    private static final Map<String, String> DISTRIBUTIONS = Map.of(
            "debian", "Debian",
            "ubuntu", "Ubuntu",
            "alpine", "Alpine",
            "rhel", "Red Hat",
            "redhat", "Red Hat",
            "rocky", "Rocky Linux",
            "almalinux", "AlmaLinux");

    private static final Map<String, String> DEBIAN_CODENAMES = Map.of(
            "jessie", "8", "stretch", "9", "buster", "10", "bullseye", "11", "bookworm", "12", "trixie", "13",
            "forky", "14", "duke", "15");

    private static final Map<String, String> UBUNTU_CODENAMES = Map.ofEntries(
            Map.entry("trusty", "14.04"), Map.entry("xenial", "16.04"), Map.entry("bionic", "18.04"),
            Map.entry("focal", "20.04"), Map.entry("jammy", "22.04"), Map.entry("kinetic", "22.10"),
            Map.entry("lunar", "23.04"), Map.entry("mantic", "23.10"), Map.entry("noble", "24.04"),
            Map.entry("oracular", "24.10"), Map.entry("plucky", "25.04"), Map.entry("questing", "25.10"));

    private static final Pattern VERSION = Pattern.compile("v?(\\d+)(?:\\.(\\d+))?(?:[.\\-_+~].*)?");

    /** The release the {@code distro} qualifier names for this package URL, if Witnyx knows how OSV names it. */
    static Optional<DistroRelease> of(Purl purl, String distro) {
        if (distro == null) {
            return Optional.empty();
        }
        String value = distro.strip().toLowerCase(Locale.ROOT);
        String id = null;
        String version = value;
        int hyphen = value.indexOf('-');
        if (hyphen > 0 && DISTRIBUTIONS.containsKey(value.substring(0, hyphen))) {
            id = value.substring(0, hyphen);
            version = value.substring(hyphen + 1);
        }
        if (DEBIAN_CODENAMES.containsKey(version) && (id == null || id.equals("debian"))) {
            return Optional.of(new DistroRelease("Debian", DEBIAN_CODENAMES.get(version)));
        }
        if (UBUNTU_CODENAMES.containsKey(version) && (id == null || id.equals("ubuntu"))) {
            return Optional.of(new DistroRelease("Ubuntu", UBUNTU_CODENAMES.get(version)));
        }
        String distribution = DISTRIBUTIONS.get(id != null ? id
                : purl.namespace() == null ? "" : purl.namespace().toLowerCase(Locale.ROOT));
        Matcher m = VERSION.matcher(version);
        if (distribution == null || !m.matches()) {
            return Optional.empty();
        }
        String major = m.group(1);
        String minor = m.group(2);
        String release = switch (distribution) {
            case "Ubuntu" -> minor == null ? null : major + "." + minor;
            case "Alpine" -> minor == null ? null : "v" + major + "." + minor;
            default -> major;
        };
        return release == null ? Optional.empty() : Optional.of(new DistroRelease(distribution, release));
    }

    /**
     * How well an OSV ecosystem fits this release: 2 when it is the release itself ("Debian:12", "Ubuntu:22.04:LTS",
     * "Alpine:v3.20", "Rocky Linux:9"); 1 when it is a variant of the release, which names the release among other
     * parts ("Ubuntu:Pro:22.04:LTS", "Red Hat:enterprise_linux:8::baseos"); 0 for any other ecosystem and for null.
     * Letter case does not matter.
     */
    int rank(String ecosystem) {
        if (ecosystem == null) {
            return 0;
        }
        String[] parts = ecosystem.split(":", -1);
        if (!parts[0].strip().equalsIgnoreCase(distribution)) {
            return 0;
        }
        String[] rest = Arrays.stream(parts, 1, parts.length).map(String::strip)
                .filter(p -> !p.isEmpty() && !p.equalsIgnoreCase("LTS")).toArray(String[]::new);
        if (Arrays.stream(rest).noneMatch(p -> p.equalsIgnoreCase(release))) {
            return 0;
        }
        return rest.length == 1 ? 2 : 1;
    }
}
