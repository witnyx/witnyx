package com.witnyx.core.feeds.osv;

import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * The distribution release a Linux package was built for, as OSV names it in {@code affected[].package.ecosystem}: the
 * distribution ("Debian") and the release ("12"), or null when only the distribution is known. {@link #read} chooses
 * which entries of an OSV record to read for the package (issue #69).
 * <p>
 * The distribution comes from the package URL's {@code distro} qualifier, as SBOM tools write it:
 * {@code <id>-<version>} with the os-release ID ({@code debian-12}, {@code debian-12.7}, {@code ubuntu-22.04},
 * {@code alpine-3.20.3}, {@code rhel-8.7}, {@code rocky-9.3}, {@code rocky-linux-8}, {@code almalinux-9.3}), or a
 * Debian or Ubuntu codename ({@code bookworm}, {@code jammy}). When {@code distro} is the version alone
 * ({@code pkg:apk/alpine/...?distro=3.20.3}) or absent, it comes from the package URL's namespace. Debian, Red Hat,
 * Rocky Linux and AlmaLinux releases are the major version; Ubuntu's are {@code 22.04}; Alpine's are {@code v3.20}. A
 * release such as {@code sid} or {@code edge} leaves the release null. Any other distribution gives none, and so do a
 * namespace and a {@code distro} that name two different distributions.
 */
public record DistroRelease(String distribution, String release) {

    /** How an OSV entry's ecosystem fits a release; {@link #read} prefers them in this order. */
    public enum Fit {
        /** The release itself: "Debian:12", "Ubuntu:22.04:LTS", "Alpine:v3.20", "AlmaLinux:8". */
        RELEASE,
        /** A variant that names the release among other parts: "Ubuntu:Pro:22.04:LTS", "Red Hat:enterprise_linux:8". */
        VARIANT,
        /** Another release with the same major version, such as a Red Hat extended-support stream: "rhel_eus:8.6". */
        SAME_MAJOR,
        /**
         * Null, an ecosystem outside the table, a known distribution that names no release ("Debian", even "Ubuntu"
         * for Debian), or this distribution when the release is not known.
         */
        UNKNOWN,
        /** This distribution, the release known, and every release the ecosystem names another one: "AlmaLinux:9". */
        OTHER_RELEASE,
        /** Another distribution Witnyx knows, with a release: "Rocky Linux:8" for AlmaLinux. */
        OTHER_DISTRIBUTION
    }

    /** os-release IDs and package URL namespaces, as OSV names the distribution. */
    private static final Map<String, String> DISTRIBUTIONS = Map.of(
            "debian", "Debian",
            "ubuntu", "Ubuntu",
            "alpine", "Alpine",
            "rhel", "Red Hat",
            "redhat", "Red Hat",
            "rocky", "Rocky Linux",
            "rocky-linux", "Rocky Linux",
            "almalinux", "AlmaLinux");

    /** The distributions as OSV names them, in lower case. */
    private static final Set<String> OSV_NAMES = DISTRIBUTIONS.values().stream()
            .map(d -> d.toLowerCase(Locale.ROOT)).collect(Collectors.toUnmodifiableSet());

    private static final Map<String, String> DEBIAN_CODENAMES = Map.of(
            "jessie", "8", "stretch", "9", "buster", "10", "bullseye", "11", "bookworm", "12", "trixie", "13",
            "forky", "14", "duke", "15");

    private static final Map<String, String> UBUNTU_CODENAMES = Map.ofEntries(
            Map.entry("trusty", "14.04"), Map.entry("xenial", "16.04"), Map.entry("bionic", "18.04"),
            Map.entry("focal", "20.04"), Map.entry("jammy", "22.04"), Map.entry("kinetic", "22.10"),
            Map.entry("lunar", "23.04"), Map.entry("mantic", "23.10"), Map.entry("noble", "24.04"),
            Map.entry("oracular", "24.10"), Map.entry("plucky", "25.04"), Map.entry("questing", "25.10"));

    /** A version in {@code distro}, with anything after the major and minor numbers. */
    private static final Pattern VERSION = Pattern.compile("v?(\\d+)(?:\\.(\\d+))?(?:[.\\-_+~].*)?");

    /** A part of an OSV ecosystem that names a release: "12", "22.04", "v3.20", "8.6". */
    private static final Pattern RELEASE_PART = Pattern.compile("v?\\d+(?:\\.\\d+)*");

    /** @throws NullPointerException without a distribution; the release may be null */
    public DistroRelease {
        Objects.requireNonNull(distribution, "distribution");
    }

    /**
     * The distribution and release of this package URL, if Witnyx knows how OSV names its distribution. Empty when
     * neither {@code distro} nor the namespace names one, and when the two name different distributions
     * ({@code pkg:deb/debian/...?distro=ubuntu-22.04}): any doubt then keeps every entry.
     */
    public static Optional<DistroRelease> of(Purl purl, PurlQualifiers qualifiers) {
        String fromNamespace = purl.namespace() == null ? null
                : DISTRIBUTIONS.get(purl.namespace().toLowerCase(Locale.ROOT));
        String distro = qualifiers.distro();
        if (distro == null || distro.isBlank()) {
            return Optional.ofNullable(fromNamespace).map(d -> new DistroRelease(d, null));
        }
        String value = distro.strip().toLowerCase(Locale.ROOT);
        String id = idOf(value);
        String version = id == null ? value : value.substring(Math.min(value.length(), id.length() + 1));
        String distribution;
        String release;
        if (DEBIAN_CODENAMES.containsKey(version) && (id == null || DISTRIBUTIONS.get(id).equals("Debian"))) {
            distribution = "Debian";
            release = DEBIAN_CODENAMES.get(version);
        } else if (UBUNTU_CODENAMES.containsKey(version) && (id == null || DISTRIBUTIONS.get(id).equals("Ubuntu"))) {
            distribution = "Ubuntu";
            release = UBUNTU_CODENAMES.get(version);
        } else if (id != null) {
            distribution = DISTRIBUTIONS.get(id);
            release = releaseOf(distribution, version);
        } else if (VERSION.matcher(version).matches() && fromNamespace != null) {
            distribution = fromNamespace;
            release = releaseOf(distribution, version);
        } else {
            return Optional.empty();
        }
        if (fromNamespace != null && !fromNamespace.equals(distribution)) {
            return Optional.empty();
        }
        return Optional.of(new DistroRelease(distribution, release));
    }

    /** The longest os-release ID that {@code value} is, or starts with followed by a hyphen; null if none. */
    private static String idOf(String value) {
        String id = null;
        for (String known : DISTRIBUTIONS.keySet()) {
            boolean names = value.equals(known) || value.startsWith(known + "-");
            if (names && (id == null || known.length() > id.length())) {
                id = known;
            }
        }
        return id;
    }

    /** The release a version names, as OSV writes it for the distribution; null when it names none. */
    private static String releaseOf(String distribution, String version) {
        Matcher m = VERSION.matcher(version);
        if (!m.matches()) {
            return null;
        }
        String major = m.group(1);
        String minor = m.group(2);
        return switch (distribution) {
            case "Ubuntu" -> minor == null ? null : major + "." + minor;
            case "Alpine" -> minor == null ? null : "v" + major + "." + minor;
            default -> major;
        };
    }

    /**
     * How an OSV ecosystem fits this release. A release is a part shaped like a version; for Debian, Red Hat, Rocky
     * Linux and AlmaLinux only its major version counts, so "Red Hat:enterprise_linux:10.1" is {@link Fit#SAME_MAJOR}
     * for Red Hat 10 and "Red Hat:enterprise_linux:9::baseos" is {@link Fit#OTHER_RELEASE} for Red Hat 8. Letter case
     * does not matter, and neither does an "LTS" part.
     */
    public Fit fit(String ecosystem) {
        if (ecosystem == null) {
            return Fit.UNKNOWN;
        }
        String[] parts = ecosystem.split(":", -1);
        String named = parts[0].strip().toLowerCase(Locale.ROOT);
        String[] rest = Arrays.stream(parts, 1, parts.length).map(String::strip)
                .filter(p -> !p.isEmpty() && !p.equalsIgnoreCase("LTS")).toArray(String[]::new);
        List<String> namedReleases = Arrays.stream(rest).map(p -> p.toLowerCase(Locale.ROOT))
                .filter(p -> RELEASE_PART.matcher(p).matches()).toList();
        if (!OSV_NAMES.contains(named) || namedReleases.isEmpty()) {
            return Fit.UNKNOWN;
        }
        if (!named.equals(distribution.toLowerCase(Locale.ROOT))) {
            return Fit.OTHER_DISTRIBUTION;
        }
        if (release == null) {
            return Fit.UNKNOWN;
        }
        if (Arrays.stream(rest).anyMatch(p -> p.equalsIgnoreCase(release))) {
            return rest.length == 1 ? Fit.RELEASE : Fit.VARIANT;
        }
        List<String> releases = namedReleases.stream().map(p -> releaseOf(distribution, p)).toList();
        if (releases.stream().anyMatch(release::equalsIgnoreCase)) {
            return Fit.SAME_MAJOR;
        }
        if (releases.stream().allMatch(Objects::nonNull)) {
            return Fit.OTHER_RELEASE;
        }
        return Fit.UNKNOWN;
    }

    /**
     * The entries to read for this release: without {@link Fit#OTHER_DISTRIBUTION} and {@link Fit#OTHER_RELEASE},
     * and of the rest the {@link Fit#RELEASE} entries if there are any, else the {@link Fit#VARIANT} entries if there
     * are any, else all of them, in their order. Empty when every entry names another release or distribution.
     *
     * @param ecosystem each entry's OSV ecosystem ({@code affected[].package.ecosystem}), which may be null
     */
    public <T> List<T> read(List<T> entries, Function<? super T, String> ecosystem) {
        List<T> kept = new ArrayList<>();
        List<T> own = new ArrayList<>();
        List<T> variants = new ArrayList<>();
        for (T entry : entries) {
            Fit fit = fit(ecosystem.apply(entry));
            if (fit == Fit.OTHER_RELEASE || fit == Fit.OTHER_DISTRIBUTION) {
                continue;
            }
            kept.add(entry);
            if (fit == Fit.RELEASE) {
                own.add(entry);
            } else if (fit == Fit.VARIANT) {
                variants.add(entry);
            }
        }
        return List.copyOf(!own.isEmpty() ? own : !variants.isEmpty() ? variants : kept);
    }
}
