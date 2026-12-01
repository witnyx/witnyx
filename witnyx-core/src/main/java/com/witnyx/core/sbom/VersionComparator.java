package com.witnyx.core.sbom;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A general-purpose version ordering, good enough to pick "the next fixed version" and an end-of-life cycle across
 * Maven, npm and PyPI. A leading "v" before a digit is ignored. Versions split into number and letter tokens.
 * <p>
 * Comparison runs in two phases. First the numeric prefix (the leading run of number tokens) is compared element
 * by element, a missing element counting as 0, so 1 = 1.0 = 1.0.0. Only when the prefixes are equal is the remainder
 * (everything from the first letter token on) compared. In the remainder, numbers compare numerically and beat
 * letters, except that a release qualifier (final, ga, release) counts as 0. Letters compare by rank:
 * alpha &lt; beta &lt; milestone &lt; rc &lt; snapshot &lt; release &lt; sp (post and rev rank with sp, so
 * PyPI's 1.0.post1 sorts above 1.0); known qualifiers of equal rank are
 * equal (GA = Final, a = alpha, rc = cr); unknown qualifiers rank below alpha and compare alphabetically. When one
 * remainder runs out, the other's remaining tokens decide: zeros and release qualifiers change nothing, any other
 * number makes it higher, a pre-release qualifier makes it lower, and "sp", "post" and "rev" make it higher.
 * <p>
 * Distribution packages follow their package manager's rules instead: dpkg's for Debian and Ubuntu
 * ({@link DebianVersionComparator}), apk-tools' for Alpine and the apk-based distributions
 * ({@link AlpineVersionComparator}) and rpm's for the RPM-based ones ({@link RpmVersionComparator}).
 * {@link #forOsvEcosystem} and {@link #forPurlType} give the order for an ecosystem.
 */
public final class VersionComparator implements Comparator<String> {

    public static final VersionComparator INSTANCE = new VersionComparator();

    /** OSV ecosystems whose versions dpkg orders, by the part of the name before any ":" (lower case). */
    private static final Set<String> DPKG_ECOSYSTEMS = Set.of("debian", "ubuntu");

    /** OSV ecosystems whose versions apk-tools orders (osv.dev's apk ecosystems), named as above. */
    private static final Set<String> APK_ECOSYSTEMS = Set.of("alpine", "alpaquita", "bellsoft hardened containers",
            "chainguard", "cleanstart", "minimos", "wolfi");

    /** OSV ecosystems whose versions rpm orders (osv.dev's RPM ecosystems and Photon OS), named as above. */
    private static final Set<String> RPM_ECOSYSTEMS = Set.of("almalinux", "azure linux", "mageia", "openeuler",
            "opensuse", "photon os", "red hat", "rocky linux", "suse");

    private static final Pattern TOKEN = Pattern.compile("\\d+|[A-Za-z]+");
    private static final int RELEASE = 6;
    private static final Map<String, Integer> QUALIFIER_RANK = Map.ofEntries(
            Map.entry("alpha", 1), Map.entry("a", 1),
            Map.entry("beta", 2), Map.entry("b", 2),
            Map.entry("milestone", 3), Map.entry("m", 3),
            Map.entry("rc", 4), Map.entry("cr", 4),
            Map.entry("snapshot", 5),
            Map.entry("final", RELEASE), Map.entry("ga", RELEASE), Map.entry("release", RELEASE),
            Map.entry("sp", 7), Map.entry("post", 7), Map.entry("rev", 7));

    private VersionComparator() {
    }

    /**
     * The version order of an OSV ecosystem, as named in {@code affected[].package.ecosystem}, with or without a
     * release ("Debian:12", "Ubuntu:Pro:18.04:LTS", "Alpine:v3.20", "Red Hat:enterprise_linux:9::appstream") and in
     * any letter case: dpkg's order ({@link DebianVersionComparator}) for Debian and Ubuntu; apk-tools' order
     * ({@link AlpineVersionComparator}) for Alpine, Alpaquita, BellSoft Hardened Containers, Chainguard, CleanStart,
     * MinimOS and Wolfi; rpm's order ({@link RpmVersionComparator}) for AlmaLinux, Azure Linux, Mageia, openEuler,
     * openSUSE, Photon OS, Red Hat, Rocky Linux and SUSE; {@link #INSTANCE} for every other ecosystem and for null.
     */
    public static Comparator<String> forOsvEcosystem(String ecosystem) {
        if (ecosystem == null) {
            return INSTANCE;
        }
        String base = ecosystem.split(":", 2)[0].trim().toLowerCase(Locale.ROOT);
        if (DPKG_ECOSYSTEMS.contains(base)) {
            return DebianVersionComparator.INSTANCE;
        }
        if (APK_ECOSYSTEMS.contains(base)) {
            return AlpineVersionComparator.INSTANCE;
        }
        return RPM_ECOSYSTEMS.contains(base) ? RpmVersionComparator.INSTANCE : INSTANCE;
    }

    /**
     * The version order of a package URL type, in any letter case: dpkg's order ({@link DebianVersionComparator})
     * for "deb", apk-tools' ({@link AlpineVersionComparator}) for "apk", rpm's ({@link RpmVersionComparator}) for
     * "rpm"; {@link #INSTANCE} for every other type and for null.
     */
    public static Comparator<String> forPurlType(String purlType) {
        if (purlType == null) {
            return INSTANCE;
        }
        return switch (purlType.toLowerCase(Locale.ROOT)) {
            case "deb" -> DebianVersionComparator.INSTANCE;
            case "apk" -> AlpineVersionComparator.INSTANCE;
            case "rpm" -> RpmVersionComparator.INSTANCE;
            default -> INSTANCE;
        };
    }

    @Override
    public int compare(String a, String b) {
        Objects.requireNonNull(a, "version");
        Objects.requireNonNull(b, "version");
        List<String> left = tokens(a);
        List<String> right = tokens(b);
        int leftPrefix = numericPrefixLength(left);
        int rightPrefix = numericPrefixLength(right);
        int prefixes = Math.max(leftPrefix, rightPrefix);
        for (int i = 0; i < prefixes; i++) {
            int c = compareNumbers(i < leftPrefix ? left.get(i) : "0", i < rightPrefix ? right.get(i) : "0");
            if (c != 0) {
                return c;
            }
        }
        List<String> leftRest = left.subList(leftPrefix, left.size());
        List<String> rightRest = right.subList(rightPrefix, right.size());
        int n = Math.max(leftRest.size(), rightRest.size());
        for (int i = 0; i < n; i++) {
            int c;
            if (i >= leftRest.size()) {
                c = -tail(rightRest.get(i));
            } else if (i >= rightRest.size()) {
                c = tail(leftRest.get(i));
            } else {
                c = compareTokens(leftRest.get(i), rightRest.get(i));
            }
            if (c != 0) {
                return c;
            }
        }
        return 0;
    }

    private static int numericPrefixLength(List<String> tokens) {
        int n = 0;
        while (n < tokens.size() && isNumber(tokens.get(n))) {
            n++;
        }
        return n;
    }

    /** How a token left over after the other version ran out moves its own version: -1, 0 or 1. */
    private static int tail(String token) {
        if (isNumber(token)) {
            return isZero(token) ? 0 : 1;
        }
        return Integer.compare(rank(token), RELEASE);
    }

    private static int compareTokens(String x, String y) {
        boolean xNumber = isNumber(x);
        boolean yNumber = isNumber(y);
        if (xNumber && yNumber) {
            return compareNumbers(x, y);
        }
        if (xNumber) {
            return compareNumberToLetter(x, rank(y));
        }
        if (yNumber) {
            return -compareNumberToLetter(y, rank(x));
        }
        int rx = rank(x);
        int ry = rank(y);
        if (rx != ry) {
            return Integer.compare(rx, ry);
        }
        if (rx > 0) {
            return 0;
        }
        return x.compareToIgnoreCase(y);
    }

    /**
     * A number against a letter of the given rank, at one position: pre-release letters are below every number,
     * release letters equal zero, "sp" lies between zero and every positive number.
     */
    private static int compareNumberToLetter(String number, int letterRank) {
        if (letterRank == RELEASE) {
            return compareNumbers(number, "0");
        }
        if (letterRank > RELEASE) {
            return isZero(number) ? -1 : 1;
        }
        return 1;
    }

    private static List<String> tokens(String version) {
        String v = version.length() > 1 && (version.charAt(0) == 'v' || version.charAt(0) == 'V')
                && Character.isDigit(version.charAt(1)) ? version.substring(1) : version;
        List<String> out = new ArrayList<>();
        Matcher m = TOKEN.matcher(v);
        while (m.find()) {
            out.add(m.group());
        }
        return out;
    }

    private static int rank(String qualifier) {
        return QUALIFIER_RANK.getOrDefault(qualifier.toLowerCase(Locale.ROOT), 0);
    }

    private static boolean isNumber(String token) {
        return Character.isDigit(token.charAt(0));
    }

    private static boolean isZero(String token) {
        return token.chars().allMatch(ch -> ch == '0');
    }

    private static int compareNumbers(String x, String y) {
        String a = x.replaceFirst("^0+(?=\\d)", "");
        String b = y.replaceFirst("^0+(?=\\d)", "");
        return a.length() != b.length() ? Integer.compare(a.length(), b.length()) : a.compareTo(b);
    }
}
