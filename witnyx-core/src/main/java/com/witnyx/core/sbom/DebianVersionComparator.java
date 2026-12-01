package com.witnyx.core.sbom;

import java.util.Comparator;
import java.util.Objects;

/**
 * The version order of Debian and Ubuntu packages, as dpkg compares versions (deb-version(7); dpkg's
 * {@code dpkg_version_compare} and {@code verrevcmp}). A version is {@code [epoch:]upstream-version[-debian-revision]}.
 * The epochs are compared as numbers, a missing epoch counting as 0; then the upstream versions; then the revisions,
 * a missing revision counting as empty, so {@code 1.0} equals {@code 1.0-0}.
 * <p>
 * Upstream versions and revisions are compared from the left, alternately a run of non-digits and a run of digits.
 * Runs of digits compare as numbers of any length, an empty run counting as 0. Runs of non-digits compare character
 * by character: a tilde sorts before everything, even the end of the run, then the end of the run, then letters by
 * ASCII value, then every other character. So {@code 1.0~rc1 < 1.0 < 1.0a < 1.0+dfsg}, and a Debian or Ubuntu
 * security update such as {@code 1.2.3-1+deb12u1} or {@code 1.0-1ubuntu0.1} sorts above the version it patches.
 * <p>
 * Every text has a place in the order, also one dpkg refuses, and comparing never throws except for null. The epoch
 * is the text before the first colon when that text is one or more ASCII digits; otherwise there is no epoch and the
 * colon is an ordinary character. The revision is the text after the last hyphen, possibly empty.
 */
public final class DebianVersionComparator implements Comparator<String> {

    public static final DebianVersionComparator INSTANCE = new DebianVersionComparator();

    private DebianVersionComparator() {
    }

    @Override
    public int compare(String a, String b) {
        Objects.requireNonNull(a, "version");
        Objects.requireNonNull(b, "version");
        Parts left = Parts.of(a);
        Parts right = Parts.of(b);
        int c = compareNumbers(left.epoch(), right.epoch());
        if (c != 0) {
            return c;
        }
        c = verrevcmp(left.upstream(), right.upstream());
        return c != 0 ? c : verrevcmp(left.revision(), right.revision());
    }

    /** One version split into its epoch (digits, "0" when absent), upstream version and revision. */
    private record Parts(String epoch, String upstream, String revision) {

        static Parts of(String version) {
            String epoch = "0";
            String rest = version;
            int colon = version.indexOf(':');
            if (colon > 0 && allDigits(version, 0, colon)) {
                epoch = version.substring(0, colon);
                rest = version.substring(colon + 1);
            }
            int hyphen = rest.lastIndexOf('-');
            return hyphen < 0 ? new Parts(epoch, rest, "")
                    : new Parts(epoch, rest.substring(0, hyphen), rest.substring(hyphen + 1));
        }
    }

    /** dpkg's verrevcmp: alternate runs of non-digits and digits, compared as described in the class comment. */
    private static int verrevcmp(String a, String b) {
        int i = 0;
        int j = 0;
        while (i < a.length() || j < b.length()) {
            while ((i < a.length() && !isDigit(a.charAt(i))) || (j < b.length() && !isDigit(b.charAt(j)))) {
                int ac = weight(a, i);
                int bc = weight(b, j);
                if (ac != bc) {
                    return Integer.compare(ac, bc);
                }
                i++;
                j++;
            }
            while (i < a.length() && a.charAt(i) == '0') {
                i++;
            }
            while (j < b.length() && b.charAt(j) == '0') {
                j++;
            }
            int firstDiff = 0;
            while (i < a.length() && isDigit(a.charAt(i)) && j < b.length() && isDigit(b.charAt(j))) {
                if (firstDiff == 0) {
                    firstDiff = Integer.compare(a.charAt(i), b.charAt(j));
                }
                i++;
                j++;
            }
            if (i < a.length() && isDigit(a.charAt(i))) {
                return 1;
            }
            if (j < b.length() && isDigit(b.charAt(j))) {
                return -1;
            }
            if (firstDiff != 0) {
                return firstDiff;
            }
        }
        return 0;
    }

    /**
     * dpkg's {@code order}: the weight of the character at {@code index} within a run of non-digits. A tilde is
     * lowest, then the end of the run (a digit or the end of the text), then letters, then every other character.
     */
    private static int weight(String s, int index) {
        if (index >= s.length()) {
            return 0;
        }
        char c = s.charAt(index);
        if (isDigit(c)) {
            return 0;
        }
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
            return c;
        }
        if (c == '~') {
            return -1;
        }
        return c + 256;
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private static boolean allDigits(String s, int from, int to) {
        for (int k = from; k < to; k++) {
            if (!isDigit(s.charAt(k))) {
                return false;
            }
        }
        return true;
    }

    /** Two runs of ASCII digits as numbers of any length. */
    private static int compareNumbers(String x, String y) {
        String a = withoutLeadingZeros(x);
        String b = withoutLeadingZeros(y);
        return a.length() != b.length() ? Integer.compare(a.length(), b.length()) : a.compareTo(b);
    }

    private static String withoutLeadingZeros(String digits) {
        int k = 0;
        while (k < digits.length() - 1 && digits.charAt(k) == '0') {
            k++;
        }
        return digits.substring(k);
    }
}
