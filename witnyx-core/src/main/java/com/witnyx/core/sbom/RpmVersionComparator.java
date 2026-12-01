package com.witnyx.core.sbom;

import java.util.Comparator;
import java.util.Objects;

/**
 * The version order of rpm, for the RPM-based distributions (Red Hat, Rocky Linux, AlmaLinux, SUSE, openSUSE and
 * others). A version reads {@code [epoch:]version[-release]}: the epoch is the run of digits before a colon at the
 * start (0 when absent), and the release is everything after the last hyphen.
 * <p>
 * The epoch, the version and the release compare in turn with rpm's rpmvercmp. It reads each part as runs of ASCII
 * letters and runs of digits; every other character separates runs and is otherwise ignored, so 1.0 = 1_0. Runs
 * compare in order: digits by value, letters as text, and a run of digits ranks above a run of letters. A tilde
 * ranks below everything, even the end of the part (1.0~rc1 &lt; 1.0); a caret ranks above the end of the part and
 * below everything else (1.0 &lt; 1.0^git1 &lt; 1.0.1). When one part runs out, the other ranks higher. A version
 * with a release ranks above the same version without one.
 * <p>
 * Every text gets a place in the order; only null throws.
 */
public final class RpmVersionComparator implements Comparator<String> {

    public static final RpmVersionComparator INSTANCE = new RpmVersionComparator();

    private RpmVersionComparator() {
    }

    @Override
    public int compare(String a, String b) {
        Evr x = Evr.of(Objects.requireNonNull(a, "version"));
        Evr y = Evr.of(Objects.requireNonNull(b, "version"));
        int c = rpmvercmp(x.epoch(), y.epoch());
        if (c != 0) {
            return c;
        }
        c = rpmvercmp(x.version(), y.version());
        if (c != 0) {
            return c;
        }
        if (x.release() == null || y.release() == null) {
            return Boolean.compare(x.release() != null, y.release() != null);
        }
        return rpmvercmp(x.release(), y.release());
    }

    /** One version split as rpm splits it; the release is null when the version has no hyphen. */
    private record Evr(String epoch, String version, String release) {

        static Evr of(String evr) {
            int digits = 0;
            while (digits < evr.length() && isDigit(evr.charAt(digits))) {
                digits++;
            }
            boolean hasEpoch = digits < evr.length() && evr.charAt(digits) == ':';
            String epoch = hasEpoch && digits > 0 ? evr.substring(0, digits) : "0";
            int versionStart = hasEpoch ? digits + 1 : 0;
            int hyphen = evr.lastIndexOf('-');
            if (hyphen < versionStart) {
                return new Evr(epoch, evr.substring(versionStart), null);
            }
            return new Evr(epoch, evr.substring(versionStart, hyphen), evr.substring(hyphen + 1));
        }
    }

    /** rpm's comparison of one part: -1, 0 or 1. */
    private static int rpmvercmp(String a, String b) {
        if (a.equals(b)) {
            return 0;
        }
        int i = 0;
        int j = 0;
        while (true) {
            i = skipSeparators(a, i);
            j = skipSeparators(b, j);
            boolean aEnded = i == a.length();
            boolean bEnded = j == b.length();
            char x = aEnded ? 0 : a.charAt(i);
            char y = bEnded ? 0 : b.charAt(j);
            if (x == '~' || y == '~') {
                if (x != '~') {
                    return 1;
                }
                if (y != '~') {
                    return -1;
                }
                i++;
                j++;
                continue;
            }
            if (x == '^' || y == '^') {
                if (aEnded) {
                    return -1;
                }
                if (bEnded) {
                    return 1;
                }
                if (x != '^') {
                    return 1;
                }
                if (y != '^') {
                    return -1;
                }
                i++;
                j++;
                continue;
            }
            if (aEnded || bEnded) {
                return aEnded == bEnded ? 0 : (aEnded ? -1 : 1);
            }
            boolean numeric = isDigit(x);
            int aEnd = numeric ? endOfDigits(a, i) : endOfLetters(a, i);
            int bEnd = numeric ? endOfDigits(b, j) : endOfLetters(b, j);
            if (bEnd == j) {
                return numeric ? 1 : -1;
            }
            int c = numeric
                    ? compareNumbers(a.substring(i, aEnd), b.substring(j, bEnd))
                    : Integer.signum(a.substring(i, aEnd).compareTo(b.substring(j, bEnd)));
            if (c != 0) {
                return c;
            }
            i = aEnd;
            j = bEnd;
        }
    }

    private static int skipSeparators(String s, int from) {
        int i = from;
        while (i < s.length() && !isLetter(s.charAt(i)) && !isDigit(s.charAt(i)) && s.charAt(i) != '~'
                && s.charAt(i) != '^') {
            i++;
        }
        return i;
    }

    private static int endOfDigits(String s, int from) {
        int i = from;
        while (i < s.length() && isDigit(s.charAt(i))) {
            i++;
        }
        return i;
    }

    private static int endOfLetters(String s, int from) {
        int i = from;
        while (i < s.length() && isLetter(s.charAt(i))) {
            i++;
        }
        return i;
    }

    /** Compares two runs of ASCII digits by value, whatever their length. */
    private static int compareNumbers(String x, String y) {
        String a = stripLeadingZeros(x);
        String b = stripLeadingZeros(y);
        if (a.length() != b.length()) {
            return Integer.compare(a.length(), b.length());
        }
        return Integer.signum(a.compareTo(b));
    }

    private static String stripLeadingZeros(String digits) {
        int i = 0;
        while (i < digits.length() && digits.charAt(i) == '0') {
            i++;
        }
        return digits.substring(i);
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private static boolean isLetter(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }
}
