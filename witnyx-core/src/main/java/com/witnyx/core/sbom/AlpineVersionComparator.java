package com.witnyx.core.sbom;

import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/**
 * The version order of apk-tools 3, the package manager of Alpine Linux and of the apk-based distributions (Wolfi,
 * Chainguard and others). A version reads {@code number{.number}...{letter}{_suffix{number}}...{~hash}{-rN}}.
 * <p>
 * Two versions are read token by token. Where both have a token of the same kind, the tokens compare: numbers by
 * value (except that after the first number, a number with a leading zero compares as text, so 1.01 &lt; 1.010
 * &lt; 1.1), a letter by its character, a suffix by its rank (alpha &lt; beta &lt; pre &lt; rc &lt; no suffix &lt;
 * cvs &lt; svn &lt; git &lt; hg &lt; p), a commit hash as text and the revision by value. Where the versions part,
 * a pre-release suffix (alpha, beta, pre, rc) ranks lowest; otherwise the token that may come later in a version
 * ranks lower, so 1.0 &lt; 1.0a &lt; 1.0.1 and 1.0 &lt; 1.0-r0 &lt; 1.0_p1.
 * <p>
 * A version apk-tools refuses ends at the first token it cannot read: it ranks below the valid version it starts
 * with and above that version's pre-releases, and level with any other version that ends at the same place. Numbers
 * of any length compare by value, where apk-tools keeps 64 bits. apk-tools 2 orders a few versions with leading
 * zeros differently (8.2.0015 above 8.2.002).
 */
public final class AlpineVersionComparator implements Comparator<String> {

    public static final AlpineVersionComparator INSTANCE = new AlpineVersionComparator();

    /** Suffixes by rank; the empty entry stands for "no suffix" and is never read from a version. */
    private static final List<String> SUFFIXES = List.of("alpha", "beta", "pre", "rc", "", "cvs", "svn", "git", "hg",
            "p");
    private static final int NO_SUFFIX = 4;

    /** Token kinds in the order apk-tools allows them; where two versions part, the later kind ranks lower. */
    private enum Kind { FIRST_NUMBER, NUMBER, LETTER, SUFFIX, SUFFIX_NUMBER, COMMIT_HASH, REVISION, END, INVALID }

    private AlpineVersionComparator() {
    }

    @Override
    public int compare(String a, String b) {
        Objects.requireNonNull(a, "version");
        Objects.requireNonNull(b, "version");
        Tokens left = new Tokens(a);
        Tokens right = new Tokens(b);
        Token x = left.first();
        Token y = right.first();
        while (x.kind() == y.kind() && x.kind().compareTo(Kind.END) < 0) {
            int c = compareSameKind(x, y);
            if (c != 0) {
                return c;
            }
            x = left.next(x.kind());
            y = right.next(y.kind());
        }
        if (x.kind() == y.kind()) {
            return 0;
        }
        if (x.isPreRelease()) {
            return -1;
        }
        if (y.isPreRelease()) {
            return 1;
        }
        return Integer.compare(y.kind().ordinal(), x.kind().ordinal());
    }

    private static int compareSameKind(Token x, Token y) {
        return switch (x.kind()) {
            case NUMBER -> x.text().charAt(0) == '0' || y.text().charAt(0) == '0'
                    ? Integer.signum(x.text().compareTo(y.text()))
                    : compareNumbers(x.text(), y.text());
            case FIRST_NUMBER, SUFFIX_NUMBER, REVISION -> compareNumbers(x.text(), y.text());
            case LETTER, COMMIT_HASH -> Integer.signum(x.text().compareTo(y.text()));
            case SUFFIX -> Integer.compare(x.suffix(), y.suffix());
            case END, INVALID -> 0;
        };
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
        while (i < digits.length() - 1 && digits.charAt(i) == '0') {
            i++;
        }
        return digits.substring(i);
    }

    private record Token(Kind kind, String text, int suffix) {

        static Token of(Kind kind, String text) {
            return new Token(kind, text, -1);
        }

        boolean isPreRelease() {
            return kind == Kind.SUFFIX && suffix < NO_SUFFIX;
        }
    }

    /** Reads one version token by token, each kind allowed only where apk-tools allows it. */
    private static final class Tokens {

        private static final Token END = Token.of(Kind.END, "");
        private static final Token INVALID = Token.of(Kind.INVALID, "");

        private final String version;
        private int pos;

        Tokens(String version) {
            this.version = version;
        }

        Token first() {
            return digits(Kind.FIRST_NUMBER);
        }

        Token next(Kind previous) {
            if (pos == version.length()) {
                return END;
            }
            char c = version.charAt(pos);
            if (isLowerLetter(c)) {
                if (previous.compareTo(Kind.NUMBER) > 0) {
                    return INVALID;
                }
                pos++;
                return Token.of(Kind.LETTER, String.valueOf(c));
            }
            if (c == '.' || isDigit(c)) {
                if (c == '.') {
                    if (previous.compareTo(Kind.NUMBER) > 0) {
                        return INVALID;
                    }
                    pos++;
                }
                return switch (previous) {
                    case FIRST_NUMBER, NUMBER -> digits(Kind.NUMBER);
                    case SUFFIX -> digits(Kind.SUFFIX_NUMBER);
                    default -> INVALID;
                };
            }
            if (c == '_') {
                if (previous.compareTo(Kind.SUFFIX_NUMBER) > 0) {
                    return INVALID;
                }
                pos++;
                int start = pos;
                while (pos < version.length() && isLowerLetter(version.charAt(pos))) {
                    pos++;
                }
                String name = version.substring(start, pos);
                int rank = name.isEmpty() ? -1 : SUFFIXES.indexOf(name);
                return rank < 0 ? INVALID : new Token(Kind.SUFFIX, name, rank);
            }
            if (c == '~') {
                if (previous.compareTo(Kind.COMMIT_HASH) >= 0) {
                    return INVALID;
                }
                pos++;
                int start = pos;
                while (pos < version.length() && isHexDigit(version.charAt(pos))) {
                    pos++;
                }
                return pos == start ? INVALID : Token.of(Kind.COMMIT_HASH, version.substring(start, pos));
            }
            if (c == '-') {
                if (previous.compareTo(Kind.REVISION) >= 0 || !version.startsWith("-r", pos)) {
                    return INVALID;
                }
                pos += 2;
                return digits(Kind.REVISION);
            }
            return INVALID;
        }

        private Token digits(Kind kind) {
            int start = pos;
            while (pos < version.length() && isDigit(version.charAt(pos))) {
                pos++;
            }
            return pos == start ? INVALID : Token.of(kind, version.substring(start, pos));
        }

        private static boolean isDigit(char c) {
            return c >= '0' && c <= '9';
        }

        private static boolean isLowerLetter(char c) {
            return c >= 'a' && c <= 'z';
        }

        private static boolean isHexDigit(char c) {
            return isDigit(c) || (c >= 'a' && c <= 'f');
        }
    }
}
