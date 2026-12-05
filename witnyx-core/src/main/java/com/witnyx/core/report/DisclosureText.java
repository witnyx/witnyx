package com.witnyx.core.report;

import com.witnyx.core.checks.disclosure.DisclosureResult;

import java.util.List;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;

/**
 * The disclosure wording the text and HTML writers share (spec §10.1): what was found, then one line per finding.
 * File contents are never shown. Our words are plain; each outside value (a path, a URL, a date, a problem) passes
 * through {@code escape}, the writer's own, and {@code arrow} is the writer's "->" or "→".
 */
final class DisclosureText {

    private DisclosureText() {
    }

    /** "SECURITY.md found (.github/SECURITY.md)", "SECURITY.md missing" and so on. */
    static String securityMdSummary(DisclosureResult d, UnaryOperator<String> escape) {
        String path = escape.apply(String.valueOf(d.securityMdPath()));
        return switch (d.securityMd()) {
            case "found" -> "SECURITY.md found (" + path + ")";
            case "no-contact" -> "SECURITY.md has no contact (" + path + ")";
            // A URL that was not fetched: the data-source note says why (offline mode, or the error).
            case "unreadable" -> d.securityMdFromUrl() ? "SECURITY.md not checked (" + path + ")"
                    : "SECURITY.md could not be read (" + path + ")";
            default -> "SECURITY.md missing";
        };
    }

    /** "security.txt valid until 2027-05-20 (https://…)", "security.txt missing" and so on. */
    static String securityTxtSummary(DisclosureResult d, UnaryOperator<String> escape) {
        String source = escape.apply(String.valueOf(d.securityTxtSource()));
        String expires = day(d.securityTxtExpires(), escape);
        return switch (d.securityTxt()) {
            case "valid" -> "security.txt valid until " + expires + " (" + source + ")";
            case "expiring" -> "security.txt expires on " + expires + " (" + source + ")";
            case "expired" -> "security.txt expired on " + expires + " (" + source + ")";
            case "invalid" -> "security.txt invalid (" + source + ")";
            case "unreachable" -> "security.txt not checked (" + source + " could not be fetched)";
            case "not-checked" -> "security.txt not checked (" + source + ")"; // the data-source note says why
            default -> "security.txt missing";
        };
    }

    /** The line for one unresolved disclosure finding: what is wrong, then what to do after the arrow. */
    static String line(Finding f, DisclosureResult d, UnaryOperator<String> escape, String arrow) {
        String status = String.valueOf(f.details().get("status"));
        if (f.id().equals("disclosure:security-md")) {
            return "missing".equals(status)
                    ? "SECURITY.md missing " + arrow + " add one with a security contact (email address or URL)"
                    : "SECURITY.md (" + escape.apply(String.valueOf(d.securityMdPath()))
                            + ") has no email address or reporting URL " + arrow + " add a security contact";
        }
        String source = escape.apply(String.valueOf(d.securityTxtSource()));
        String expires = day(d.securityTxtExpires(), escape);
        return switch (status) {
            case "missing" -> "security.txt missing " + arrow
                    + " publish .well-known/security.txt with Contact and Expires (RFC 9116)";
            case "invalid" -> "security.txt (" + source + "): " + problems(f, escape) + " " + arrow + " fix it (RFC 9116)";
            case "expired" -> "security.txt (" + source + ") expired on " + expires + " " + arrow + " set a new Expires date";
            default -> "security.txt (" + source + ") expires on " + expires + " " + arrow + " renew Expires before then";
        };
    }

    /** The date part of an ISO instant such as "2027-05-20T00:00:00Z"; "an unknown date" when there is none. */
    static String day(String instant, UnaryOperator<String> escape) {
        if (instant == null) {
            return "an unknown date";
        }
        return escape.apply(instant.length() >= 10 ? instant.substring(0, 10) : instant);
    }

    private static String problems(Finding f, UnaryOperator<String> escape) {
        return f.details().get("problems") instanceof List<?> list && !list.isEmpty()
                ? list.stream().map(p -> escape.apply(String.valueOf(p))).collect(Collectors.joining("; "))
                : "not valid";
    }
}
