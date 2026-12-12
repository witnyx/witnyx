package com.witnyx.core.checks;

import com.witnyx.core.Contacts;
import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.checks.disclosure.DisclosureSources;
import com.witnyx.core.checks.disclosure.SecurityTxt;
import com.witnyx.core.report.DocsUrls;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.Severity;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Disclosure readiness (spec §7.4, Plan 2B ruling 10): a SECURITY.md with an email address or a reporting URL, and an
 * RFC 9116 security.txt with a Contact and an Expires date in the future. It reads only what
 * {@link com.witnyx.core.ReleaseCheck} gathered, and never copies file contents into a finding.
 */
public final class DisclosureCheck implements Check {

    public static final String DOCS_URL = DocsUrls.finding(FindingKind.DISCLOSURE);

    static final Duration EXPIRY_WARNING = Duration.ofDays(30);
    static final String SECURITY_MD_TEMPLATE = """
            # Security policy

            ## Reporting a vulnerability

            Please report security vulnerabilities privately to: (add your security contact here)
            Do not open a public issue for a security problem.
            Tell us which versions are affected and how to reproduce the problem.
            We will confirm that we received your report and keep you informed until it is fixed.
            """;

    /** The ID of the SECURITY.md finding. */
    public static final String SECURITY_MD = "disclosure:security-md";
    /** The ID of the security.txt finding. */
    public static final String SECURITY_TXT = "disclosure:security-txt";
    // Every quantifier over file text is bounded and possessive, so no line of a 64 KiB SECURITY.md can make a
    // pattern slow (each start scans at most a few thousand characters, and never backtracks).
    private static final Pattern WEB = Pattern.compile("(?i)https?://[^\\s<>()\\[\\]\"']{1,2000}+");
    /** A badge: a Markdown image inside a link. Taken out first, so its link does not survive the image. */
    private static final Pattern BADGE =
            Pattern.compile("\\[!\\[[^\\]\\n]{0,500}+\\]\\([^)\\n]{0,2000}+\\)\\]\\([^)\\n]{0,2000}+\\)");
    private static final Pattern IMAGE =
            Pattern.compile("(?i)!\\[[^\\]\\n]{0,500}+\\]\\([^)\\n]{0,2000}+\\)|<img\\b[^>]{0,2000}+>");
    /** A Markdown link: its text, then its address. */
    private static final Pattern LINK = Pattern.compile("\\[([^\\]\\n]{0,500}+)\\]\\(([^)\\n]{0,2000}+)\\)");
    private static final Pattern LICENCE = Pattern.compile("(?i)licen[cs]e");
    /** An address of a reporting service, or one whose host or path is about security or reporting. */
    private static final Pattern REPORTING_ADDRESS = Pattern.compile(
            "(?i)security|advisor|vulnerab|disclos|report|bounty|hackerone|bugcrowd|intigriti|yeswehack|huntr");
    /** A line about reporting; the address may sit on it. */
    private static final Pattern REPORTING_LINE = Pattern.compile("(?i)report|security|vulnerab|disclos|contact");
    /** A heading about reporting. "Security" alone is not enough: it is the title of every SECURITY.md. */
    private static final Pattern REPORTING_HEADING = Pattern.compile("(?i)report|vulnerab|disclos|contact");
    private static final Pattern HEADING = Pattern.compile("^ {0,3}#{1,6}[ \\t]++(.{0,500}+)");

    @Override
    public List<Finding> run(CheckContext context) {
        DisclosureSources sources = context.disclosure();
        if (sources == null) {
            return List.of();
        }
        DisclosureResult result = result(sources, context.now());
        List<Finding> findings = new ArrayList<>();
        Finding md = securityMdFinding(result);
        if (md != null) {
            findings.add(md);
        }
        Finding txt = securityTxtFinding(sources, result, context.now());
        if (txt != null) {
            findings.add(txt);
        }
        return findings;
    }

    /** What was found, for the report's "disclosure" section. */
    public static DisclosureResult result(DisclosureSources sources, Instant now) {
        String md = sources.securityMdContent() != null
                ? (hasContact(sources.securityMdContent()) ? "found" : "no-contact")
                : sources.securityMdUnreadable() ? "unreadable" : "missing";
        String txt;
        String expires = null;
        SecurityTxt parsed = sources.securityTxt();
        if (parsed == null) {
            txt = sources.securityTxtSkipped() ? "not-checked" : sources.securityTxtUnreachable() ? "unreachable" : "missing";
        } else if (!parsed.problems().isEmpty()) {
            txt = "invalid";
        } else {
            Instant at = parsed.expires().toInstant();
            expires = at.toString();
            txt = !at.isAfter(now) ? "expired" : at.isBefore(now.plus(EXPIRY_WARNING)) ? "expiring" : "valid";
        }
        return new DisclosureResult(md, sources.securityMdPath(), txt, sources.securityTxtSource(), expires);
    }

    /** The security.txt to start from: Expires one year from today (RFC 9116 recommends less than a year). */
    static String securityTxtTemplate(Instant now) {
        LocalDate expires = LocalDate.ofInstant(now, ZoneOffset.UTC).plusYears(1);
        return "Contact: mailto:security@example.com\n"
                + "Expires: " + expires + "T00:00:00Z\n"
                + "Preferred-Languages: en\n";
    }

    private static Finding securityMdFinding(DisclosureResult r) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("status", r.securityMd());
        return switch (r.securityMd()) {
            case "missing" -> {
                details.put("template", SECURITY_MD_TEMPLATE);
                yield finding(SECURITY_MD, Severity.MEDIUM, details, new Fix("add-file", null, List.of("SECURITY.md")));
            }
            case "no-contact" -> {
                details.put("path", r.securityMdPath());
                details.put("template", SECURITY_MD_TEMPLATE);
                // A repository file can be edited in a pull request; a SECURITY.md URL cannot.
                yield finding(SECURITY_MD, Severity.MEDIUM, details, new Fix("edit-file", null,
                        r.securityMdFromUrl() ? List.of() : List.of(r.securityMdPath())));
            }
            default -> null;
        };
    }

    private static Finding securityTxtFinding(DisclosureSources sources, DisclosureResult r, Instant now) {
        // A repository file can be edited in a pull request; a URL cannot.
        List<String> files = sources.securityTxtFromUrl() || r.securityTxtSource() == null
                ? List.of() : List.of(r.securityTxtSource());
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("status", r.securityTxt());
        details.put("source", r.securityTxtSource());
        return switch (r.securityTxt()) {
            case "missing" -> {
                details.put("template", securityTxtTemplate(now));
                yield finding(SECURITY_TXT, Severity.MEDIUM, details, new Fix("add-file", null, files));
            }
            case "invalid" -> {
                details.put("problems", sources.securityTxt().problems());
                details.put("template", securityTxtTemplate(now));
                yield finding(SECURITY_TXT, Severity.MEDIUM, details, new Fix("edit-file", null, files));
            }
            case "expired" -> {
                details.put("expires", r.securityTxtExpires());
                details.put("template", securityTxtTemplate(now));
                yield finding(SECURITY_TXT, Severity.MEDIUM, details, new Fix("edit-file", null, files));
            }
            case "expiring" -> {
                details.put("expires", r.securityTxtExpires());
                yield finding(SECURITY_TXT, Severity.INFO, details, new Fix("edit-file", null, files));
            }
            default -> null;
        };
    }

    private static Finding finding(String id, Severity severity, Map<String, Object> details, Fix fix) {
        return new Finding(id, FindingKind.DISCLOSURE, severity, FindingStatus.ACTIVE, null, details, fix, DOCS_URL);
    }

    /**
     * Whether a SECURITY.md text names a security contact: an email address (see {@link Contacts}), or an http(s)
     * URL that looks like a way to report (audit 2026-12-02). Badges, images and licence links are left out first.
     * A URL then counts when its address is about security or reporting, or names a reporting service such as
     * HackerOne; when its line mentions reporting, security, vulnerabilities, disclosure or a contact; or when the
     * nearest heading above it mentions reporting, vulnerabilities, disclosure or a contact. ReleaseCheck uses it to
     * choose which SECURITY.md to report.
     */
    public static boolean hasContact(String text) {
        if (text == null) {
            return false;
        }
        if (Contacts.containsEmail(text)) {
            return true;
        }
        String withoutImages = IMAGE.matcher(BADGE.matcher(text).replaceAll(" ")).replaceAll(" ");
        String links = LINK.matcher(withoutImages).replaceAll(link ->
                LICENCE.matcher(link.group(1)).find() || LICENCE.matcher(link.group(2)).find()
                        ? " " : Matcher.quoteReplacement(link.group()));
        String heading = "";
        for (String line : links.split("\\R")) {
            Matcher title = HEADING.matcher(line);
            if (title.lookingAt()) {
                heading = title.group(1); // and an address on the heading line belongs to its own section
            }
            Matcher web = WEB.matcher(line);
            if (!web.find()) {
                continue;
            }
            // The line without its addresses, so an address about something else does not count by its own words.
            if (REPORTING_HEADING.matcher(heading).find()
                    || REPORTING_LINE.matcher(WEB.matcher(line).replaceAll(" ")).find()) {
                return true;
            }
            do {
                if (REPORTING_ADDRESS.matcher(web.group()).find()) {
                    return true;
                }
            } while (web.find());
        }
        return false;
    }
}
