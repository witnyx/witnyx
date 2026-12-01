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
import java.util.regex.Pattern;

/**
 * Disclosure readiness (spec §7.4, Plan 2B ruling 10): a SECURITY.md with an email address or web address, and an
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

    private static final String SECURITY_MD = "disclosure:security-md";
    private static final String SECURITY_TXT = "disclosure:security-txt";
    private static final Pattern WEB = Pattern.compile("(?i)https?://[^\\s<>()]+");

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
                yield finding(SECURITY_MD, Severity.MEDIUM, details,
                        new Fix("edit-file", null, List.of(r.securityMdPath())));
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
     * Whether a SECURITY.md text names a security contact: an email address (see {@link Contacts}) or an http(s)
     * URL. ReleaseCheck uses it to choose which SECURITY.md to report.
     */
    public static boolean hasContact(String text) {
        return text != null && (Contacts.containsEmail(text) || WEB.matcher(text).find());
    }
}
