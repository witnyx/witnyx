package com.witnyx.core.report;

import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.policy.FailOnPolicy;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static com.witnyx.core.report.TerminalText.safe;

/**
 * The human-readable terminal report. An incomplete check is never shown as passing. Every string that comes
 * from the SBOM, a feed or an error message passes through {@link TerminalText#safe} before it is printed.
 *
 * <p>The headline comes from {@link ReportHeadline}, which the Markdown writer shares. Status tags are appended as
 * markers (the character 0x01, the tag name, the character 0x02), and {@link #finish} turns them into
 * {@code [FAIL]} and so on, coloured when the style says so. {@link TerminalText#safe} escapes every control
 * character, so outside text can never forge a marker and is never coloured. In ASCII style every {@code —},
 * {@code →}, {@code ·} and {@code …} in the output is replaced, outside text included (Plan 3A ruling 9).
 */
public final class TextReportWriter {

    private static final String TAG_FAIL = "\001FAIL\002";
    private static final String TAG_WARN = "\001WARN\002";
    private static final String TAG_INCOMPLETE = "\001INCOMPLETE\002";
    private static final String TAG_PASS = "\001PASS\002";
    private static final String TAG_INFO = "\001INFO\002";
    private static final Pattern TAG = Pattern.compile("\001(FAIL|WARN|INCOMPLETE|PASS|INFO)\002");
    private static final Map<String, String> COLOURS = Map.of(
            "FAIL", "\033[31m",
            "WARN", "\033[33m",
            "INCOMPLETE", "\033[33m",
            "PASS", "\033[32m",
            "INFO", "\033[36m");
    private static final String RESET = "\033[0m";
    /** How many component names a grouped end-of-life line shows before "and N more". */
    private static final int COMPONENTS_SHOWN = 3;

    private final TextStyle style;

    /** Unicode punctuation and no colour ({@link TextStyle#PLAIN}). */
    public TextReportWriter() {
        this(TextStyle.PLAIN);
    }

    public TextReportWriter(TextStyle style) {
        this.style = Objects.requireNonNull(style, "style");
    }

    public String write(Report report) {
        StringBuilder b = new StringBuilder("Witnyx release security check");
        ProductInfo product = report.product();
        if (product != null && product.name() != null) {
            b.append(" — ").append(safe(product.name()));
            if (product.version() != null) {
                b.append(' ').append(safe(product.version()));
            }
        }
        b.append("\n\n");

        Result result = report.result();
        List<Finding> exploited = ReportFindings.unresolved(report.findings(), FindingKind.EXPLOITED);
        boolean exploitedTriggered = result.triggeredBy().contains("exploited");
        for (ReportHeadline headline : ReportHeadline.of(report)) {
            b.append(tag(headline.kind())).append(' ').append(safe(headline.text())).append('\n');
            boolean listsExploited = headline.kind() == ReportHeadline.Kind.WARN
                    || (headline.kind() == ReportHeadline.Kind.FAIL && exploitedTriggered);
            if (listsExploited) {
                for (Finding f : exploited) {
                    b.append("  ").append(line(f)).append('\n');
                }
            }
        }

        List<Finding> eol = ReportFindings.unresolved(report.findings(), FindingKind.EOL);
        List<Finding> pastEol = eol.stream().filter(ReportFindings::isPastEndOfLife).toList();
        List<Finding> soonEol = eol.stream().filter(f -> f.severity() == Severity.INFO).toList();
        if (!pastEol.isEmpty()) {
            b.append('\n').append(result.triggeredBy().contains("eol") ? TAG_FAIL : TAG_WARN).append(' ')
                    .append(pastEol.size())
                    .append(pastEol.size() == 1 ? " component past end of life" : " components past end of life")
                    .append('\n');
            for (EolGroups.EolGroup group : EolGroups.of(pastEol)) {
                b.append("  ").append(eolLine(group)).append('\n');
            }
        }
        if (!soonEol.isEmpty()) {
            b.append('\n').append(TAG_INFO).append(' ').append(soonEol.size())
                    .append(soonEol.size() == 1
                            ? " component reaches end of life within 90 days"
                            : " components reach end of life within 90 days")
                    .append('\n');
            for (EolGroups.EolGroup group : EolGroups.of(soonEol)) {
                b.append("  ").append(eolLine(group)).append('\n');
            }
        }

        // Null when OSV gave no answer (Plan 3A ruling 3); the [INCOMPLETE] line already says so. Only active
        // findings count here: a pending one is counted under "Pending human review" (Plan 3B ruling 10).
        Map<String, Integer> counts = ReportFindings.activeVulnerabilityCounts(report);
        int total = counts == null ? 0 : counts.values().stream().mapToInt(Integer::intValue).sum();
        if (total > 0) {
            List<Finding> shown = ReportFindings.withStatus(report.findings(), FindingStatus.ACTIVE).stream()
                    .filter(f -> f.kind() == FindingKind.VULNERABILITY)
                    .toList();
            b.append("\nOther known vulnerabilities: ")
                    .append(counts.entrySet().stream()
                            .map(e -> e.getValue() + " " + e.getKey())
                            .collect(Collectors.joining(" · ")))
                    .append('\n');
            for (Finding f : shown) {
                b.append("  ").append(vulnerabilityLine(f)).append('\n');
            }
            if (total > shown.size()) {
                b.append("  (").append(shown.size())
                        .append(" most severe shown; Witnyx is not a full vulnerability scanner: ")
                        .append(VULNERABILITY_DOCS).append(")\n");
            }
        }

        appendQuality(b, report.quality(), qualityMinimum(result));

        appendDisclosure(b, report);
        appendAssessments(b, report);

        if (report.regulatoryNote() != null) {
            b.append('\n').append(report.regulatoryNote().text()).append('\n');
        }

        for (DataSourceStatus source : report.dataSources()) {
            if (source.worthNoting() && source.message() != null) {
                b.append("Note: ").append(safe(source.name())).append(": ").append(safe(source.message())).append('\n');
            }
        }
        int components = report.sbom().componentCount();
        b.append("\nChecked ").append(report.checkedAt()).append(" · ")
                .append(components).append(components == 1 ? " component" : " components");
        if (result.complete() && report.sbom().notChecked() > 0) {
            b.append(" (").append(report.sbom().notChecked()).append(" not checked: no package ID or version)");
        }
        b.append("\nContinuous monitoring and 24-hour reporting alerts → witnyx.dev\n");
        return finish(b);
    }

    private static final String VULNERABILITY_DOCS = DocsUrls.finding(FindingKind.VULNERABILITY);

    private static final String FORMAT_BELOW_BASELINE = "Format version is below the BSI TR-03183-2 baseline "
            + "(CycloneDX 1.6 or SPDX 3.0.1); SBOMs delivered before 2026-02-20 may still meet TR 2.0.0";
    private static final String VULNERABILITY_DATA =
            "The SBOM contains vulnerability data; BSI TR-03183-2 says an SBOM must not";

    private static final Pattern QUALITY_RULE = Pattern.compile("quality:([0-9]{1,3})");

    /** The minimum of the quality rule that failed the build, e.g. 80 for "quality:80"; null when none did. */
    private static Integer qualityMinimum(Result result) {
        for (String id : result.triggeredBy()) {
            Matcher m = QUALITY_RULE.matcher(id);
            if (m.matches()) {
                return Integer.parseInt(m.group(1));
            }
        }
        return null;
    }

    /**
     * The "SBOM quality" section (spec §7.3). Its strings are ours, never the SBOM's; the reason and the notes still
     * pass through {@link TerminalText#safe}. When a quality rule failed the build, one [FAIL] line says why: the EU
     * legal minimum when that failed, else the completeness score against the rule's minimum.
     *
     * @param failedMinimum the minimum of the quality rule that failed the build; null when none did
     */
    private static void appendQuality(StringBuilder b, QualityResult quality, Integer failedMinimum) {
        if (quality == null) {
            return;
        }
        b.append("\nSBOM quality\n");
        b.append("  EU legal minimum: ").append(quality.euMinimumPass() ? "pass" : "fail");
        if (quality.euMinimumReason() != null) {
            b.append(" (").append(safe(quality.euMinimumReason())).append(')');
        }
        b.append('\n');
        if (failedMinimum != null && !quality.euMinimumPass()) {
            b.append("  ").append(TAG_FAIL).append(" EU legal minimum not met\n");
        }
        b.append("  Completeness: ").append(quality.score()).append("% against ").append(quality.profile())
                .append(" (").append(quality.filled()).append(" of ").append(quality.expected())
                .append(" required values filled)\n");
        if (failedMinimum != null && quality.euMinimumPass()) {
            b.append("  ").append(TAG_FAIL).append(" Completeness ").append(quality.score()).append("% is below the minimum of ")
                    .append(failedMinimum).append("%\n");
        }
        b.append("  SBOM creator: ").append(presence(quality, "sbom-creator"))
                .append(" · Timestamp: ").append(presence(quality, "timestamp")).append('\n');
        if (!quality.biggestGaps().isEmpty()) {
            b.append("  Biggest gaps: ")
                    .append(quality.biggestGaps().stream()
                            .map(id -> quality.field(id)
                                    .map(f -> f.label() + " (" + f.filled() + " of " + f.expected() + ")")
                                    .orElse(id))
                            .collect(Collectors.joining(" · ")))
                    .append('\n');
        }
        if (quality.formatBelowBaseline()) {
            b.append("  ").append(TAG_INFO).append(' ').append(FORMAT_BELOW_BASELINE).append('\n');
        }
        if (quality.containsVulnerabilityData()) {
            b.append("  ").append(TAG_WARN).append(' ').append(VULNERABILITY_DATA).append('\n');
        }
        for (String note : quality.notes()) {
            b.append("  Note: ").append(safe(note)).append('\n');
        }
        b.append("  ").append(QualityResult.LEGAL_NOTE).append('\n');
    }

    private static String presence(QualityResult quality, String id) {
        return quality.field(id).filter(f -> f.filled() > 0).isPresent() ? "present" : "missing";
    }

    /** "Disclosure: …" (spec §10.1): what was found, then one line per finding. File contents are never printed. */
    private static void appendDisclosure(StringBuilder b, Report report) {
        DisclosureResult d = report.disclosure();
        if (d == null) {
            return;
        }
        b.append("\nDisclosure: ").append(securityMdSummary(d)).append(" · ").append(securityTxtSummary(d)).append('\n');
        for (Finding f : report.findings()) {
            if (f.kind() == FindingKind.DISCLOSURE && FailOnPolicy.isUnresolved(f)) {
                b.append("  ").append(f.severity() == Severity.INFO ? TAG_INFO : TAG_WARN).append(' ')
                        .append(disclosureLine(f, d)).append('\n');
            }
        }
    }

    private static String securityMdSummary(DisclosureResult d) {
        String path = safe(String.valueOf(d.securityMdPath()));
        return switch (d.securityMd()) {
            case "found" -> "SECURITY.md found (" + path + ")";
            case "no-contact" -> "SECURITY.md has no contact (" + path + ")";
            case "unreadable" -> "SECURITY.md could not be read (" + path + ")";
            default -> "SECURITY.md missing";
        };
    }

    private static String securityTxtSummary(DisclosureResult d) {
        String source = safe(String.valueOf(d.securityTxtSource()));
        return switch (d.securityTxt()) {
            case "valid" -> "security.txt valid until " + day(d.securityTxtExpires()) + " (" + source + ")";
            case "expiring" -> "security.txt expires on " + day(d.securityTxtExpires()) + " (" + source + ")";
            case "expired" -> "security.txt expired on " + day(d.securityTxtExpires()) + " (" + source + ")";
            case "invalid" -> "security.txt invalid (" + source + ")";
            case "unreachable" -> "security.txt not checked (" + source + " could not be fetched)";
            case "not-checked" -> "security.txt not checked (" + source + ")"; // the data-source note says why
            default -> "security.txt missing";
        };
    }

    private static String disclosureLine(Finding f, DisclosureResult d) {
        String status = String.valueOf(f.details().get("status"));
        if (f.id().equals("disclosure:security-md")) {
            return "missing".equals(status)
                    ? "SECURITY.md missing -> add one with a security contact (email address or URL)"
                    : "SECURITY.md (" + safe(String.valueOf(d.securityMdPath()))
                            + ") has no email address or URL -> add a security contact";
        }
        String source = safe(String.valueOf(d.securityTxtSource()));
        return switch (status) {
            case "missing" -> "security.txt missing -> publish .well-known/security.txt with Contact and Expires (RFC 9116)";
            case "invalid" -> "security.txt (" + source + "): " + problems(f) + " -> fix it (RFC 9116)";
            case "expired" -> "security.txt (" + source + ") expired on " + day(d.securityTxtExpires())
                    + " -> set a new Expires date";
            default -> "security.txt (" + source + ") expires on " + day(d.securityTxtExpires())
                    + " -> renew Expires before then";
        };
    }

    /** The date part of an ISO instant such as "2027-05-20T00:00:00Z". */
    private static String day(String instant) {
        if (instant == null) {
            return "an unknown date";
        }
        return safe(instant.length() >= 10 ? instant.substring(0, 10) : instant);
    }

    private static String problems(Finding f) {
        return f.details().get("problems") instanceof List<?> list && !list.isEmpty()
                ? list.stream().map(p -> safe(String.valueOf(p))).collect(Collectors.joining("; "))
                : "not valid";
    }

    /** "Assessed as not affected" and "Pending human review" (spec §8.3): the assessments are evidence. */
    private static void appendAssessments(StringBuilder b, Report report) {
        List<Finding> notAffected = ReportFindings.withStatus(report.findings(), FindingStatus.NOT_AFFECTED);
        List<Finding> pending = ReportFindings.withStatus(report.findings(), FindingStatus.PENDING_REVIEW);
        if (!notAffected.isEmpty()) {
            b.append("\nAssessed as not affected: ").append(notAffected.size()).append('\n');
            for (Finding f : notAffected) {
                b.append("  ").append(assessmentLine(f)).append('\n');
            }
        }
        if (!pending.isEmpty()) {
            b.append("\nPending human review: ").append(pending.size()).append('\n');
            for (Finding f : pending) {
                b.append("  ").append(assessmentLine(f)).append('\n');
            }
        }
    }

    private static String assessmentLine(Finding f) {
        StringBuilder s = new StringBuilder(safe(f.id()));
        if (f.component() != null) {
            s.append("  ").append(safe(f.component().name()));
            if (f.component().version() != null) {
                s.append(' ').append(safe(f.component().version()));
            }
        }
        return s.append(ReportFindings.assessmentSuffix(f, TerminalText::safe, false)).toString();
    }

    private static String vulnerabilityLine(Finding f) {
        StringBuilder s = new StringBuilder(safe(f.id())).append("  ").append(safe(f.component().name()));
        if (f.component().version() != null) {
            s.append(' ').append(safe(f.component().version()));
        }
        boolean malicious = ReportFindings.isMalicious(f);
        s.append(" (").append(f.severity().id()).append(malicious ? ", known malicious package)" : ")");
        s.append(malicious ? " -> remove it" : upgrade(f.fix(), " -> no fixed version known yet"));
        List<String> notes = ReportFindings.statusNotes(f, TerminalText::safe);
        if (!notes.isEmpty()) {
            s.append(" (").append(String.join("; ", notes)).append(')');
        }
        return s.toString();
    }

    private static String line(Finding f) {
        StringBuilder s = new StringBuilder(safe(f.id())).append("  ").append(safe(f.component().name()));
        if (f.component().version() != null) {
            s.append(' ').append(safe(f.component().version()));
        }
        s.append(upgrade(f.fix(), " -> no fixed version known yet"));
        List<String> notes = ReportFindings.exploitedNotes(f, TerminalText::safe);
        if (!notes.isEmpty()) {
            s.append(" (").append(String.join("; ", notes)).append(')');
        }
        return s.toString();
    }

    /** One line per product and cycle: "Spring Framework 6.0 reached end of life on … (spring-core 6.0.23, …)". */
    private static String eolLine(EolGroups.EolGroup group) {
        return EolGroups.sentence(group, TerminalText::safe, "->") + " (" + components(group.findings()) + ")";
    }

    /**
     * " -> upgrade to X", plus " in pom.xml, core/pom.xml" when the manifest files are known; {@code otherwise}
     * when no fixed version is known. The paths are repository content, so each passes through
     * {@link TerminalText#safe}.
     */
    private static String upgrade(Fix fix, String otherwise) {
        if (fix == null || fix.to() == null) {
            return otherwise;
        }
        String files = fix.files().stream().map(TerminalText::safe).collect(Collectors.joining(", "));
        return " -> upgrade to " + safe(fix.to()) + (files.isEmpty() ? "" : " in " + files);
    }

    /** Up to three "name version" entries, then "and N more". */
    private static String components(List<Finding> findings) {
        String shown = findings.stream()
                .limit(COMPONENTS_SHOWN)
                .map(TextReportWriter::component)
                .collect(Collectors.joining(", "));
        return findings.size() > COMPONENTS_SHOWN
                ? shown + " and " + (findings.size() - COMPONENTS_SHOWN) + " more"
                : shown;
    }

    private static String component(Finding f) {
        if (f.component() == null) {
            return "an unknown component";
        }
        return f.component().version() == null
                ? safe(f.component().name())
                : safe(f.component().name()) + " " + safe(f.component().version());
    }

    private static String tag(ReportHeadline.Kind kind) {
        return switch (kind) {
            case FAIL -> TAG_FAIL;
            case WARN -> TAG_WARN;
            case INCOMPLETE -> TAG_INCOMPLETE;
            case PASS -> TAG_PASS;
        };
    }

    /** Turns every tag marker into its tag, coloured when the style says so, then applies the ASCII style. */
    private String finish(StringBuilder b) {
        Matcher m = TAG.matcher(b);
        StringBuilder out = new StringBuilder(b.length() + 32);
        while (m.find()) {
            String tag = "[" + m.group(1) + "]";
            m.appendReplacement(out, Matcher.quoteReplacement(
                    style.color() ? COLOURS.get(m.group(1)) + tag + RESET : tag));
        }
        m.appendTail(out);
        String text = out.toString();
        return style.ascii() ? toAscii(text) : text;
    }

    /** Every {@code —}, {@code →}, {@code ·} and {@code …} in ASCII, outside text included (Plan 3A ruling 9). */
    private static String toAscii(String text) {
        return text.replace("—", "-").replace("→", "->").replace("·", "|").replace("…", "...");
    }
}
