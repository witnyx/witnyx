package com.witnyx.core.report;

import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.checks.quality.FieldCoverage;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.policy.FailOnPolicy;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static com.witnyx.core.report.HtmlText.escape;
import static com.witnyx.core.report.HtmlText.text;

/**
 * The HTML report (spec §10.4): one self-contained page for the person a release is handed to, or an auditor or a
 * buyer who asks what was checked. It holds the whole report, not a summary: every finding the report keeps, the
 * SBOM quality field by field, every data source, the assessments with who approved them and until when, and the
 * next steps. It adds no data of its own; the JSON report stays the contract.
 *
 * <p>The page loads nothing: one {@code <style>} element, no script, no image, no font, and a Content-Security-Policy
 * that keeps it so. It has one light layout with A4 print rules, so it prints to PDF from any browser. Statuses are
 * words, not emoji. Outside text enters only through {@link HtmlText#text}; links go only to our docs and to OSV,
 * through {@link HtmlText#docsUrl} and {@link HtmlText#osvUrl}. The headline, the notes, the end-of-life sentences,
 * the assessment wording and the disclosure lines come from the helpers the text and Markdown writers use
 * ({@link ReportHeadline}, {@link ReportFindings}, {@link EolGroups}, {@link DisclosureText}), so the formats cannot
 * drift apart.
 */
public final class HtmlReportWriter {

    /** The page's Content-Security-Policy: nothing may load, and only the inline style applies. */
    static final String CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";
    static final String NOT_LEGAL_ADVICE = "Witnyx records evidence and points to gaps. This report is not legal advice.";

    private static final String ARROW = "→";
    private static final DateTimeFormatter CHECKED_AT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneOffset.UTC);

    private static final String STYLE = """
            :root { color-scheme: light; }
            * { box-sizing: border-box; }
            html, body { background: #fff; }
            body { margin: 0; color: #1b1b1f; font: 15px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; }
            main { max-width: 60rem; margin: 0 auto; padding: 2.5rem 1.5rem 3rem; }
            h1 { font-size: 1.75rem; line-height: 1.25; margin: .25rem 0 1rem; overflow-wrap: anywhere; }
            h2 { font-size: 1.2rem; margin: 2.25rem 0 .75rem; padding-bottom: .35rem; border-bottom: 1px solid #d0d0d7; }
            h3 { font-size: 1rem; margin: 1.25rem 0 .5rem; }
            p, ul, ol, dl, table { margin: 0 0 .75rem; }
            ul, ol { padding-left: 1.4rem; }
            li { margin: .3rem 0; }
            code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace; font-size: .88em; overflow-wrap: anywhere; }
            a { color: #0b57d0; }
            .kicker { margin: 0; color: #5a5a66; font-size: .8rem; font-weight: 600; letter-spacing: .06em; text-transform: uppercase; }
            .headlines, .lines { list-style: none; padding: 0; }
            .headlines li { margin: .4rem 0; padding: .55rem .8rem; border: 1px solid #d0d0d7; border-left-width: 5px; border-radius: 4px; font-weight: 600; }
            .tag { display: inline-block; min-width: 7.4em; margin-right: .4rem; padding: 0 .4em; border: 1px solid currentColor; border-radius: 3px; font-size: .75rem; font-weight: 700; letter-spacing: .05em; text-align: center; vertical-align: .1em; }
            .status-fail { border-left-color: #b3261e; } .status-fail > .tag { color: #b3261e; }
            .status-warn, .status-incomplete { border-left-color: #8a5a00; } .status-warn > .tag, .status-incomplete > .tag { color: #8a5a00; }
            .status-pass { border-left-color: #1e7b34; } .status-pass > .tag { color: #1e7b34; }
            .status-info { border-left-color: #3a5a8c; } .status-info > .tag { color: #3a5a8c; }
            .facts { display: grid; grid-template-columns: max-content 1fr; gap: .25rem 1.25rem; }
            .facts div { display: contents; }
            .facts dt { color: #5a5a66; }
            .facts dd { margin: 0; overflow-wrap: anywhere; }
            table { width: 100%; border-collapse: collapse; }
            th, td { padding: .4rem .6rem; border-bottom: 1px solid #e2e2e8; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
            thead th { border-bottom-color: #b8b8c2; color: #5a5a66; font-size: .85rem; font-weight: 600; }
            tbody th { width: 15rem; font-weight: 600; }
            .fields td:nth-child(n+2) { white-space: nowrap; }
            .gap td:last-child { color: #b3261e; font-weight: 600; }
            .word-pass { color: #1e7b34; }
            .word-fail { color: #b3261e; }
            .regulatory { padding: .75rem 1rem; border: 1px solid #b3261e; border-radius: 4px; }
            .aside, .more, .legal { color: #5a5a66; font-size: .9rem; }
            footer { margin-top: 2.5rem; padding-top: .75rem; border-top: 1px solid #d0d0d7; color: #5a5a66; font-size: .85rem; }
            @page { size: A4; margin: 16mm 14mm 18mm; }
            @media print {
              body { font-size: 10pt; }
              main { max-width: none; padding: 0; }
              a { color: inherit; text-decoration: none; }
              h2, h3 { break-after: avoid; }
              li, tr, .regulatory { break-inside: avoid; }
              thead { display: table-header-group; }
            }
            """;

    public String write(Report report) {
        List<Finding> exploited = ReportFindings.unresolved(report.findings(), FindingKind.EXPLOITED);
        StringBuilder b = new StringBuilder(24_000);
        appendHead(b, report);
        b.append("<body>\n<main>\n");
        appendHeader(b, report);
        appendSummary(b, report, exploited);
        appendNextSteps(b, report);
        appendExploited(b, report, exploited);
        appendEndOfLife(b, report);
        appendVulnerabilities(b, report);
        appendQuality(b, report);
        appendDisclosure(b, report);
        appendAssessed(b, "assessed", "Assessed as not affected",
                ReportFindings.withStatus(report.findings(), FindingStatus.NOT_AFFECTED));
        appendAssessed(b, "pending-review", "Pending human review",
                ReportFindings.withStatus(report.findings(), FindingStatus.PENDING_REVIEW));
        appendDataSources(b, report);
        appendFooter(b, report);
        return b.append("</main>\n</body>\n</html>\n").toString();
    }

    private static void appendHead(StringBuilder b, Report report) {
        String product = product(report);
        b.append("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
                .append("<meta http-equiv=\"Content-Security-Policy\" content=\"").append(CSP).append("\">\n")
                .append("<meta name=\"referrer\" content=\"no-referrer\">\n")
                .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
                .append("<title>Release security check")
                .append(product == null ? "" : " — " + text(product))
                .append(" · Witnyx</title>\n<style>\n").append(STYLE).append("</style>\n</head>\n");
    }

    private static void appendHeader(StringBuilder b, Report report) {
        String product = product(report);
        b.append("<header>\n<p class=\"kicker\">Witnyx release security check</p>\n<h1>")
                .append(product == null ? "Release security check" : text(product)).append("</h1>\n");
        b.append("<ul class=\"headlines\">\n");
        for (ReportHeadline h : ReportHeadline.of(report)) {
            b.append("<li class=\"").append(statusClass(h.kind().name())).append("\">").append(tag(h.kind().name()))
                    .append(headline(h, report)).append("</li>\n");
        }
        b.append("</ul>\n<dl class=\"facts\">\n");
        fact(b, "Checked", checkedAt(report.checkedAt()));
        fact(b, "SBOM", sbom(report.sbom(), report.result().complete()));
        String notChecked = ReportHeadline.notCheckedNames(report, HtmlReportWriter::code);
        if (notChecked != null) {
            fact(b, "Not checked", notChecked);
        }
        if (report.sbom().sha256() != null) {
            fact(b, "SBOM SHA-256", code(report.sbom().sha256()));
        }
        Result result = report.result();
        fact(b, "Failure rule", result.failOn().isEmpty()
                ? "none: the check only reports"
                : code("--fail-on " + String.join(",", result.failOn())));
        fact(b, "Exit code", result.exitCode() + " (" + exitMeaning(result.exitCode()) + ")");
        if (report.tool() != null) {
            fact(b, "Checked with", text(report.tool().name() + " " + report.tool().version()));
        }
        b.append("</dl>\n</header>\n");
    }

    /** The headline's text; an incomplete run's reasons are outside text, each made safe on its own. */
    private static String headline(ReportHeadline h, Report report) {
        if (h.kind() != ReportHeadline.Kind.INCOMPLETE) {
            return text(h.text());
        }
        List<String> reasons = ReportHeadline.incompleteReasons(report);
        return escape(ReportHeadline.notCheckedText(report.sbom().notChecked()))
                + (reasons.isEmpty() ? "" : " (" + reasons.stream().map(HtmlText::text)
                        .collect(Collectors.joining("; ")) + ")");
    }

    private static String exitMeaning(int exitCode) {
        return switch (exitCode) {
            case 0 -> "the failure rule did not trigger";
            case 1 -> "the failure rule triggered";
            default -> "the check was incomplete and --strict was set";
        };
    }

    /** The SBOM fact; a complete run says how many components had no package URL with a version. */
    private static String sbom(SbomInfo sbom, boolean complete) {
        List<String> parts = new ArrayList<>();
        if (sbom.path() != null) {
            parts.add(code(sbom.path()));
        }
        String format = switch (String.valueOf(sbom.format())) {
            case "cyclonedx" -> "CycloneDX";
            case "spdx" -> "SPDX";
            case "null" -> null;
            default -> text(sbom.format());
        };
        if (format != null) {
            parts.add(sbom.specVersion() == null ? format : format + " " + text(sbom.specVersion()));
        }
        int components = sbom.componentCount();
        parts.add(components + (components == 1 ? " component" : " components"));
        if (complete && sbom.notChecked() > 0) {
            parts.add(sbom.notChecked() + " not checked (no package ID or version)");
        }
        return String.join(", ", parts);
    }

    private static void appendSummary(StringBuilder b, Report report, List<Finding> exploited) {
        b.append("<section id=\"summary\">\n<h2>Summary</h2>\n<table class=\"summary\">\n")
                .append("<thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Result</th></tr></thead>\n<tbody>\n");
        row(b, "Actively exploited", report.summary().exploited() == null
                ? "not checked"
                : markIncomplete(report, String.valueOf(exploited.size())));
        List<Finding> malicious = ReportFindings.unresolvedMalicious(report.findings());
        if (!malicious.isEmpty()) {
            row(b, "Known malicious packages", String.valueOf(malicious.size()));
        }
        row(b, "End of life", endOfLifeCell(report));
        row(b, "SBOM quality", qualityCell(report.quality()));
        row(b, "Disclosure", report.disclosure() == null
                ? "not checked"
                : DisclosureText.securityMdSummary(report.disclosure(), HtmlText::text) + " · "
                        + DisclosureText.securityTxtSummary(report.disclosure(), HtmlText::text));
        row(b, "Other known vulnerabilities", vulnerabilitiesCell(report));
        int notAffected = ReportFindings.withStatus(report.findings(), FindingStatus.NOT_AFFECTED).size();
        int pending = ReportFindings.withStatus(report.findings(), FindingStatus.PENDING_REVIEW).size();
        row(b, "Assessed as not affected", notAffected + (pending > 0 ? " · " + pending + " pending human review" : ""));
        b.append("</tbody>\n</table>\n</section>\n");
    }

    private static void row(StringBuilder b, String check, String result) {
        b.append("<tr><th scope=\"row\">").append(check).append("</th><td>").append(result).append("</td></tr>\n");
    }

    private static String endOfLifeCell(Report report) {
        if (report.summary().eol() == null) {
            return "not checked";
        }
        List<Finding> eol = ReportFindings.unresolved(report.findings(), FindingKind.EOL);
        long past = eol.stream().filter(ReportFindings::isPastEndOfLife).count();
        long soon = EolGroups.soon(report).size();
        long beforeSupportEnd = EolGroups.onlyBeforeSupportEnd(report).size();
        List<String> parts = new ArrayList<>();
        if (past > 0) {
            parts.add(pastText(past));
        }
        if (soon > 0) {
            parts.add(soonText(soon));
        }
        if (beforeSupportEnd > 0) {
            // Each part counts other components, so the parts add up; the section gives the support total.
            parts.add(beforeSupportEnd + (beforeSupportEnd == 1 ? " component ends" : " components end")
                    + " before the support period (" + code(report.supportPeriod().until()) + ")");
        }
        return parts.isEmpty() ? "0" : String.join(" · ", parts);
    }

    private static String qualityCell(QualityResult quality) {
        if (quality == null) {
            return "not checked";
        }
        return "EU legal minimum " + word(quality.euMinimumPass()) + " · Completeness " + quality.score() + "%";
    }

    /** The counts of active findings only; the next row counts the pending ones (Plan 3B ruling 10). */
    private static String vulnerabilitiesCell(Report report) {
        Map<String, Integer> counts = ReportFindings.activeVulnerabilityCounts(report);
        if (counts == null) {
            return "not checked";
        }
        String cell = counts(counts);
        return markIncomplete(report, cell.isEmpty() ? "0" : cell);
    }

    /** A count on an incomplete run is never an all-clear (spec §10.1). */
    private static String markIncomplete(Report report, String cell) {
        return report.result().complete() ? cell : cell + " (incomplete)";
    }

    private static void appendNextSteps(StringBuilder b, Report report) {
        if (report.nextActions().isEmpty()) {
            return;
        }
        b.append("<section id=\"next-steps\">\n<h2>Next steps</h2>\n<ol>\n");
        for (String action : report.nextActions()) {
            b.append("<li>").append(text(action)).append("</li>\n");
        }
        b.append("</ol>\n</section>\n");
    }

    private static void appendExploited(StringBuilder b, Report report, List<Finding> exploited) {
        if (exploited.isEmpty() && report.regulatoryNote() == null) {
            return;
        }
        b.append("<section id=\"exploited\">\n<h2>Actively exploited</h2>\n");
        if (!exploited.isEmpty()) {
            b.append("<ul>\n");
            for (Finding f : exploited) {
                b.append("<li>").append(id(f)).append(" in ").append(component(f))
                        .append(upgrade(f.fix(), " " + ARROW + " no fixed version known yet"))
                        .append(notes(ReportFindings.exploitedNotes(f, HtmlText::text))).append("</li>\n");
            }
            b.append("</ul>\n");
        }
        if (report.regulatoryNote() != null) {
            // Our own text, relayed verbatim: escaped, never cut.
            b.append("<p class=\"regulatory\">").append(escape(report.regulatoryNote().text())).append("</p>\n");
        }
        appendMore(b, exploited);
        b.append("</section>\n");
    }

    private static void appendEndOfLife(StringBuilder b, Report report) {
        List<Finding> eol = ReportFindings.unresolved(report.findings(), FindingKind.EOL);
        List<Finding> past = eol.stream().filter(ReportFindings::isPastEndOfLife).toList();
        List<Finding> soon = EolGroups.soon(report);
        SupportPeriod period = report.supportPeriod();
        if (past.isEmpty() && soon.isEmpty() && period == null) {
            return;
        }
        b.append("<section id=\"end-of-life\">\n<h2>End of life</h2>\n");
        if (!past.isEmpty()) {
            String status = report.result().triggeredBy().contains("eol") ? "FAIL" : "WARN";
            appendEolGroups(b, status, pastText(past.size()), past);
        }
        if (!soon.isEmpty()) {
            appendEolGroups(b, "INFO", soonText(soon.size()), soon);
        }
        if (period != null) {
            // Plan X6: the components that end before the declared support period and are not listed above.
            appendEolGroups(b, "INFO", EolGroups.supportHeading(report, HtmlText::text),
                    EolGroups.onlyBeforeSupportEnd(report));
            List<String> sentences = new ArrayList<>();
            if (period.wasCompared()) {
                sentences.add(EolGroups.comparedSentence(report));
            }
            String ended = EolGroups.endedSentence(report, HtmlText::text);
            if (ended != null) {
                sentences.add(ended);
            }
            if (!sentences.isEmpty()) {
                b.append("<p>").append(String.join(" ", sentences)).append("</p>\n");
            }
        }
        appendMore(b, eol);
        b.append("</section>\n");
    }

    private static void appendEolGroups(StringBuilder b, String status, String heading, List<Finding> findings) {
        b.append("<h3 class=\"").append(statusClass(status)).append("\">").append(tag(status)).append(heading)
                .append("</h3>\n");
        if (findings.isEmpty()) {
            return;
        }
        b.append("<ul>\n");
        for (EolGroups.EolGroup group : EolGroups.of(findings)) {
            b.append("<li>").append(EolGroups.sentence(group, HtmlText::text, ARROW)).append(" (")
                    .append(group.findings().stream().map(HtmlReportWriter::component)
                            .collect(Collectors.joining(", ")))
                    .append(")</li>\n");
        }
        b.append("</ul>\n");
    }

    private static void appendVulnerabilities(StringBuilder b, Report report) {
        // Null when OSV gave no answer; the headline already says so. Only active findings count here: a pending
        // one is listed under "Pending human review" (Plan 3B ruling 10).
        Map<String, Integer> counts = ReportFindings.activeVulnerabilityCounts(report);
        int total = counts == null ? 0 : counts.values().stream().mapToInt(Integer::intValue).sum();
        if (total == 0) {
            return;
        }
        List<Finding> shown = ReportFindings.withStatus(report.findings(), FindingStatus.ACTIVE).stream()
                .filter(f -> f.kind() == FindingKind.VULNERABILITY)
                .toList();
        b.append("<section id=\"vulnerabilities\">\n<h2>Other known vulnerabilities</h2>\n<p>")
                .append(counts(counts)).append("</p>\n<ul>\n");
        for (Finding f : shown) {
            boolean malicious = ReportFindings.isMalicious(f);
            b.append("<li>").append(id(f)).append(" in ").append(component(f)).append(" (")
                    .append(escape(f.severity().id())).append(malicious ? ", known malicious package)" : ")")
                    .append(malicious ? " " + ARROW + " remove it" : upgrade(f.fix(), " " + ARROW + " no fixed version known yet"))
                    .append(notes(ReportFindings.statusNotes(f, HtmlText::text))).append("</li>\n");
        }
        b.append("</ul>\n");
        if (total > shown.size()) {
            b.append("<p class=\"aside\">")
                    .append(shown.size() == 1 ? "Only the most severe is listed" : "Only the " + shown.size() + " most severe are listed")
                    .append(". Witnyx is not a full vulnerability scanner.</p>\n");
        }
        appendMoreUrl(b, TextReportWriter.VULNERABILITY_DOCS);
        b.append("</section>\n");
    }

    /**
     * The SBOM quality section (spec §7.3), with every field of the profile. When a quality rule failed the build,
     * one FAIL line says why, as in the text report.
     */
    private static void appendQuality(StringBuilder b, Report report) {
        QualityResult quality = report.quality();
        if (quality == null) {
            return;
        }
        Integer failedMinimum = TextReportWriter.qualityMinimum(report.result());
        b.append("<section id=\"sbom-quality\">\n<h2>SBOM quality</h2>\n<dl class=\"facts\">\n");
        fact(b, "EU legal minimum", word(quality.euMinimumPass())
                + (quality.euMinimumReason() == null ? "" : " (" + text(quality.euMinimumReason()) + ")"));
        fact(b, "Completeness", quality.score() + "% against " + text(quality.profile()) + " (" + quality.filled()
                + " of " + quality.expected() + " required values filled)");
        fact(b, "SBOM creator", presence(quality, "sbom-creator"));
        fact(b, "Timestamp", presence(quality, "timestamp"));
        if (quality.generator() != null) {
            fact(b, "Made with", text(quality.generator().version() == null
                    ? quality.generator().name()
                    : quality.generator().name() + " " + quality.generator().version()));
        }
        b.append("</dl>\n");
        List<String> lines = new ArrayList<>();
        if (failedMinimum != null) {
            lines.add(line("FAIL", quality.euMinimumPass()
                    ? "Completeness " + quality.score() + "% is below the minimum of " + failedMinimum + "%"
                    : "EU legal minimum not met"));
        }
        if (quality.formatBelowBaseline()) {
            lines.add(line("INFO", escape(TextReportWriter.FORMAT_BELOW_BASELINE)));
        }
        if (quality.containsVulnerabilityData()) {
            lines.add(line("WARN", escape(TextReportWriter.VULNERABILITY_DATA)));
        }
        appendLines(b, lines);
        if (!quality.biggestGaps().isEmpty()) {
            b.append("<p>Biggest gaps: ").append(quality.biggestGaps().stream()
                    .map(id -> quality.field(id)
                            .map(f -> text(f.label()) + " (" + f.filled() + " of " + f.expected() + ")")
                            .orElse(text(id)))
                    .collect(Collectors.joining(" · "))).append("</p>\n");
        }
        for (String note : quality.notes()) {
            b.append("<p>Note: ").append(text(note)).append("</p>\n");
        }
        b.append("<table class=\"fields\">\n<thead><tr><th scope=\"col\">Field</th><th scope=\"col\">Level</th>")
                .append("<th scope=\"col\">Filled</th></tr></thead>\n<tbody>\n");
        for (FieldCoverage field : quality.fields()) {
            boolean gap = "required".equals(field.level()) && field.filled() < field.expected();
            b.append(gap ? "<tr class=\"gap\">" : "<tr>").append("<td>").append(text(field.label())).append("</td><td>")
                    .append(text(field.level())).append("</td><td>").append(field.filled()).append(" of ")
                    .append(field.expected()).append("</td></tr>\n");
        }
        b.append("</tbody>\n</table>\n<p class=\"legal\">").append(escape(QualityResult.LEGAL_NOTE))
                .append("</p>\n</section>\n");
    }

    private static String presence(QualityResult quality, String id) {
        return quality.field(id).filter(f -> f.filled() > 0).isPresent() ? "present" : "missing";
    }

    /** What was found, then one line per unresolved disclosure finding. File contents are never shown. */
    private static void appendDisclosure(StringBuilder b, Report report) {
        DisclosureResult d = report.disclosure();
        if (d == null) {
            return;
        }
        b.append("<section id=\"disclosure\">\n<h2>Disclosure</h2>\n<ul>\n<li>")
                .append(DisclosureText.securityMdSummary(d, HtmlText::text)).append("</li>\n<li>")
                .append(DisclosureText.securityTxtSummary(d, HtmlText::text)).append("</li>\n</ul>\n");
        List<Finding> findings = report.findings().stream()
                .filter(f -> f.kind() == FindingKind.DISCLOSURE && FailOnPolicy.isUnresolved(f))
                .toList();
        appendLines(b, findings.stream()
                .map(f -> line(f.severity() == Severity.INFO ? "INFO" : "WARN",
                        DisclosureText.line(f, d, HtmlText::text, ARROW)))
                .toList());
        appendMore(b, findings);
        b.append("</section>\n");
    }

    /** Approved assessments, or those pending a person's approval: the assessments are evidence (spec §8.3). */
    private static void appendAssessed(StringBuilder b, String id, String heading, List<Finding> findings) {
        if (findings.isEmpty()) {
            return;
        }
        b.append("<section id=\"").append(id).append("\">\n<h2>").append(heading).append("</h2>\n<ul>\n");
        for (Finding f : findings) {
            b.append("<li>").append(id(f));
            if (f.component() != null) {
                b.append(" in ").append(component(f));
            }
            b.append(ReportFindings.assessmentSuffix(f, HtmlText::text, false));
            if (f.details().get("assessment") instanceof Map<?, ?> a && a.get("note") != null) {
                b.append("<br><span class=\"aside\">Note: ").append(text(String.valueOf(a.get("note"))))
                        .append("</span>");
            }
            b.append("</li>\n");
        }
        b.append("</ul>\n</section>\n");
    }

    /** Every data source, not only those worth a note: an auditor asks what the check relied on. */
    private static void appendDataSources(StringBuilder b, Report report) {
        b.append("<section id=\"data-sources\">\n<h2>Data sources</h2>\n<table>\n<thead><tr>")
                .append("<th scope=\"col\">Source</th><th scope=\"col\">Needed for a complete check</th>")
                .append("<th scope=\"col\">Status</th><th scope=\"col\">Message</th></tr></thead>\n<tbody>\n");
        for (DataSourceStatus source : report.dataSources()) {
            b.append("<tr><td>").append(code(source.name())).append("</td><td>")
                    .append(source.required() ? "yes" : "no").append("</td><td>").append(sourceStatus(source))
                    .append("</td><td>").append(text(source.message())).append("</td></tr>\n");
        }
        b.append("</tbody>\n</table>\n</section>\n");
    }

    private static String sourceStatus(DataSourceStatus source) {
        String status = switch (String.valueOf(source.status())) {
            case "ok" -> "answered";
            case "cached" -> "from the cache";
            case "error" -> "failed";
            case "skipped" -> "skipped";
            default -> text(source.status());
        };
        Long age = source.ageHours();
        return age == null ? status : status + ", " + age + (age == 1 ? " hour old" : " hours old");
    }

    private static void appendFooter(StringBuilder b, Report report) {
        b.append("<footer>\n<p>Checked ").append(checkedAt(report.checkedAt()))
                .append(". The JSON report (").append(code("--output json=FILE"))
                .append(") is the full record, schema ").append(code(report.schema())).append(".</p>\n<p>")
                .append(escape(NOT_LEGAL_ADVICE)).append("</p>\n</footer>\n");
    }

    /** One status line: the tag, then {@code html}, which is already safe. */
    private static String line(String status, String html) {
        return "<li class=\"" + statusClass(status) + "\">" + tag(status) + html + "</li>";
    }

    private static void appendLines(StringBuilder b, List<String> lines) {
        if (lines.isEmpty()) {
            return;
        }
        b.append("<ul class=\"lines\">\n");
        lines.forEach(l -> b.append(l).append('\n'));
        b.append("</ul>\n");
    }

    /** A link to the docs page of the section's findings, its address written out so it prints. */
    private static void appendMore(StringBuilder b, List<Finding> findings) {
        if (!findings.isEmpty()) {
            appendMoreUrl(b, findings.getFirst().docsUrl());
        }
    }

    private static void appendMoreUrl(StringBuilder b, String url) {
        String safe = HtmlText.docsUrl(url);
        if (safe != null) {
            b.append("<p class=\"more\">What to do: <a href=\"").append(safe).append("\" rel=\"noreferrer\">")
                    .append(safe.substring("https://".length())).append("</a></p>\n");
        }
    }

    private static void fact(StringBuilder b, String term, String html) {
        b.append("<div><dt>").append(term).append("</dt><dd>").append(html).append("</dd></div>\n");
    }

    private static String tag(String status) {
        return "<span class=\"tag\">" + status + "</span> ";
    }

    private static String statusClass(String status) {
        return "status-" + status.toLowerCase(java.util.Locale.ROOT);
    }

    private static String word(boolean pass) {
        return pass ? "<strong class=\"word-pass\">pass</strong>" : "<strong class=\"word-fail\">fail</strong>";
    }

    private static String counts(Map<String, Integer> counts) {
        return counts.entrySet().stream()
                .map(e -> e.getValue() + " " + escape(e.getKey()))
                .collect(Collectors.joining(" · "));
    }

    private static String notes(List<String> notes) {
        return notes.isEmpty() ? "" : " (" + String.join("; ", notes) + ")";
    }

    private static String pastText(long count) {
        return count + (count == 1 ? " component past end of life" : " components past end of life");
    }

    private static String soonText(long count) {
        return count + (count == 1
                ? " component reaches end of life within 90 days"
                : " components reach end of life within 90 days");
    }

    /** The finding's ID as code, linked to its OSV page when it is a vulnerability ID that is safe in a link. */
    private static String id(Finding f) {
        String url = f.kind() == FindingKind.EXPLOITED || f.kind() == FindingKind.VULNERABILITY
                ? HtmlText.osvUrl(f.id())
                : null;
        return url == null ? code(f.id()) : "<a href=\"" + url + "\" rel=\"noreferrer\">" + code(f.id()) + "</a>";
    }

    /** " → upgrade to {@code X}", plus " in {@code pom.xml}" when the manifest files are known; else {@code otherwise}. */
    private static String upgrade(Fix fix, String otherwise) {
        if (fix == null || fix.to() == null) {
            return otherwise;
        }
        String files = fix.files().stream().map(HtmlReportWriter::code).collect(Collectors.joining(", "));
        return " " + ARROW + " upgrade to " + code(fix.to()) + (files.isEmpty() ? "" : " in " + files);
    }

    private static String component(Finding f) {
        if (f.component() == null) {
            return "an unknown component";
        }
        return code(f.component().version() == null
                ? f.component().name()
                : f.component().name() + " " + f.component().version());
    }

    private static String code(String outside) {
        return "<code>" + text(outside) + "</code>";
    }

    /** "my-app 2.4.1", or null when the report names no product. Outside text: the caller makes it safe. */
    private static String product(Report report) {
        ProductInfo product = report.product();
        if (product == null || product.name() == null) {
            return null;
        }
        return product.version() == null ? product.name() : product.name() + " " + product.version();
    }

    /** "2026-11-14 09:12 UTC"; the report's own timestamp, so no outside text is shown. */
    private static String checkedAt(String instant) {
        if (instant == null) {
            return "at an unknown time";
        }
        try {
            return CHECKED_AT.format(Instant.parse(instant)) + " UTC";
        } catch (DateTimeParseException e) {
            return "at an unknown time";
        }
    }
}
