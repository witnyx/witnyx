package com.witnyx.core.report;

import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.checks.quality.FieldCoverage;
import com.witnyx.core.checks.quality.QualityResult;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static com.witnyx.core.report.MarkdownText.code;

/**
 * The Markdown report: the GitHub job summary and the pull-request comment body (spec §10.1; Plan 3A rulings 11
 * and 12). Outside text appears only as {@link MarkdownText#code} spans, so it can inject no Markdown, no HTML and
 * no mention. Every list is capped at {@link #MAX_LIST_ITEMS}, and the whole document stays at or below
 * {@link #MAX_LENGTH} characters. The first line is a hidden marker so the GitHub Action can find and update its
 * own pull-request comment. The filters, the notes and the data-source rule come from the helpers the text writer
 * uses too ({@link ReportHeadline}, {@link EolGroups}, {@link ReportFindings}, {@link DataSourceStatus#worthNoting}),
 * so the two layouts cannot drift apart.
 */
public final class MarkdownReportWriter {

    public static final String MARKER = "<!-- witnyx:release-security-check -->";
    public static final int MAX_LIST_ITEMS = 10;
    public static final int MAX_LENGTH = 60_000;

    static final String TRUNCATED = "Report truncated; see the JSON report.";
    static final String WHY =
            "Why this matters: products sold in the EU must meet the EU Cyber Resilience Act → witnyx.dev";

    private static final String BUILD_FAILED = " — build failed";
    /** How many entries a table cell or a grouped end-of-life line names before "more". */
    private static final int NAMED = 3;
    private static final DateTimeFormatter CHECKED_AT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneOffset.UTC);

    public String write(Report report) {
        List<Finding> exploited = ReportFindings.unresolved(report.findings(), FindingKind.EXPLOITED);
        StringBuilder b = new StringBuilder();
        appendTitle(b, report);
        appendHeadlines(b, report);
        appendTable(b, report, exploited);
        if (report.quality() != null) {
            b.append('\n').append(QualityResult.LEGAL_NOTE).append('\n');
        }
        appendExploited(b, exploited);
        if (report.regulatoryNote() != null) {
            b.append("\n> ").append(report.regulatoryNote().text()).append('\n');
        }
        appendEndOfLife(b, report);
        appendNextSteps(b, report);
        appendAssessments(b, report);
        appendNotes(b, report);
        return fit(b.toString(), footer(report));
    }

    /** The marker, the body and the footer; the body is cut at a line end when the whole would be too long. */
    static String fit(String body, String footer) {
        String head = MARKER + "\n";
        if (head.length() + body.length() + footer.length() <= MAX_LENGTH) {
            return head + body + footer;
        }
        String tail = "\n" + TRUNCATED + "\n";
        int room = MAX_LENGTH - head.length() - footer.length() - tail.length();
        int cut = room <= 0 ? -1 : body.lastIndexOf('\n', room - 1);
        return head + (cut < 0 ? "" : body.substring(0, cut + 1)) + tail + footer;
    }

    private static void appendTitle(StringBuilder b, Report report) {
        b.append("## Witnyx release security check");
        ProductInfo product = report.product();
        if (product != null && product.name() != null) {
            b.append(" — ").append(code(product.version() == null
                    ? product.name()
                    : product.name() + " " + product.version()));
        }
        b.append('\n');
    }

    private static void appendHeadlines(StringBuilder b, Report report) {
        List<ReportHeadline> headlines = ReportHeadline.of(report);
        for (int i = 0; i < headlines.size(); i++) {
            if (i > 0) {
                b.append('\n');
            }
            b.append(headline(headlines.get(i), report)).append('\n');
        }
    }

    private static String headline(ReportHeadline h, Report report) {
        return switch (h.kind()) {
            // ReportHeadline decides the FAIL wording by triggeredBy too: the exploited count, or the rules.
            case FAIL -> report.result().triggeredBy().contains("exploited")
                    ? "❌ **" + ReportHeadline.exploitedAndMaliciousText(
                            ReportFindings.unresolved(report.findings(), FindingKind.EXPLOITED).size(),
                            ReportFindings.unresolvedMalicious(report.findings()).size()) + "**"
                            + BUILD_FAILED
                    : "❌ **Build failed:** " + code("--fail-on " + String.join(",", report.result().triggeredBy()));
            case WARN -> "⚠️ **" + h.text() + "**";
            case INCOMPLETE -> {
                List<String> reasons = ReportHeadline.incompleteReasons(report);
                yield "⚠️ **Incomplete:** " + ReportHeadline.notCheckedText(report.sbom().notChecked())
                        + (reasons.isEmpty() ? "" : " (" + reasons.stream()
                                .map(MarkdownText::code)
                                .collect(Collectors.joining("; ")) + ")");
            }
            case PASS -> "✅ **" + h.text() + "**";
        };
    }

    private static void appendTable(StringBuilder b, Report report, List<Finding> exploited) {
        b.append("\n| Check | Result |\n|---|---|\n");
        row(b, "Actively exploited", exploitedCell(report, exploited));
        List<Finding> malicious = ReportFindings.unresolvedMalicious(report.findings());
        if (!malicious.isEmpty()) {
            // Only when there is one, so a report without them keeps its table (Plan N1).
            row(b, "Known malicious packages", maliciousCell(malicious));
        }
        row(b, "End of life", endOfLifeCell(report));
        row(b, "SBOM quality", qualityCell(report.quality()));
        row(b, "Disclosure", disclosureCell(report.disclosure()));
        row(b, "Other known vulnerabilities", vulnerabilitiesCell(report));
        row(b, "Assessed as not affected", assessedCell(report));
    }

    /** {@code result} may hold outside text in code spans, so its {@code |} are escaped (Plan 3B ruling 11). */
    private static void row(StringBuilder b, String check, String result) {
        b.append("| ").append(check).append(" | ").append(MarkdownText.cell(result)).append(" |\n");
    }

    private static String maliciousCell(List<Finding> malicious) {
        StringBuilder s = new StringBuilder().append(malicious.size()).append(" (").append(malicious.stream()
                .limit(NAMED)
                .map(f -> code(f.id()) + " in " + component(f))
                .collect(Collectors.joining("; ")));
        if (malicious.size() > NAMED) {
            s.append("; …and ").append(malicious.size() - NAMED).append(" more");
        }
        return s.append(')').toString();
    }

    private static String exploitedCell(Report report, List<Finding> exploited) {
        if (report.summary().exploited() == null) {
            return "not checked";
        }
        StringBuilder s = new StringBuilder().append(exploited.size());
        if (!exploited.isEmpty()) {
            s.append(" (").append(exploited.stream()
                    .limit(NAMED)
                    .map(f -> code(f.id()) + " in " + component(f)
                            + (f.fix() != null && f.fix().to() != null ? " → fixed in " + code(f.fix().to()) : ""))
                    .collect(Collectors.joining("; ")));
            if (exploited.size() > NAMED) {
                s.append("; …and ").append(exploited.size() - NAMED).append(" more");
            }
            s.append(')');
        }
        return markIncomplete(report, s.toString());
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
            parts.add(past + (past == 1 ? " component past end of life" : " components past end of life"));
        }
        if (soon > 0) {
            parts.add(soon + (soon == 1
                    ? " component reaches end of life within 90 days"
                    : " components reach end of life within 90 days"));
        }
        if (beforeSupportEnd > 0) {
            // Each part counts other components, so the parts add up; the section below gives the support total.
            parts.add(beforeSupportEnd + (beforeSupportEnd == 1 ? " component ends" : " components end")
                    + " before the support period (" + code(report.supportPeriod().until()) + ")");
        }
        return parts.isEmpty() ? "0" : String.join(" · ", parts);
    }

    /** The labels come from the bundled BSI profile, not from the SBOM. */
    private static String qualityCell(QualityResult quality) {
        if (quality == null) {
            return "not checked";
        }
        String gaps = quality.biggestGaps().stream()
                .map(id -> quality.field(id).map(FieldCoverage::label).orElse(id))
                .collect(Collectors.joining(", "));
        return "EU legal minimum " + (quality.euMinimumPass() ? "✅" : "❌") + " · Completeness " + quality.score() + "%"
                + (gaps.isEmpty() ? "" : " (missing: " + gaps + ")");
    }

    private static String disclosureCell(DisclosureResult d) {
        if (d == null) {
            return "not checked";
        }
        String securityMd = switch (String.valueOf(d.securityMd())) {
            case "found" -> "SECURITY.md ✅";
            case "no-contact" -> "SECURITY.md ⚠️ no contact";
            case "unreadable" -> d.securityMdFromUrl() ? "SECURITY.md not checked" // a URL; a note says why
                    : "SECURITY.md ⚠️ could not be read"; // Task 2 status
            default -> "SECURITY.md ⚠️ missing";
        };
        String securityTxt = switch (String.valueOf(d.securityTxt())) {
            case "valid" -> "security.txt ✅";
            case "expiring" -> "security.txt ⚠️ expires "
                    + (d.securityTxtExpires() == null ? "soon" : code(day(d.securityTxtExpires())));
            case "expired" -> "security.txt ⚠️ expired";
            case "invalid" -> "security.txt ⚠️ invalid";
            case "unreachable" -> "security.txt ⚠️ could not be fetched";
            case "not-checked" -> "security.txt not checked";
            default -> "security.txt ⚠️ missing";
        };
        return securityMd + " · " + securityTxt;
    }

    /** The text report's counts: active findings only; the next row counts the pending ones (Plan 3B ruling 10). */
    private static String vulnerabilitiesCell(Report report) {
        Map<String, Integer> counts = ReportFindings.activeVulnerabilityCounts(report);
        if (counts == null) {
            return "not checked";
        }
        String cell = counts.entrySet().stream()
                .map(e -> e.getValue() + " " + e.getKey())
                .collect(Collectors.joining(" · "));
        return markIncomplete(report, cell.isEmpty() ? "0" : cell);
    }

    private static String assessedCell(Report report) {
        int notAffected = ReportFindings.withStatus(report.findings(), FindingStatus.NOT_AFFECTED).size();
        int pending = ReportFindings.withStatus(report.findings(), FindingStatus.PENDING_REVIEW).size();
        return notAffected + (pending > 0 ? " · " + pending + " pending human review" : "");
    }

    /** A count on an incomplete run is never an all-clear (spec §10.1). */
    private static String markIncomplete(Report report, String cell) {
        return report.result().complete() ? cell : cell + " (incomplete)";
    }

    private static void appendExploited(StringBuilder b, List<Finding> exploited) {
        if (exploited.isEmpty()) {
            return;
        }
        b.append("\n### Actively exploited\n");
        appendList(b, exploited.stream().map(MarkdownReportWriter::exploitedItem).toList(), false);
    }

    private static String exploitedItem(Finding f) {
        StringBuilder s = new StringBuilder(code(f.id())).append(" in ").append(component(f))
                .append(upgrade(f.fix(), " → no fixed version known yet"));
        // The text writer's notes, with each outside value (a date, an ENISA ID) as a code span.
        List<String> notes = ReportFindings.exploitedNotes(f, MarkdownText::code);
        if (!notes.isEmpty()) {
            s.append(" (").append(String.join("; ", notes)).append(')');
        }
        return s.toString();
    }

    private static void appendEndOfLife(StringBuilder b, Report report) {
        List<Finding> eol = ReportFindings.unresolved(report.findings(), FindingKind.EOL);
        List<Finding> past = eol.stream().filter(ReportFindings::isPastEndOfLife).toList();
        List<Finding> soon = EolGroups.soon(report);
        List<Finding> beforeSupportEnd = EolGroups.onlyBeforeSupportEnd(report);
        SupportPeriod period = report.supportPeriod();
        if (past.isEmpty() && soon.isEmpty() && period == null) {
            return;
        }
        List<String> items = new ArrayList<>();
        EolGroups.of(past).forEach(group -> items.add(eolItem(group, "")));
        EolGroups.of(soon).forEach(group -> items.add(eolItem(group, "")));
        EolGroups.of(beforeSupportEnd).forEach(group -> items.add(eolItem(group, ", before the support period ends")));
        b.append("\n### End of life\n");
        if (!items.isEmpty()) {
            appendList(b, items, false);
        }
        if (period != null) {
            // Plan X6: the declared end, how many components were compared, and whether the end has passed.
            StringBuilder s = new StringBuilder("\n**Support period until ").append(code(period.until()))
                    .append(".** ");
            s.append(period.wasCompared() ? EolGroups.comparedSentence(report)
                    : "Not compared: no end-of-life data.");
            String ended = EolGroups.endedSentence(report, MarkdownText::code);
            if (ended != null) {
                s.append(' ').append(ended);
            }
            b.append(s).append('\n');
        }
    }

    /** One item per product and cycle; {@code note}, our own words, goes between the sentence and the components. */
    private static String eolItem(EolGroups.EolGroup group, String note) {
        String named = group.findings().stream()
                .limit(NAMED)
                .map(MarkdownReportWriter::component)
                .collect(Collectors.joining(", "));
        int more = group.findings().size() - NAMED;
        return EolGroups.sentence(group, MarkdownText::code, "→") + note + " (" + named
                + (more > 0 ? " and " + more + " more" : "") + ")";
    }

    private static void appendNextSteps(StringBuilder b, Report report) {
        if (report.nextActions().isEmpty()) {
            return;
        }
        b.append("\n### Next steps\n");
        appendList(b, report.nextActions().stream().map(MarkdownText::code).toList(), true);
    }

    /** Approved assessments, then those pending a person's approval: the assessments are evidence (spec §8.3). */
    private static void appendAssessments(StringBuilder b, Report report) {
        List<Finding> assessed = new ArrayList<>(
                ReportFindings.withStatus(report.findings(), FindingStatus.NOT_AFFECTED));
        assessed.addAll(ReportFindings.withStatus(report.findings(), FindingStatus.PENDING_REVIEW));
        if (assessed.isEmpty()) {
            return;
        }
        b.append("\n### Assessed as not affected\n");
        appendList(b, assessed.stream().map(MarkdownReportWriter::assessmentItem).toList(), false);
    }

    private static String assessmentItem(Finding f) {
        StringBuilder s = new StringBuilder(code(f.id()));
        if (f.component() != null) {
            s.append(" in ").append(component(f));
        }
        return s.append(ReportFindings.assessmentSuffix(f, MarkdownText::code, true)).toString();
    }

    /** The same data-source notes as the text report ({@link DataSourceStatus#worthNoting}), each with a message. */
    private static void appendNotes(StringBuilder b, Report report) {
        List<String> notes = report.dataSources().stream()
                .filter(s -> s.message() != null && s.worthNoting())
                .map(s -> code(s.name()) + ": " + code(s.message()))
                .toList();
        if (notes.isEmpty()) {
            return;
        }
        b.append("\n### Notes\n");
        appendList(b, notes, false);
    }

    /** At most MAX_LIST_ITEMS items, then one more item "…and N more". */
    private static void appendList(StringBuilder b, List<String> items, boolean numbered) {
        int shown = Math.min(items.size(), MAX_LIST_ITEMS);
        for (int i = 0; i < shown; i++) {
            b.append(numbered ? (i + 1) + ". " : "- ").append(items.get(i)).append('\n');
        }
        if (items.size() > shown) {
            b.append(numbered ? (shown + 1) + ". " : "- ").append("…and ").append(items.size() - shown)
                    .append(" more\n");
        }
    }

    private static String footer(Report report) {
        int components = report.sbom().componentCount();
        StringBuilder s = new StringBuilder("\nChecked ").append(checkedAt(report.checkedAt())).append(" · ")
                .append(components).append(components == 1 ? " component" : " components");
        if (report.result().complete() && report.sbom().notChecked() > 0) {
            s.append(" (").append(report.sbom().notChecked()).append(" not checked: no package ID or version)");
        }
        String notChecked = ReportHeadline.notCheckedNames(report, MarkdownText::code);
        if (notChecked != null) {
            s.append("\n\nNot checked: ").append(notChecked);
        }
        return s.append("\n\n").append(WHY).append('\n').toString();
    }

    /** "2026-11-14 09:12 UTC"; the report's own timestamp, so no outside text reaches the footer. */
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

    /** " → upgrade to `X`", plus " in `pom.xml`" when the manifest files are known; else {@code otherwise}. */
    private static String upgrade(Fix fix, String otherwise) {
        if (fix == null || fix.to() == null) {
            return otherwise;
        }
        String files = fix.files().stream().map(MarkdownText::code).collect(Collectors.joining(", "));
        return " → upgrade to " + code(fix.to()) + (files.isEmpty() ? "" : " in " + files);
    }

    private static String component(Finding f) {
        if (f.component() == null) {
            return "an unknown component";
        }
        return code(f.component().version() == null
                ? f.component().name()
                : f.component().name() + " " + f.component().version());
    }

    /** The date part of an ISO instant such as "2027-05-20T00:00:00Z". */
    private static String day(String instant) {
        return instant.length() >= 10 ? instant.substring(0, 10) : instant;
    }
}
