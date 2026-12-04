package com.witnyx.core.diff;

import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.report.MarkdownText;
import com.witnyx.core.sbom.SbomFormat;

import java.util.List;
import java.util.Objects;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * The diff in GitHub-flavoured Markdown, for a run summary or a pull-request comment (Plan X1, decision 3). Every
 * string from the two sides' files enters only through {@link MarkdownText#code}, and a table cell then through
 * {@link MarkdownText#cell}. Each table shows at most {@link #MAX_ROWS} rows and then says how many more there are,
 * so one large change does not push a comment past GitHub's limit; the JSON output always has every row.
 */
public final class DiffMarkdownWriter {

    /** The most rows one table shows. */
    public static final int MAX_ROWS = 50;

    public String write(Diff diff) {
        StringBuilder b = new StringBuilder("## ").append(title(diff)).append("\n\n");
        if (diff.components() != null) {
            b.append("- **").append(DiffWords.components(diff.components()).replace(": ", ":** ")).append('\n');
        }
        if (diff.findings() != null) {
            b.append("- **").append(DiffWords.findings(diff.findings()).replace(": ", ":** ")).append('\n');
        }
        if (diff.quality() != null) {
            QualityDiff q = diff.quality();
            b.append("- **Completeness:** ").append(q.older().score()).append(" → ").append(q.newer().score())
                    .append(" · **EU legal minimum:** ").append(DiffWords.pass(q.older().euMinimumPass()))
                    .append(" → ").append(DiffWords.pass(q.newer().euMinimumPass())).append('\n');
        }
        b.append("\n| | Old | New |\n|---|---|---|\n");
        if (diff.older().sbom() != null || diff.newer().sbom() != null) {
            b.append("| SBOM | ").append(sbom(diff.older())).append(" | ").append(sbom(diff.newer())).append(" |\n");
        }
        if (diff.older().report() != null || diff.newer().report() != null) {
            b.append("| Report | ").append(report(diff.older())).append(" | ").append(report(diff.newer()))
                    .append(" |\n");
        }
        if (diff.components() != null) {
            components(b, diff.components());
        }
        if (diff.findings() != null) {
            findings(b, diff.findings());
        }
        if (diff.quality() != null) {
            quality(b, diff.quality());
        }
        if (!diff.notes().isEmpty()) {
            b.append("\n### Notes\n\n");
            diff.notes().forEach(n -> b.append("- ").append(n).append('\n'));
        }
        return b.toString();
    }

    private static String title(Diff diff) {
        String oldName = diff.older().productName();
        String newName = diff.newer().productName();
        if (oldName == null && newName == null) {
            return "Witnyx diff";
        }
        String oldVersion = version(diff.older().productVersion());
        String newVersion = version(diff.newer().productVersion());
        if (Objects.equals(oldName, newName) || oldName == null || newName == null) {
            return "Witnyx diff — " + code(oldName != null ? oldName : newName) + " " + oldVersion + " → "
                    + newVersion;
        }
        return "Witnyx diff — " + code(oldName) + " " + oldVersion + " → " + code(newName) + " " + newVersion;
    }

    private static String version(String version) {
        return version == null ? "(no version)" : code(version);
    }

    private static String sbom(DiffSide side) {
        if (side.sbom() == null) {
            return "none";
        }
        var sbom = side.sbom().sbom();
        int count = sbom.components().size();
        return cell(code(side.sbom().path())) + " (" + (sbom.format() == SbomFormat.CYCLONEDX ? "CycloneDX" : "SPDX")
                + (sbom.specVersion() == null ? "" : " " + cell(code(sbom.specVersion()))) + ", " + count
                + (count == 1 ? " component)" : " components)");
    }

    private static String report(DiffSide side) {
        ReportFile r = side.report();
        if (r == null) {
            return "none";
        }
        return cell(code(r.path())) + (r.checkedAt() == null ? "" : ", checked " + cell(code(r.checkedAt())))
                + ": " + cell(code(r.status()));
    }

    private static void components(StringBuilder b, SbomDiff c) {
        b.append("\n### Components\n");
        table(b, "Added", "| Component | Versions | Licences |\n|---|---|---|\n", c.added(), DiffMarkdownWriter::entry);
        table(b, "Removed", "| Component | Versions | Licences |\n|---|---|---|\n", c.removed(),
                DiffMarkdownWriter::entry);
        table(b, "Updated", "| Component | Old | New |\n|---|---|---|\n", c.updated(),
                u -> "| " + component(u.purl(), u.name()) + " | " + list(u.oldVersions(), "no version") + " | "
                        + list(u.newVersions(), "no version") + " |");
        table(b, "Licence changes", "| Component | Old | New |\n|---|---|---|\n", c.licenceChanges(),
                l -> "| " + component(l.purl(), l.name()) + " | " + list(l.oldLicences(), "none") + " | "
                        + list(l.newLicences(), "none") + " |");
        if (c.isEmpty()) {
            b.append("\nNo component was added, removed or updated, and no licence changed.\n");
        }
    }

    private static String entry(SbomDiff.Entry e) {
        return "| " + component(e.purl(), e.name()) + " | " + list(e.versions(), "no version") + " | "
                + list(e.licences(), "none") + " |";
    }

    private static void findings(StringBuilder b, FindingsDiff f) {
        b.append("\n### Findings\n");
        String header = "| Kind | ID | Component | Severity | Status |\n|---|---|---|---|---|\n";
        table(b, "New", header, f.newFindings(), DiffMarkdownWriter::finding);
        table(b, "Gone", header, f.gone(), DiffMarkdownWriter::finding);
        table(b, "Changed status", "| Kind | ID | Component | Old | New |\n|---|---|---|---|---|\n",
                f.statusChanged(), c -> "| " + kind(c.newer()) + " | " + cell(code(c.newer().id())) + " | "
                        + component(c.newer()) + " | " + status(c.older().status()) + " | "
                        + status(c.newer().status()) + " |");
        b.append("\n**Vulnerabilities by severity.** ").append(DiffWords.COUNTED).append("\n\n");
        b.append("| | Old | New |\n|---|---|---|\n");
        for (String s : DiffWords.severities(f.oldVulnerabilities(), f.newVulnerabilities())) {
            b.append("| ").append(DiffWords.knownSeverity(s) ? s : cell(code(s))).append(" | ")
                    .append(DiffWords.count(f.oldVulnerabilities(), s)).append(" | ")
                    .append(DiffWords.count(f.newVulnerabilities(), s)).append(" |\n");
        }
        b.append("| Assessed as not affected | ").append(f.oldNotAffected()).append(" | ").append(f.newNotAffected())
                .append(" |\n");
        b.append("| Pending human review | ").append(f.oldPendingReview()).append(" | ").append(f.newPendingReview())
                .append(" |\n");
    }

    private static String finding(ReportFinding f) {
        String severity = f.severity() == null ? "" : DiffWords.knownSeverity(f.severity()) ? f.severity()
                : cell(code(f.severity()));
        return "| " + kind(f) + " | " + cell(code(f.id())) + " | " + component(f) + " | " + severity + " | "
                + status(f.status()) + " |";
    }

    private static void quality(StringBuilder b, QualityDiff q) {
        b.append("\n### Quality\n\n| | Old | New |\n|---|---|---|\n");
        b.append("| Completeness | ").append(q.older().score()).append(" (").append(cell(code(q.older().profile())))
                .append(") | ").append(q.newer().score()).append(" (").append(cell(code(q.newer().profile())))
                .append(") |\n");
        b.append("| EU legal minimum | ").append(DiffWords.pass(q.older().euMinimumPass())).append(" | ")
                .append(DiffWords.pass(q.newer().euMinimumPass())).append(" |\n\n");
        b.append(q.basis().equals(QualityDiff.SBOM) ? "Both SBOMs scored by this version of Witnyx."
                : "As each report scored its SBOM.").append(' ').append(QualityResult.LEGAL_NOTE).append('\n');
    }

    private static <T> void table(StringBuilder b, String title, String header, List<T> rows,
                                  Function<T, String> row) {
        if (rows.isEmpty()) {
            return;
        }
        b.append("\n**").append(title).append(" (").append(rows.size()).append(")**\n\n").append(header);
        rows.stream().limit(MAX_ROWS).forEach(r -> b.append(row.apply(r)).append('\n'));
        if (rows.size() > MAX_ROWS) {
            b.append("\n… and ").append(rows.size() - MAX_ROWS).append(" more. The JSON output lists them all.\n");
        }
    }

    private static String kind(ReportFinding f) {
        String label = DiffWords.kind(f);
        return label != null ? label : cell(code(f.kind()));
    }

    private static String status(String status) {
        String label = DiffWords.status(status);
        return label != null ? label : cell(code(status));
    }

    private static String component(ReportFinding f) {
        String name = f.name() != null ? f.name() : f.purl();
        if (name == null) {
            return "";
        }
        return cell(code(name)) + (f.version() == null ? "" : " " + cell(code(f.version())));
    }

    private static String component(String purl, String name) {
        return cell(code(purl != null ? purl : name));
    }

    private static String list(List<String> values, String none) {
        return values.isEmpty() ? none
                : values.stream().map(v -> cell(code(v))).collect(Collectors.joining(", "));
    }

    private static String code(String outside) {
        return MarkdownText.code(outside);
    }

    private static String cell(String markdown) {
        return MarkdownText.cell(markdown);
    }
}
