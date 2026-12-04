package com.witnyx.core.diff;

import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.report.TerminalText;
import com.witnyx.core.report.TextStyle;
import com.witnyx.core.sbom.SbomFormat;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

/**
 * The diff for a terminal or a text file (Plan X1). Every string from the two sides' files passes through
 * {@link TerminalText#safe}. In ASCII style every {@code —}, {@code →} and {@code ·} is replaced, as in the text
 * report; the diff has no colours.
 */
public final class DiffTextWriter {

    private final TextStyle style;

    /** Unicode punctuation. */
    public DiffTextWriter() {
        this(TextStyle.PLAIN);
    }

    public DiffTextWriter(TextStyle style) {
        this.style = Objects.requireNonNull(style, "style");
    }

    public String write(Diff diff) {
        StringBuilder b = new StringBuilder(title(diff)).append('\n');
        side(b, "Old", diff.older());
        side(b, "New", diff.newer());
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
            b.append("\nNotes\n");
            diff.notes().forEach(n -> b.append("  - ").append(n).append('\n'));
        }
        String text = b.toString();
        return style.ascii() ? text.replace("—", "-").replace("→", "->").replace("·", "|") : text;
    }

    /** "Witnyx diff — my-app 2.4.0 → 2.4.1", or with both names when the product was renamed. */
    private static String title(Diff diff) {
        String oldName = diff.older().productName();
        String newName = diff.newer().productName();
        if (oldName == null && newName == null) {
            return "Witnyx diff";
        }
        String oldVersion = version(diff.older().productVersion());
        String newVersion = version(diff.newer().productVersion());
        if (Objects.equals(oldName, newName) || oldName == null || newName == null) {
            return "Witnyx diff — " + safe(oldName != null ? oldName : newName) + " " + oldVersion + " → "
                    + newVersion;
        }
        return "Witnyx diff — " + safe(oldName) + " " + oldVersion + " → " + safe(newName) + " " + newVersion;
    }

    private static String version(String version) {
        return version == null ? "(no version)" : safe(version);
    }

    private static void side(StringBuilder b, String label, DiffSide side) {
        b.append(label).append(": ");
        if (side.sbom() != null) {
            var sbom = side.sbom().sbom();
            b.append(safe(side.sbom().path())).append(" (").append(format(sbom.format()));
            if (sbom.specVersion() != null) {
                b.append(' ').append(safe(sbom.specVersion()));
            }
            int count = sbom.components().size();
            b.append(", ").append(count).append(count == 1 ? " component)" : " components)");
        }
        if (side.report() != null) {
            ReportFile r = side.report();
            if (side.sbom() != null) {
                b.append(" · ");
            }
            b.append(safe(r.path())).append(" (");
            if (r.checkedAt() != null) {
                b.append("checked ").append(safe(r.checkedAt())).append(", ");
            }
            b.append(safe(r.status())).append(')');
        }
        b.append('\n');
    }

    private static void components(StringBuilder b, SbomDiff c) {
        b.append('\n').append(DiffWords.components(c)).append('\n');
        if (!c.added().isEmpty()) {
            b.append("  Added\n");
            c.added().forEach(e -> entry(b, e));
        }
        if (!c.removed().isEmpty()) {
            b.append("  Removed\n");
            c.removed().forEach(e -> entry(b, e));
        }
        if (!c.updated().isEmpty()) {
            b.append("  Updated\n");
            c.updated().forEach(u -> b.append("    ").append(component(u.purl(), u.name())).append(' ')
                    .append(versions(u.oldVersions())).append(" → ").append(versions(u.newVersions())).append('\n'));
        }
        if (!c.licenceChanges().isEmpty()) {
            b.append("  Licence changed\n");
            c.licenceChanges().forEach(l -> b.append("    ").append(component(l.purl(), l.name())).append(' ')
                    .append(licences(l.oldLicences())).append(" → ").append(licences(l.newLicences()))
                    .append('\n'));
        }
    }

    private static void entry(StringBuilder b, SbomDiff.Entry e) {
        b.append("    ").append(component(e.purl(), e.name())).append(' ').append(versions(e.versions()));
        if (!e.licences().isEmpty()) {
            b.append(" (").append(licences(e.licences())).append(')');
        }
        b.append('\n');
    }

    private static void findings(StringBuilder b, FindingsDiff f) {
        b.append('\n').append(DiffWords.findings(f)).append('\n');
        if (!f.newFindings().isEmpty()) {
            b.append("  New\n");
            f.newFindings().forEach(n -> b.append("    ").append(finding(n)).append(statusAfter(n)).append('\n'));
        }
        if (!f.gone().isEmpty()) {
            b.append("  Gone\n");
            f.gone().forEach(g -> b.append("    ").append(finding(g)).append(statusAfter(g)).append('\n'));
        }
        if (!f.statusChanged().isEmpty()) {
            b.append("  Changed status\n");
            f.statusChanged().forEach(c -> b.append("    ").append(finding(c.newer())).append(": ")
                    .append(status(c.older().status())).append(" → ").append(status(c.newer().status()))
                    .append('\n'));
        }
        b.append("  Vulnerabilities by severity. ").append(DiffWords.COUNTED).append('\n');
        List<String> severities = DiffWords.severities(f.oldVulnerabilities(), f.newVulnerabilities());
        if (f.oldVulnerabilities() != null && f.newVulnerabilities() != null) {
            b.append("    ").append(severities.stream()
                    .map(s -> severity(s) + " " + DiffWords.count(f.oldVulnerabilities(), s) + " → "
                            + DiffWords.count(f.newVulnerabilities(), s))
                    .collect(Collectors.joining(" · "))).append('\n');
        } else {
            b.append("    old: ").append(counts(f.oldVulnerabilities(), severities)).append('\n');
            b.append("    new: ").append(counts(f.newVulnerabilities(), severities)).append('\n');
        }
        b.append("  Assessed as not affected ").append(f.oldNotAffected()).append(" → ").append(f.newNotAffected())
                .append(" · pending human review ").append(f.oldPendingReview()).append(" → ")
                .append(f.newPendingReview()).append('\n');
    }

    private static void quality(StringBuilder b, QualityDiff q) {
        b.append("\nCompleteness ").append(q.older().score()).append(" → ").append(q.newer().score());
        if (q.older().profile().equals(q.newer().profile())) {
            b.append(" (").append(safe(q.newer().profile())).append(')');
        } else {
            b.append(" (").append(safe(q.older().profile())).append(" → ").append(safe(q.newer().profile()))
                    .append(')');
        }
        b.append(" · EU legal minimum ").append(DiffWords.pass(q.older().euMinimumPass())).append(" → ")
                .append(DiffWords.pass(q.newer().euMinimumPass())).append('\n');
        b.append("  ").append(q.basis().equals(QualityDiff.SBOM)
                ? "Both SBOMs scored by this version of Witnyx." : "As each report scored its SBOM.").append(' ')
                .append(QualityResult.LEGAL_NOTE).append('\n');
    }

    /** "critical 1 · high 0 …", or "not known". */
    private static String counts(Map<String, Integer> counts, List<String> severities) {
        if (counts == null) {
            return DiffWords.NOT_KNOWN;
        }
        return severities.stream().map(s -> severity(s) + " " + DiffWords.count(counts, s))
                .collect(Collectors.joining(" · "));
    }

    private static String severity(String severity) {
        return DiffWords.knownSeverity(severity) ? severity : safe(severity);
    }

    /** "Actively exploited CVE-2021-44228 in org.apache.logging.log4j:log4j-core 2.14.1". */
    private static String finding(ReportFinding f) {
        String kind = DiffWords.kind(f);
        StringBuilder b = new StringBuilder(kind != null ? kind : safe(f.kind())).append(' ').append(safe(f.id()));
        String name = f.name() != null ? f.name() : f.purl();
        if (name != null) {
            b.append(" in ").append(safe(name));
            if (f.version() != null) {
                b.append(' ').append(safe(f.version()));
            }
        }
        return b.toString();
    }

    /** Nothing for an active finding, else its status in brackets. */
    private static String statusAfter(ReportFinding f) {
        return "active".equals(f.status()) ? "" : " (" + status(f.status()) + ")";
    }

    private static String status(String status) {
        String label = DiffWords.status(status);
        return label != null ? label : safe(status);
    }

    private static String component(String purl, String name) {
        return safe(purl != null ? purl : name);
    }

    private static String versions(List<String> versions) {
        return versions.isEmpty() ? "(no version)"
                : versions.stream().map(DiffTextWriter::safe).collect(Collectors.joining(", "));
    }

    private static String licences(List<String> licences) {
        return licences.isEmpty() ? "(no licence)"
                : licences.stream().map(DiffTextWriter::safe).collect(Collectors.joining(", "));
    }

    private static String format(SbomFormat format) {
        return format == SbomFormat.CYCLONEDX ? "CycloneDX" : "SPDX";
    }

    private static String safe(String outside) {
        return TerminalText.safe(outside);
    }
}
