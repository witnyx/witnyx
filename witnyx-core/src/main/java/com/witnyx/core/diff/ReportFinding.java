package com.witnyx.core.diff;

import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.Severity;
import com.witnyx.core.sbom.Purl;

import java.util.Arrays;
import java.util.Comparator;
import java.util.Objects;

/**
 * One finding as a report file holds it. Every field but {@code kind}, {@code id} and {@code status} may be null.
 *
 * @param purl      the component's package URL with its version, as the report gives it
 * @param malicious the finding is a known malicious package ({@code details.malicious})
 */
public record ReportFinding(String kind, String id, String severity, String status, String purl, String name,
                            String version, boolean malicious) {

    /** The report's order: kind, then severity, then ID, then package URL with none first (spec §12.2). */
    public static final Comparator<ReportFinding> ORDER = Comparator
            .comparingInt((ReportFinding f) -> rank(FindingKind.values(), f.kind))
            .thenComparingInt(f -> rank(Severity.values(), f.severity))
            .thenComparing(ReportFinding::id)
            .thenComparing(ReportFinding::purl, Comparator.nullsFirst(Comparator.naturalOrder()))
            .thenComparing(ReportFinding::status);

    public ReportFinding {
        Objects.requireNonNull(kind, "kind");
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(status, "status");
    }

    /**
     * Whether a report lists every finding like this one. It lists only the first five active vulnerability findings
     * ({@code ReportFindings.forReport}), so an ordinary vulnerability, whatever its status, is compared only where
     * both reports list it (Plan X1, decision 2).
     */
    public boolean listedInFull() {
        return !FindingKind.VULNERABILITY.id().equals(kind) || malicious;
    }

    /**
     * What makes two findings the same finding: kind, ID and component without its version, so a finding that stays
     * after its component is upgraded is still there, not gone and new.
     */
    public String key() {
        return kind + "\n" + id + "\n" + componentKey();
    }

    /** The component without its version: the package URL without version, else the name, else "". */
    String componentKey() {
        if (purl != null) {
            return Purl.tryParse(purl).map(p -> p.withoutVersion().canonical()).orElse(purl);
        }
        return name == null ? "" : "name:" + name;
    }

    private static int rank(FindingKind[] kinds, String id) {
        return Arrays.stream(kinds).filter(k -> k.id().equals(id)).findFirst().map(Enum::ordinal)
                .orElse(kinds.length);
    }

    private static int rank(Severity[] severities, String id) {
        return Arrays.stream(severities).filter(s -> s.id().equals(id)).findFirst().map(Enum::ordinal)
                .orElse(severities.length);
    }
}
