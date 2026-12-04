package com.witnyx.core.diff;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * What {@code witnyx diff} found between two sides (Plan X1). Each part is null when it could not be compared:
 * components need an SBOM on both sides, findings a report on both sides, and quality either. The comparison reads
 * only the files: it uses no network, and a report's findings are as they were when it was written.
 *
 * @param notes fixed sentences about what was not compared, or may mislead, in a fixed order
 */
public record Diff(DiffSide older, DiffSide newer, SbomDiff components, FindingsDiff findings, QualityDiff quality,
                   List<String> notes) {

    /** The ID of the diff document's schema, schemas/diff-v1.json. */
    public static final String SCHEMA = "https://witnyx.dev/schemas/diff/v1.json";

    /** The hint of every error about what the two sides hold. */
    public static final String SIDES_HINT = "Give an SBOM on both sides, a report on both sides, or both: --old "
            + "OLD-SBOM --old OLD-REPORT --new NEW-SBOM --new NEW-REPORT.";

    public static final String FORMATS_DIFFER = "The SBOMs are in different formats, so a licence change may come "
            + "only from how each format records licences.";

    public static final String PROFILES_DIFFER = "The two reports scored completeness against different profiles, "
            + "so their scores may not compare.";

    public Diff {
        Objects.requireNonNull(older, "older");
        Objects.requireNonNull(newer, "newer");
        notes = List.copyOf(notes);
    }

    /** Compares the two sides. When no part has the same kind of file on both sides, it is WX-CONFIG. */
    public static Diff compare(DiffSide older, DiffSide newer) {
        boolean sboms = older.sbom() != null && newer.sbom() != null;
        boolean reports = older.report() != null && newer.report() != null;
        if (!sboms && !reports) {
            throw new WitnyxException(ErrorCode.CONFIG, "Nothing to compare: " + holds(older, "the old side has")
                    + " and " + holds(newer, "the new side") + ".", SIDES_HINT, false);
        }
        List<String> notes = new ArrayList<>();
        SbomDiff components = null;
        if (sboms) {
            components = SbomDiff.of(older.sbom().sbom(), newer.sbom().sbom());
            if (older.sbom().sbom().format() != newer.sbom().sbom().format()) {
                notes.add(FORMATS_DIFFER);
            }
        } else if (older.sbom() != null || newer.sbom() != null) {
            notes.add("Components were not compared: only the " + (older.sbom() != null ? "old" : "new")
                    + " side has an SBOM.");
        }
        FindingsDiff findings = null;
        if (reports) {
            findings = FindingsDiff.of(older.report(), newer.report());
            if (!older.report().complete()) {
                notes.add(incomplete("old"));
            }
            if (!newer.report().complete()) {
                notes.add(incomplete("new"));
            }
        } else if (older.report() != null || newer.report() != null) {
            notes.add("Findings were not compared: only the " + (older.report() != null ? "old" : "new")
                    + " side has a report.");
        }
        QualityDiff quality = null;
        if (sboms) {
            quality = QualityDiff.of(older.sbom().sbom(), newer.sbom().sbom());
        } else if (older.report().quality() == null || newer.report().quality() == null) {
            notes.add("Quality was not compared: the " + (older.report().quality() == null ? "old" : "new")
                    + " report has no quality result.");
        } else {
            quality = QualityDiff.of(older.report().quality(), newer.report().quality());
            if (!quality.older().profile().equals(quality.newer().profile())) {
                notes.add(PROFILES_DIFFER);
            }
        }
        return new Diff(older, newer, components, findings, quality, notes);
    }

    /** Whether any part that was compared differs. A new product version alone is not a change. */
    public boolean changed() {
        return components != null && !components.isEmpty() || findings != null && !findings.isEmpty()
                || quality != null && quality.changed();
    }

    private static String holds(DiffSide side, String start) {
        return start + " only " + (side.sbom() != null ? "an SBOM" : "a report");
    }

    private static String incomplete(String side) {
        return "The " + side + " report's check was incomplete, so some of its findings may be missing.";
    }
}
