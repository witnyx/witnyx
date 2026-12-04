package com.witnyx.core.diff;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;

import java.util.List;

/** One side of a diff: an SBOM, a report, or both (Plan X1, decision 1). Either may be null, not both. */
public record DiffSide(SbomFile sbom, ReportFile report) {

    /**
     * The side that {@code option}, such as {@code --old}, names with {@code files}: at most one SBOM and one report.
     * Anything else is WX-CONFIG.
     */
    public static DiffSide of(List<DiffFile> files, String option) {
        SbomFile sbom = null;
        ReportFile report = null;
        for (DiffFile file : files) {
            switch (file) {
                case SbomFile s -> {
                    if (sbom != null) {
                        throw twice(option, "SBOMs", sbom, s);
                    }
                    sbom = s;
                }
                case ReportFile r -> {
                    if (report != null) {
                        throw twice(option, "reports", report, r);
                    }
                    report = r;
                }
            }
        }
        if (sbom == null && report == null) {
            throw new WitnyxException(ErrorCode.CONFIG, option + " names no file.", Diff.SIDES_HINT, false);
        }
        return new DiffSide(sbom, report);
    }

    /** The product's name: the report's, which the configuration may have set, else the SBOM's. */
    public String productName() {
        return report != null && report.productName() != null ? report.productName()
                : sbom == null ? null : sbom.sbom().productName();
    }

    /** The product's version, from the same place as {@link #productName()}. */
    public String productVersion() {
        return report != null && report.productName() != null ? report.productVersion()
                : sbom == null ? null : sbom.sbom().productVersion();
    }

    private static WitnyxException twice(String option, String what, DiffFile first, DiffFile second) {
        return new WitnyxException(ErrorCode.CONFIG, option + " names two " + what + ": " + first.path() + " and "
                + second.path() + ".", Diff.SIDES_HINT, false);
    }
}
