package com.witnyx.core.diff;

import com.witnyx.core.checks.quality.QualityAssessor;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.sbom.Sbom;

/**
 * The completeness score and the EU legal minimum of two sides (Plan X1). From two SBOMs, both are scored by this
 * version of Witnyx, so the numbers compare; from two reports, each report's own result is used.
 *
 * @param basis {@code sbom} or {@code report}: where the two results come from
 */
public record QualityDiff(String basis, Side older, Side newer) {

    public static final String SBOM = "sbom";
    public static final String REPORT = "report";

    /** One side's profile, completeness score and EU legal minimum. */
    public record Side(String profile, int score, boolean euMinimumPass) {
    }

    static QualityDiff of(Sbom older, Sbom newer) {
        QualityAssessor assessor = new QualityAssessor();
        return new QualityDiff(SBOM, side(assessor.assess(older)), side(assessor.assess(newer)));
    }

    static QualityDiff of(ReportFile.Quality older, ReportFile.Quality newer) {
        return new QualityDiff(REPORT, new Side(older.profile(), older.score(), older.euMinimumPass()),
                new Side(newer.profile(), newer.score(), newer.euMinimumPass()));
    }

    /** Whether the score, the EU legal minimum or the profile differs. */
    public boolean changed() {
        return !older.equals(newer);
    }

    private static Side side(QualityResult result) {
        return new Side(result.profile(), result.score(), result.euMinimumPass());
    }
}
