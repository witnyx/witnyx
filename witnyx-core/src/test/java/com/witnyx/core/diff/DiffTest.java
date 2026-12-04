package com.witnyx.core.diff;

import com.witnyx.core.checks.quality.QualityAssessor;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.testing.SampleReports;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static com.witnyx.core.diff.DiffFixtures.NEW_CHECKED_AT;
import static com.witnyx.core.diff.DiffFixtures.OLD_CHECKED_AT;
import static com.witnyx.core.diff.DiffFixtures.cdx;
import static com.witnyx.core.diff.DiffFixtures.component;
import static com.witnyx.core.diff.DiffFixtures.exploited;
import static com.witnyx.core.diff.DiffFixtures.newReport;
import static com.witnyx.core.diff.DiffFixtures.oldReport;
import static com.witnyx.core.diff.DiffFixtures.report;
import static com.witnyx.core.diff.DiffFixtures.reportFile;
import static com.witnyx.core.diff.DiffFixtures.sbomFile;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DiffTest {

    private static final SbomFile OLD_SBOM = sbomFile("old-bom.json",
            cdx("2.4.0", component("lodash", "4.17.20", "pkg:npm/lodash@4.17.20", "MIT")));
    private static final SbomFile NEW_SBOM = sbomFile("bom.json",
            cdx("2.4.1", component("lodash", "4.17.21", "pkg:npm/lodash@4.17.21", "MIT")));

    @Test
    void twoSbomsCompareComponentsAndQualityButNotFindings() {
        Diff diff = Diff.compare(new DiffSide(OLD_SBOM, null), new DiffSide(NEW_SBOM, null));

        assertThat(diff.components().updated()).hasSize(1);
        assertThat(diff.findings()).isNull();
        assertThat(diff.quality().basis()).isEqualTo("sbom");
        assertThat(diff.notes()).isEmpty();
        assertThat(diff.changed()).isTrue();
    }

    @Test
    void theQualityOfTwoSbomsIsScoredByThisVersion() {
        SbomFile complete = sbomFile("a.json", TestResources.text("/sboms/bsi-complete-1.6.json"));
        SbomFile minimal = sbomFile("b.json", TestResources.text("/sboms/cyclonedx-1.6-minimal.json"));

        QualityDiff quality = Diff.compare(new DiffSide(complete, null), new DiffSide(minimal, null)).quality();

        QualityAssessor assessor = new QualityAssessor();
        assertThat(quality.older().score()).isEqualTo(assessor.assess(complete.sbom()).score());
        assertThat(quality.newer().score()).isEqualTo(assessor.assess(minimal.sbom()).score());
        assertThat(quality.newer().profile()).isEqualTo(assessor.assess(minimal.sbom()).profile());
        assertThat(quality.changed()).isTrue();
    }

    @Test
    void twoReportsCompareFindingsAndTheirOwnQuality() {
        ReportFile old = reportFile("old.json", SampleReports.withQuality(SampleReports.minimalQuality()));
        ReportFile now = reportFile("new.json", SampleReports.failedOnQuality(SampleReports.failingQuality(),
                "quality:80"));

        Diff diff = Diff.compare(new DiffSide(null, old), new DiffSide(null, now));

        assertThat(diff.components()).isNull();
        assertThat(diff.findings()).isNotNull();
        assertThat(diff.quality()).isEqualTo(new QualityDiff("report",
                new QualityDiff.Side("bsi-tr-03183-2@2.1.0", 21, true),
                new QualityDiff.Side("bsi-tr-03183-2@2.1.0", 50, false)));
    }

    @Test
    void withSbomsAndReportsTheSbomsAreScored() {
        Diff diff = Diff.compare(new DiffSide(OLD_SBOM, oldReport(List.of())),
                new DiffSide(NEW_SBOM, newReport(List.of(exploited("CVE-1", "pkg:npm/lodash@4.17.21")))));

        assertThat(diff.quality().basis()).isEqualTo("sbom");
        assertThat(diff.findings().newFindings()).hasSize(1);
        assertThat(diff.components().updated()).hasSize(1);
    }

    @Test
    void reportsScoredAgainstOtherProfilesAreNoted() {
        ReportFile old = reportFile("old.json", SampleReports.withQuality(SampleReports.minimalQuality()));
        String later = DiffFixtures.json(SampleReports.withQuality(SampleReports.minimalQuality()))
                .replace("bsi-tr-03183-2@2.1.0", "bsi-tr-03183-2@2.2.0");
        ReportFile now = (ReportFile) DiffFile.read(later.getBytes(StandardCharsets.UTF_8),
                "new.json");

        Diff diff = Diff.compare(new DiffSide(null, old), new DiffSide(null, now));

        assertThat(diff.notes()).containsExactly(Diff.PROFILES_DIFFER);
        assertThat(diff.quality().changed()).isTrue();
    }

    @Test
    void aReportWithoutQualityLeavesQualityOutWithANote() {
        Diff diff = Diff.compare(new DiffSide(null, oldReport(List.of())),
                new DiffSide(null, reportFile("new.json", SampleReports.withQuality(SampleReports.minimalQuality()))));

        assertThat(diff.quality()).isNull();
        assertThat(diff.notes()).containsExactly("Quality was not compared: the old report has no quality result.");
    }

    @Test
    void whatOnlyOneSideHasIsNoted() {
        Diff diff = Diff.compare(new DiffSide(OLD_SBOM, oldReport(List.of())), new DiffSide(NEW_SBOM, null));

        assertThat(diff.notes()).containsExactly("Findings were not compared: only the old side has a report.");

        Diff other = Diff.compare(new DiffSide(null, oldReport(List.of())),
                new DiffSide(NEW_SBOM, newReport(List.of())));

        assertThat(other.notes()).containsExactly("Components were not compared: only the new side has an SBOM.",
                "Quality was not compared: the old report has no quality result.");
    }

    @Test
    void anIncompleteReportIsNoted() {
        ReportFile old = reportFile("old.json", report("2.4.0", OLD_CHECKED_AT, DiffFixtures.incomplete(), null,
                List.of()));

        Diff diff = Diff.compare(new DiffSide(null, old), new DiffSide(null, newReport(List.of())));

        assertThat(diff.notes()).contains("The old report's check was incomplete, so some of its findings may be "
                + "missing.");
    }

    @Test
    void sbomsInDifferentFormatsAreNoted() {
        SbomFile spdx = sbomFile("bom.spdx.json", TestResources.text("/sboms/spdx-2.3-github.json"));

        Diff diff = Diff.compare(new DiffSide(OLD_SBOM, null), new DiffSide(spdx, null));

        assertThat(diff.notes()).containsExactly(Diff.FORMATS_DIFFER);
    }

    @Test
    void nothingChangedWhenTheFilesHoldTheSame() {
        Diff diff = Diff.compare(new DiffSide(OLD_SBOM, oldReport(List.of())),
                new DiffSide(OLD_SBOM, oldReport(List.of())));

        assertThat(diff.changed()).isFalse();
    }

    @Test
    void theProductComesFromTheReportElseTheSbom() {
        SbomFile renamed = sbomFile("bom.json",
                cdx("9.9.9", component("x", "1", "pkg:npm/x@1")).replace("\"my-app\"", "\"other-name\""));
        ReportFile report = reportFile("r.json", report("2.4.1", NEW_CHECKED_AT, DiffFixtures.pass(), null,
                List.of()));

        assertThat(new DiffSide(renamed, report).productName()).isEqualTo("my-app");
        assertThat(new DiffSide(renamed, report).productVersion()).isEqualTo("2.4.1");
        assertThat(new DiffSide(renamed, null).productName()).isEqualTo("other-name");
        assertThat(new DiffSide(renamed, null).productVersion()).isEqualTo("9.9.9");
    }

    @Test
    void nothingToCompareIsAnArgumentError() {
        assertThatThrownBy(() -> Diff.compare(new DiffSide(OLD_SBOM, null), new DiffSide(null, newReport(List.of()))))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("Nothing to compare: the old side has only an SBOM and the "
                            + "new side only a report.");
                    assertThat(e.hint()).isEqualTo(Diff.SIDES_HINT);
                });
    }

    @Test
    void aSideTakesAtMostOneSbomAndOneReport() {
        assertThat(DiffSide.of(List.of(OLD_SBOM, oldReport(List.of())), "--old").sbom()).isEqualTo(OLD_SBOM);
        assertThatThrownBy(() -> DiffSide.of(List.of(OLD_SBOM, NEW_SBOM), "--old"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("--old names two SBOMs: old-bom.json and bom.json.");
                    assertThat(e.hint()).isEqualTo(Diff.SIDES_HINT);
                });
        assertThatThrownBy(() -> DiffSide.of(List.of(oldReport(List.of()), newReport(List.of())), "--new"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> assertThat(e.getMessage())
                        .isEqualTo("--new names two reports: old-report.json and witnyx-report.json."));
    }

    @Test
    void sbomsOfTheSameComponentsWithAnotherProductVersionAreUnchanged() {
        SbomFile a = sbomFile("a.json", cdx("1.0", component("x", "1", "pkg:npm/x@1")));
        SbomFile b = sbomFile("b.json", cdx("2.0", component("x", "1", "pkg:npm/x@1")));

        assertThat(Diff.compare(new DiffSide(a, null), new DiffSide(b, null)).changed()).isFalse();
    }
}
