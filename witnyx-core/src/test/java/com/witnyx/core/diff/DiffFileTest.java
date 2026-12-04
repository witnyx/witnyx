package com.witnyx.core.diff;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.ErrorReport;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonOutput;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.Severity;
import com.witnyx.core.sbom.SbomFormat;
import com.witnyx.core.testing.SampleReports;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static com.witnyx.core.diff.DiffFixtures.json;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DiffFileTest {

    @Test
    void aReportIsKnownByItsSchemaAndReadWithItsFindings() throws Exception {
        byte[] bytes = json(SampleReports.failing()).getBytes(StandardCharsets.UTF_8);

        ReportFile report = (ReportFile) DiffFile.read(bytes, "witnyx-report.json");

        assertThat(report.path()).isEqualTo("witnyx-report.json");
        assertThat(report.sha256()).isEqualTo(sha256(bytes));
        assertThat(report.toolVersion()).isEqualTo(SampleReports.failing().tool().version());
        assertThat(report.checkedAt()).isEqualTo(SampleReports.failing().checkedAt());
        assertThat(report.productName()).isEqualTo(SampleReports.failing().product().name());
        assertThat(report.productVersion()).isEqualTo(SampleReports.failing().product().version());
        assertThat(report.status()).isEqualTo("fail");
        assertThat(report.complete()).isTrue();
        assertThat(report.findings()).containsExactly(new ReportFinding("exploited", "CVE-2021-44228", "critical",
                "active", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                "org.apache.logging.log4j:log4j-core", "2.14.1", false));
    }

    @Test
    void theGoldenJsonReportIsRead() {
        ReportFile report = (ReportFile) DiffFile.read(
                TestResources.text("/golden/json/failing.json").getBytes(StandardCharsets.UTF_8), "failing.json");

        assertThat(report.findings()).isNotEmpty();
        assertThat(report.status()).isEqualTo("fail");
    }

    @Test
    void theCountsAndTheQualityOfAReportAreRead() {
        ReportFile report = DiffFixtures.reportFile("r.json",
                SampleReports.withQuality(SampleReports.minimalQuality()));

        assertThat(report.vulnerabilities()).containsExactly(Map.entry("critical", 0), Map.entry("high", 0),
                Map.entry("medium", 0), Map.entry("low", 0), Map.entry("unknown", 0));
        assertThat(report.notAffected()).isZero();
        assertThat(report.pendingReview()).isZero();
        assertThat(report.quality()).isEqualTo(new ReportFile.Quality("bsi-tr-03183-2@2.1.0", 21, true));
    }

    @Test
    void aReportWithoutQualityOrVulnerabilityCountsHasNeither() {
        ReportFile report = DiffFixtures.reportFile("r.json",
                DiffFixtures.report("1.0", DiffFixtures.OLD_CHECKED_AT, DiffFixtures.incomplete(), null, List.of()));

        assertThat(report.quality()).isNull();
        assertThat(report.vulnerabilities()).isNull();
        assertThat(report.complete()).isFalse();
        assertThat(report.status()).isEqualTo("incomplete");
    }

    @Test
    void aKnownMaliciousPackageIsMarked() {
        ReportFile report = DiffFixtures.reportFile("r.json", SampleReports.malicious());

        assertThat(report.findings()).singleElement().satisfies(f -> {
            assertThat(f.malicious()).isTrue();
            assertThat(f.listedInFull()).isTrue();
        });
    }

    @Test
    void onlyOrdinaryVulnerabilitiesAreNotListedInFull() {
        assertThat(finding("vulnerability", "active", false).listedInFull()).isFalse();
        assertThat(finding("vulnerability", "not_affected", false).listedInFull()).isFalse();
        assertThat(finding("vulnerability", "active", true).listedInFull()).isTrue();
        for (FindingKind kind : List.of(FindingKind.EXPLOITED, FindingKind.EOL, FindingKind.QUALITY,
                FindingKind.DISCLOSURE)) {
            assertThat(finding(kind.id(), "active", false).listedInFull()).as(kind.id()).isTrue();
        }
    }

    @Test
    void aFindingIsMatchedByKindIdAndComponentWithoutVersion() {
        ReportFinding old = new ReportFinding("exploited", "CVE-1", "critical", "active", "pkg:npm/a@1", "a", "1",
                false);
        ReportFinding upgraded = new ReportFinding("exploited", "CVE-1", "critical", "not_affected", "pkg:npm/a@2",
                "a", "2", false);
        ReportFinding other = new ReportFinding("exploited", "CVE-1", "critical", "active", "pkg:npm/b@1", "b", "1",
                false);
        ReportFinding noComponent = new ReportFinding("quality", "quality:eu-minimum", "high", "active", null, null,
                null, false);

        assertThat(old.key()).isEqualTo(upgraded.key()).isNotEqualTo(other.key());
        assertThat(noComponent.key()).isEqualTo(new ReportFinding("quality", "quality:eu-minimum", "medium",
                "active", null, null, null, false).key());
    }

    @Test
    void cycloneDxAndSpdxSbomsAreReadAsSboms() {
        SbomFile json = (SbomFile) DiffFile.read(
                TestResources.text("/sboms/cyclonedx-1.6-minimal.json").getBytes(StandardCharsets.UTF_8), "bom.json");
        SbomFile xml = (SbomFile) DiffFile.read(
                TestResources.text("/sboms/cyclonedx-1.6-minimal.xml").getBytes(StandardCharsets.UTF_8), "bom.xml");
        SbomFile spdx = (SbomFile) DiffFile.read(
                TestResources.text("/sboms/spdx-2.3-github.json").getBytes(StandardCharsets.UTF_8), "s.spdx.json");

        assertThat(json.path()).isEqualTo("bom.json");
        assertThat(json.sbom().format()).isEqualTo(SbomFormat.CYCLONEDX);
        assertThat(xml.sbom().components()).isNotEmpty();
        assertThat(spdx.sbom().format()).isEqualTo(SbomFormat.SPDX);
    }

    @Test
    void anErrorDocumentIsNotAReport() {
        String error = JsonOutput.write(ErrorReport.of(new WitnyxException(ErrorCode.TIMEOUT, "late", null, true)),
                false);

        assertThatThrownBy(() -> DiffFile.read(error.getBytes(StandardCharsets.UTF_8), "witnyx-report.json"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_UNSUPPORTED);
                    assertThat(e.getMessage()).isEqualTo("witnyx-report.json is a Witnyx error document, not a "
                            + "report: the check that wrote it could not run.");
                });
    }

    @Test
    void aReportOfAnotherVersionIsRefused() {
        String later = json(SampleReports.passing()).replace("schemas/report/v1.json", "schemas/report/v2.json");

        assertThatThrownBy(() -> DiffFile.read(later.getBytes(StandardCharsets.UTF_8), "r.json"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_UNSUPPORTED);
                    assertThat(e.getMessage()).isEqualTo("r.json is a Witnyx report of a version this witnyx "
                            + "cannot read: https://witnyx.dev/schemas/report/v2.json.");
                    assertThat(e.hint()).isEqualTo("Compare it with the witnyx version that wrote it, or a later "
                            + "one.");
                });
    }

    @Test
    void jsonThatIsNeitherAnSbomNorAReportIsRefused() {
        assertThatThrownBy(() -> DiffFile.read("{\"name\": \"x\"}".getBytes(StandardCharsets.UTF_8), "x.json"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_UNSUPPORTED);
                    assertThat(e.getMessage()).isEqualTo("x.json is neither an SBOM nor a Witnyx report.");
                    assertThat(e.hint()).isEqualTo(DiffFile.FILE_HINT);
                });
    }

    @Test
    void anSpdxSbomOfAnOldVersionKeepsTheSbomError() {
        String spdx = "{\"spdxVersion\": \"SPDX-2.1\", \"packages\": []}";

        assertThatThrownBy(() -> DiffFile.read(spdx.getBytes(StandardCharsets.UTF_8), "old.spdx.json"))
                .isInstanceOfSatisfying(WitnyxException.class,
                        e -> assertThat(e.getMessage()).contains("SPDX-2.1"));
    }

    @Test
    void aParseErrorNamesTheLineAndColumnButNoTextFromTheFile() {
        assertThatThrownBy(() -> DiffFile.read("ghp_FAKEtoken0123456789".getBytes(StandardCharsets.UTF_8), "r.json"))
                .hasMessage("r.json is not valid JSON: see line 1, column 1.");
    }

    @Test
    void brokenJsonIsAParseError() {
        assertThatThrownBy(() -> DiffFile.read("{\"schema\": ".getBytes(StandardCharsets.UTF_8), "r.json"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_PARSE);
                    assertThat(e.getMessage()).startsWith("r.json is not valid JSON: ");
                    assertThat(e.hint()).isEqualTo(DiffFile.FILE_HINT);
                });
    }

    @Test
    void aReportWithoutItsResultOrFindingsIsAParseError() {
        String noFindings = "{\"schema\": \"https://witnyx.dev/schemas/report/v1.json\", "
                + "\"result\": {\"status\": \"pass\", \"complete\": true}}";
        String noResult = "{\"schema\": \"https://witnyx.dev/schemas/report/v1.json\", \"findings\": []}";

        assertThatThrownBy(() -> DiffFile.read(noFindings.getBytes(StandardCharsets.UTF_8), "a.json"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_PARSE);
                    assertThat(e.getMessage()).isEqualTo("a.json is not a complete Witnyx report: findings is "
                            + "missing.");
                });
        assertThatThrownBy(() -> DiffFile.read(noResult.getBytes(StandardCharsets.UTF_8), "b.json"))
                .isInstanceOfSatisfying(WitnyxException.class,
                        e -> assertThat(e.getMessage()).isEqualTo("b.json is not a complete Witnyx report: "
                                + "result.status is missing."));
    }

    @Test
    void anEmptyFileIsAParseError() {
        assertThatThrownBy(() -> DiffFile.read(" \n".getBytes(StandardCharsets.UTF_8), "empty.json"))
                .isInstanceOfSatisfying(WitnyxException.class,
                        e -> assertThat(e.code()).isEqualTo(ErrorCode.SBOM_PARSE));
    }

    @Test
    void aFileIsReadFromItsPath(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("witnyx-report.json");
        Files.writeString(file, json(SampleReports.passing()));

        assertThat(DiffFile.read(file)).isInstanceOf(ReportFile.class)
                .extracting(DiffFile::path).isEqualTo(file.toString());
    }

    @Test
    void aMissingFileIsNotFound(@TempDir Path dir) {
        Path file = dir.resolve("gone.json");

        assertThatThrownBy(() -> DiffFile.read(file))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_NOT_FOUND);
                    assertThat(e.getMessage()).isEqualTo("File not found: " + file);
                    assertThat(e.hint()).isEqualTo(DiffFile.FILE_HINT);
                });
    }

    private static ReportFinding finding(String kind, String status, boolean malicious) {
        return new ReportFinding(kind, "X-1", Severity.HIGH.id(), status, "pkg:npm/a@1", "a", "1", malicious);
    }

    private static String sha256(byte[] bytes) throws NoSuchAlgorithmException {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
}
