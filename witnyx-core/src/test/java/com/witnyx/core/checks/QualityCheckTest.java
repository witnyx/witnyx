package com.witnyx.core.checks;

import com.witnyx.core.checks.quality.BsiProfile;
import com.witnyx.core.checks.quality.FieldCoverage;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.Severity;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class QualityCheckTest {

    private static final Instant NOW = Instant.parse("2026-11-14T09:12:03Z");

    private static List<Finding> run(QualityResult quality) {
        return new QualityCheck().run(CheckContext.of(List.of(), NOW).withQuality(quality));
    }

    @Test
    void reportsNothingWithoutAQualityResult() {
        assertThat(new QualityCheck().run(CheckContext.of(List.of(), NOW))).isEmpty();
    }

    @Test
    void reportsNothingForACompleteSbom() {
        QualityResult complete = new QualityResult(true, null, "bsi-tr-03183-2@2.1.0", 100, 42, 42,
                List.of(new FieldCoverage("sbom-creator", "SBOM creator", "required", 1, 1),
                        new FieldCoverage("timestamp", "Timestamp", "required", 1, 1)),
                List.of(), false, false, List.of());

        assertThat(run(complete)).isEmpty();
    }

    @Test
    void reportsEachProblemOnceInAFixedOrder() {
        QualityResult poor = new QualityResult(false, "Cannot confirm top-level dependencies: test.",
                "bsi-tr-03183-2@2.1.0", 26, 12, 45,
                List.of(new FieldCoverage("sbom-creator", "SBOM creator", "required", 0, 1),
                        new FieldCoverage("timestamp", "Timestamp", "required", 1, 1),
                        new FieldCoverage("component-creator", "Component creator", "required", 1, 5),
                        new FieldCoverage("filename", "Filename", "required", 0, 4),
                        new FieldCoverage("dependencies", "Dependencies", "required", 0, 4)),
                List.of("component-creator", "filename", "dependencies"), true, true, List.of());

        List<Finding> findings = run(poor);

        assertThat(findings).extracting(Finding::id).containsExactly("quality:eu-minimum", "quality:sbom-creator",
                "quality:component-creator", "quality:filename", "quality:dependencies", "quality:format-version",
                "quality:vulnerability-data");
        assertThat(findings).extracting(Finding::severity).containsExactly(Severity.MEDIUM, Severity.LOW,
                Severity.LOW, Severity.LOW, Severity.LOW, Severity.INFO, Severity.LOW);
        assertThat(findings).allSatisfy(f -> {
            assertThat(f.kind()).isEqualTo(FindingKind.QUALITY);
            assertThat(f.status()).isEqualTo(FindingStatus.ACTIVE);
            assertThat(f.component()).isNull();
            assertThat(f.fix()).isEqualTo(new Fix("improve-sbom", null, List.of()));
            assertThat(f.docsUrl()).isEqualTo("https://docs.witnyx.dev/findings/quality");
            assertThat(f.details()).containsKey("hint");
        });
        assertThat(findings.getFirst().details())
                .containsEntry("reason", "Cannot confirm top-level dependencies: test.")
                .containsEntry("note", "Our reading of the EU Cyber Resilience Act; not legal advice.");
        assertThat(findings.get(2).details()).containsExactly(
                Map.entry("field", "Component creator"),
                Map.entry("filled", 1),
                Map.entry("expected", 5),
                Map.entry("hint", BsiProfile.bundled().field("component-creator").hint()));
    }
}
