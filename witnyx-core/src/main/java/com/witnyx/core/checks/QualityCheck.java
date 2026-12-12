package com.witnyx.core.checks;

import com.witnyx.core.checks.quality.BsiProfile;
import com.witnyx.core.checks.quality.FieldCoverage;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.report.DocsUrls;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.Severity;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * SBOM quality findings (spec §7.3, ruling 6). They are about the SBOM as a whole, so none names a component. Order:
 * EU legal minimum, the two SBOM-level fields, the biggest gaps, format version, vulnerability data.
 */
public final class QualityCheck implements Check {

    public static final String DOCS_URL = DocsUrls.finding(FindingKind.QUALITY);
    /** The ID of the finding that the SBOM does not meet the EU legal minimum. */
    public static final String EU_MINIMUM = "quality:eu-minimum";
    /** The detail that names the field a field finding is about. */
    private static final String FIELD = "field";

    static final String EU_MINIMUM_HINT = "Generate the SBOM after the build so it names the product "
            + "(CycloneDX metadata.component, SPDX documentDescribes) and lists the product's direct dependencies.";
    // Never claim compliance (Global Constraints): the hint says "may still meet", as the text report does.
    static final String FORMAT_HINT = "Generate CycloneDX 1.6 or later. SBOMs made under TR 2.0.0 (CycloneDX 1.5, "
            + "SPDX 2.2.1 or later) may still meet TR 2.0.0 if they were delivered before 2026-02-20.";
    static final String VULNERABILITY_DATA_HINT = "Remove the vulnerabilities section from the SBOM: BSI TR-03183-2 "
            + "keeps vulnerability information out of SBOMs (publish it as VEX or a security advisory instead).";

    private static final List<String> SBOM_LEVEL_FIELDS = List.of("sbom-creator", "timestamp");
    private static final Fix FIX = new Fix("improve-sbom", null, List.of());

    private final BsiProfile profile;

    public QualityCheck() {
        this.profile = BsiProfile.bundled();
    }

    @Override
    public List<Finding> run(CheckContext context) {
        QualityResult quality = context.quality();
        if (quality == null) {
            return List.of();
        }
        List<Finding> findings = new ArrayList<>();
        if (!quality.euMinimumPass()) {
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("reason", quality.euMinimumReason());
            details.put("hint", EU_MINIMUM_HINT);
            details.put("note", QualityResult.LEGAL_NOTE);
            findings.add(finding(EU_MINIMUM, Severity.MEDIUM, details));
        }
        for (String id : SBOM_LEVEL_FIELDS) {
            quality.field(id).filter(f -> f.filled() == 0).ifPresent(f -> findings.add(fieldFinding(quality, f)));
        }
        for (String id : quality.biggestGaps()) {
            quality.field(id).ifPresent(f -> findings.add(fieldFinding(quality, f)));
        }
        if (quality.formatBelowBaseline()) {
            findings.add(finding("quality:format-version", Severity.INFO, Map.of("hint", FORMAT_HINT)));
        }
        if (quality.containsVulnerabilityData()) {
            findings.add(finding("quality:vulnerability-data", Severity.LOW, Map.of("hint", VULNERABILITY_DATA_HINT)));
        }
        return findings;
    }

    /** The field's finding. Its hint is the recognised generator's hint for the field, else the generic one. */
    private Finding fieldFinding(QualityResult quality, FieldCoverage field) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put(FIELD, field.label());
        details.put("filled", field.filled());
        details.put("expected", field.expected());
        details.put("hint", quality.generatorHint(field.id()).orElseGet(() -> profile.field(field.id()).hint()));
        return finding("quality:" + field.id(), Severity.LOW, details);
    }

    /** Whether {@code finding} is about one field the SBOM leaves short, such as quality:dependencies. */
    public static boolean isFieldFinding(Finding finding) {
        return finding.kind() == FindingKind.QUALITY && finding.details().containsKey(FIELD);
    }

    private static Finding finding(String id, Severity severity, Map<String, Object> details) {
        return new Finding(id, FindingKind.QUALITY, severity, FindingStatus.ACTIVE, null, details, FIX, DOCS_URL);
    }
}
