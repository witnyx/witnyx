package com.witnyx.core.checks.quality;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import com.witnyx.core.policy.QualityVerdict;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * SBOM quality (spec §7.3): the EU legal minimum, and completeness against a BSI TR-03183-2 profile. In JSON it is
 * the two objects of spec §10.3, {@code euMinimum} and {@code completeness}.
 *
 * @param euMinimumReason           why the EU legal minimum failed; null when it passed
 * @param profile                   the profile ID, e.g. "bsi-tr-03183-2@2.1.0"
 * @param score                     ⌊100 × filled ÷ expected⌋ over the scored required fields
 * @param fields                    every field of the profile, in rule-file order
 * @param biggestGaps               up to three component-level required field IDs with the most missing instances
 * @param formatBelowBaseline       the format is older than CycloneDX 1.6 / SPDX 3.0.1
 * @param containsVulnerabilityData the SBOM carries vulnerability data, which BSI TR-03183-2 forbids
 * @param notes                     where the SBOM deviates from the TR mapping in ways that cost points
 * @param generator                 the tool that made the SBOM, when {@link GeneratorHints} recognises it; null
 *                                  otherwise (Plan 3B ruling 21)
 */
@JsonIgnoreProperties({"euMinimumPass", "euMinimumReason", "profile", "score", "filled", "expected", "fields",
        "biggestGaps", "formatBelowBaseline", "containsVulnerabilityData", "notes", "generator"})
@JsonPropertyOrder({"euMinimum", "completeness"})
public record QualityResult(boolean euMinimumPass, String euMinimumReason, String profile,
                            int score, int filled, int expected, List<FieldCoverage> fields, List<String> biggestGaps,
                            boolean formatBelowBaseline, boolean containsVulnerabilityData, List<String> notes,
                            GeneratorHints.Detected generator) {

    /** Printed with every EU legal minimum result (spec §7.3). */
    public static final String LEGAL_NOTE = "Our reading of the EU Cyber Resilience Act; not legal advice.";

    public QualityResult {
        fields = List.copyOf(fields);
        biggestGaps = List.copyOf(biggestGaps);
        notes = List.copyOf(notes);
    }

    /** A result whose SBOM generator was not recognised. */
    public QualityResult(boolean euMinimumPass, String euMinimumReason, String profile, int score, int filled,
                         int expected, List<FieldCoverage> fields, List<String> biggestGaps,
                         boolean formatBelowBaseline, boolean containsVulnerabilityData, List<String> notes) {
        this(euMinimumPass, euMinimumReason, profile, score, filled, expected, fields, biggestGaps,
                formatBelowBaseline, containsVulnerabilityData, notes, null);
    }

    /** What the fail-on policy needs from this result. */
    @JsonIgnore
    public QualityVerdict verdict() {
        return new QualityVerdict(euMinimumPass, score);
    }

    /** The coverage of one field, when the profile has it. */
    public Optional<FieldCoverage> field(String id) {
        return fields.stream().filter(f -> f.id().equals(id)).findFirst();
    }

    /** The recognised generator's hint for this field; empty when no generator was recognised or it has none. */
    public Optional<String> generatorHint(String fieldId) {
        return generator == null ? Optional.empty() : Optional.ofNullable(generator.hints().get(fieldId));
    }

    @JsonProperty("euMinimum")
    public Map<String, Object> euMinimumJson() {
        Map<String, Object> json = new LinkedHashMap<>();
        json.put("pass", euMinimumPass);
        if (euMinimumReason != null) {
            json.put("reason", euMinimumReason);
        }
        json.put("note", LEGAL_NOTE);
        return json;
    }

    @JsonProperty("completeness")
    public Map<String, Object> completenessJson() {
        Map<String, Object> json = new LinkedHashMap<>();
        json.put("profile", profile);
        if (generator != null) {
            Map<String, Object> tool = new LinkedHashMap<>();
            tool.put("name", generator.name());
            if (generator.version() != null) {
                tool.put("version", generator.version());
            }
            json.put("generator", tool);
        }
        json.put("score", score);
        json.put("filled", filled);
        json.put("expected", expected);
        json.put("biggestGaps", biggestGaps);
        json.put("formatBelowBaseline", formatBelowBaseline);
        json.put("containsVulnerabilityData", containsVulnerabilityData);
        json.put("fields", fields);
        json.put("notes", notes);
        return json;
    }
}
