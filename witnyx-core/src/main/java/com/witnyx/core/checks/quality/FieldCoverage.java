package com.witnyx.core.checks.quality;

/**
 * How many instances of one field an SBOM fills.
 *
 * @param level    "required", "additional" or "optional"; only required fields count towards the score
 * @param filled   instances that pass the field's predicate
 * @param expected instances the profile expects (1 for an SBOM-level field, else the components it applies to)
 */
public record FieldCoverage(String id, String label, String level, int filled, int expected) {
}
