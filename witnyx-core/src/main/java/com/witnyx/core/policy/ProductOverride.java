package com.witnyx.core.policy;

/**
 * {@code product} in .witnyx.yml (spec §8.3): replaces the product name and version taken from the SBOM.
 * Either may be null, which keeps the SBOM's value.
 */
public record ProductOverride(String name, String version) {
}
