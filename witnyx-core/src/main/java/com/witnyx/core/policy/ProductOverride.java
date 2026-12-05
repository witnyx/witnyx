package com.witnyx.core.policy;

/**
 * {@code product} in .witnyx.yml (spec §8.3): replaces the product name and version taken from the SBOM, and declares
 * when the product's support period ends. Each may be null: a null name or version keeps the SBOM's value, and a null
 * {@code supportUntil} means no support period is declared, so the end-of-life check compares with nothing (Plan X6).
 */
public record ProductOverride(String name, String version, SupportUntil supportUntil) {

    /** A name and version, with no support period declared. */
    public ProductOverride(String name, String version) {
        this(name, version, null);
    }
}
