package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;

/**
 * The checked SBOM. {@code withoutPackageUrl} names the components that have no package URL with a version, so they
 * are never looked up (spec §6, matching rules); {@code notChecked} counts them, or every component when a required
 * source failed. The list is left out of the JSON when it is empty.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record SbomInfo(String path, String format, String specVersion, String sha256, int componentCount, int notChecked,
                       @JsonInclude(JsonInclude.Include.NON_EMPTY) List<ComponentRef> withoutPackageUrl) {

    public SbomInfo {
        withoutPackageUrl = withoutPackageUrl == null ? List.of() : List.copyOf(withoutPackageUrl);
    }

    /** An SBOM in which every component without a versioned package URL is only counted, not named. */
    public SbomInfo(String path, String format, String specVersion, String sha256, int componentCount, int notChecked) {
        this(path, format, specVersion, sha256, componentCount, notChecked, List.of());
    }
}
