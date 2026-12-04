package com.witnyx.core.diff;

import com.witnyx.core.sbom.Sbom;

import java.util.Objects;

/** An SBOM given to {@code witnyx diff}, with the path the operator gave. */
public record SbomFile(String path, Sbom sbom) implements DiffFile {

    public SbomFile {
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(sbom, "sbom");
    }
}
