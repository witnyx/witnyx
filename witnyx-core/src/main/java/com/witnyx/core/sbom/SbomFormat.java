package com.witnyx.core.sbom;

public enum SbomFormat {
    CYCLONEDX("cyclonedx"),
    SPDX("spdx");

    private final String id;

    SbomFormat(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }
}
