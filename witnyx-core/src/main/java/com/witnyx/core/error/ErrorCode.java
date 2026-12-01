package com.witnyx.core.error;

/** Stable error codes, part of the public contract (spec §10.3). */
public enum ErrorCode {
    SBOM_NOT_FOUND("WX-SBOM-NOT-FOUND"),
    SBOM_AMBIGUOUS("WX-SBOM-AMBIGUOUS"),
    SBOM_PARSE("WX-SBOM-PARSE"),
    SBOM_UNSUPPORTED("WX-SBOM-UNSUPPORTED"),
    SBOM_EMPTY("WX-SBOM-EMPTY"),
    CONFIG("WX-CONFIG"),
    NET_OSV("WX-NET-OSV"),
    NET_KEV("WX-NET-KEV"),
    NET_EUVD("WX-NET-EUVD"),
    NET_EOL("WX-NET-EOL"),
    TIMEOUT("WX-TIMEOUT"),
    UPLOAD("WX-UPLOAD"),
    INTERNAL("WX-INTERNAL");

    private final String id;

    ErrorCode(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }
}
