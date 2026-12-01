package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonValue;

public enum FindingKind {
    EXPLOITED("exploited"),
    EOL("eol"),
    QUALITY("quality"),
    DISCLOSURE("disclosure"),
    VULNERABILITY("vulnerability");

    private final String id;

    FindingKind(String id) {
        this.id = id;
    }

    @JsonValue
    public String id() {
        return id;
    }
}
