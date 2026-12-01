package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonValue;

public enum FindingStatus {
    ACTIVE("active"),
    NOT_AFFECTED("not_affected"),
    PENDING_REVIEW("pending_review");

    private final String id;

    FindingStatus(String id) {
        this.id = id;
    }

    @JsonValue
    public String id() {
        return id;
    }
}
