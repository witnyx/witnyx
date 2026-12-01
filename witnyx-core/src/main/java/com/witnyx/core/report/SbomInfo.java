package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record SbomInfo(String path, String format, String specVersion, String sha256, int componentCount, int notChecked) {
}
