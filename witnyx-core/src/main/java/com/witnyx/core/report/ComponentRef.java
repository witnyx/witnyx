package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.witnyx.core.sbom.Component;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ComponentRef(String purl, String name, String version) {

    public static ComponentRef of(Component c) {
        if (c.purl() != null) {
            String version = c.version() != null ? c.version() : c.purl().version();
            return new ComponentRef(c.purl().canonical(), c.purl().displayName(), version);
        }
        return new ComponentRef(null, c.name(), c.version());
    }
}
