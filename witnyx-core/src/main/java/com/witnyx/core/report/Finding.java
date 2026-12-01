package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * One finding of a check. Every finding has a {@code fix} and a {@code docsUrl} (spec §12.2, Plan 3B ruling 9);
 * with nothing known to move to, the fix is {@link Fix#investigate()}.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record Finding(String id, FindingKind kind, Severity severity, FindingStatus status, ComponentRef component,
                      Map<String, Object> details, Fix fix, String docsUrl) {

    public Finding {
        Objects.requireNonNull(fix, "every finding needs a fix (spec section 12.2)");
        Objects.requireNonNull(docsUrl, "every finding needs a docs URL (spec section 12.2)");
        details = details == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(details));
    }
}
