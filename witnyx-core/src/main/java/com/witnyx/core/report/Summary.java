package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Counts for the report (spec §10.3). A count is null, and left out of the JSON, when its check did not run (Plan 3A
 * ruling 3):
 * <ul>
 *   <li>{@code exploited}: OSV gave no answer, or CISA KEV has no data;</li>
 *   <li>{@code vulnerabilities}: OSV gave no answer;</li>
 *   <li>{@code eol}: no end-of-life data was loaded.</li>
 * </ul>
 * {@code notAffected} and {@code pendingReview} are always there.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record Summary(Integer exploited, Integer eol, Map<String, Integer> vulnerabilities, int notAffected,
                      int pendingReview) {

    public Summary {
        vulnerabilities = vulnerabilities == null ? null
                : Collections.unmodifiableMap(new LinkedHashMap<>(vulnerabilities));
    }
}
