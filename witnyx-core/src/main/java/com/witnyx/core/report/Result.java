package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;

/**
 * The outcome of a run (spec §8.2, §10.3). {@code status} is "fail" when a --fail-on rule triggered, else "incomplete"
 * when the run is not complete, else "pass" (Plan 3A ruling 2). {@code complete} is false when a required data source
 * (OSV or CISA KEV, and endoflife.date when {@code eol} is a --fail-on rule, issue #7) was not checked, so no
 * component was; components without a versioned package URL count only in
 * {@link SbomInfo#notChecked()} and leave it true. {@code complete} and {@code exitCode} keep their own meaning: a failed
 * run can also be incomplete.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record Result(String status, boolean complete, List<String> failOn, List<String> triggeredBy, int exitCode) {

    public static final String PASS = "pass";
    public static final String FAIL = "fail";
    public static final String INCOMPLETE = "incomplete";

    public Result {
        if (!PASS.equals(status) && !FAIL.equals(status) && !INCOMPLETE.equals(status)) {
            throw new IllegalArgumentException("status must be pass, fail or incomplete, was " + status);
        }
        failOn = List.copyOf(failOn);
        triggeredBy = List.copyOf(triggeredBy);
    }

    /** The one rule for {@code status}: a triggered rule wins over an incomplete run, which never passes. */
    public static String statusOf(boolean triggered, boolean complete) {
        return triggered ? FAIL : complete ? PASS : INCOMPLETE;
    }
}
