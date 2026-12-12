package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * One data source's state in a run. {@code status} is "ok", "cached", "error" or "skipped". A {@code required}
 * source (OSV and CISA KEV, and endoflife.date when {@code eol} is a --fail-on rule, issue #7) makes the run
 * incomplete when it fails; any other source only adds a note (spec §14, Plan 3A ruling 4). A blank message is stored
 * as null.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record DataSourceStatus(String name, String status, Long ageHours, String message, boolean required) {

    public DataSourceStatus {
        message = message == null || message.isBlank() ? null : message;
    }

    /** A source the run cannot be complete without. */
    public static DataSourceStatus required(String name, String status, Long ageHours, String message) {
        return new DataSourceStatus(name, status, ageHours, message, true);
    }

    /** A source whose failure is only a note. */
    public static DataSourceStatus optional(String name, String status, Long ageHours, String message) {
        return new DataSourceStatus(name, status, ageHours, message, false);
    }

    /**
     * Whether the source gets a data-source note in the text and Markdown reports: a cached copy, or an optional
     * source that is not "ok". A required source that failed is not a note; the headline names it. The one rule
     * both writers use (Plan 3A). Not a JSON property: Jackson writes only the record components.
     */
    public boolean worthNoting() {
        return "cached".equals(status) || (!required && !"ok".equals(status));
    }
}
