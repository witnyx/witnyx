package com.witnyx.core.report;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;

/**
 * What to do about a finding (spec §12.2). {@code to} is the version to upgrade to, allowed only with
 * {@link #UPGRADE} (Plan 4A ruling 12). {@code files} are the repository files the fix touches, relative to the
 * repository, with / separators.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record Fix(String action, String to, List<String> files) {

    /** Move the component to the version in {@code to}. */
    public static final String UPGRADE = "upgrade";
    /**
     * No fixed version, or no supported release to move to, is known yet (Plan 3B ruling 9). The manifest files
     * are filled as for an upgrade, so the fix still points at the file to change.
     */
    public static final String INVESTIGATE = "investigate";

    public Fix {
        if (to != null && !UPGRADE.equals(action)) {
            throw new IllegalArgumentException("Fix.to is allowed only with the action upgrade, not " + action);
        }
        files = files == null ? List.of() : List.copyOf(files);
    }

    /** The fix of a finding with nothing known to move to. ReleaseCheck adds the manifest files. */
    public static Fix investigate() {
        return new Fix(INVESTIGATE, null, List.of());
    }
}
