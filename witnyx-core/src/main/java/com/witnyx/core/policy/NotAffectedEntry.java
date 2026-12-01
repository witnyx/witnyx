package com.witnyx.core.policy;

import com.witnyx.core.sbom.Purl;

import java.time.LocalDate;
import java.util.Objects;

/**
 * One "not affected" assessment from .witnyx.yml (spec §8.3). {@link ConfigLoader} has validated it: the
 * justification is an OpenVEX value; {@code approvedBy} (a person, with an email address) comes with
 * {@code approvedOn}; and {@code expires} is after {@code approvedOn} and at most 12 months later.
 *
 * @param component a package URL; without a version it covers every version of the package
 * @param assessedBy who made the assessment, possibly an agent; informational
 * @param approvedBy the person who approved it; null means "pending human review"
 */
public record NotAffectedEntry(String id, Purl component, String justification, String note, String assessedBy,
                               String approvedBy, LocalDate approvedOn, LocalDate expires) {

    public NotAffectedEntry {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(component, "component");
        Objects.requireNonNull(justification, "justification");
        Objects.requireNonNull(expires, "expires");
    }

    /** Whether a person approved the assessment. Only approved entries make a finding "not affected". */
    public boolean approved() {
        return approvedBy != null;
    }
}
