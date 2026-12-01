package com.witnyx.core.checks;

import com.witnyx.core.report.Finding;

import java.util.List;

/** One check of the release security check (spec §7). A check only reads its context; it never calls the network. */
public interface Check {

    /** The findings this check produces, in a deterministic order. Never null. */
    List<Finding> run(CheckContext context);
}
