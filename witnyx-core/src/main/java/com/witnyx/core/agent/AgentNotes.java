package com.witnyx.core.agent;

import java.util.List;

/**
 * The fixed notes for an AI agent, copied verbatim from spec §12.3 (Plan 3B ruling 6). Every report for an agent
 * caller carries all four, in this order; every other report has none.
 */
public final class AgentNotes {

    public static final List<String> STANDARD = List.of(
            "Do not add or approve 'not affected' entries without asking the user; leave approvedBy empty.",
            "If result.complete is false, tell the user the check is incomplete; do not describe it as passing.",
            "Exit code 1 means the failure rule triggered, not that the tool failed.",
            "Relay regulatoryNote.text verbatim; it is not legal advice.");

    private AgentNotes() {
    }
}
