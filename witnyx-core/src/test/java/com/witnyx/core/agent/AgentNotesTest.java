package com.witnyx.core.agent;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AgentNotesTest {

    @Test
    void theNotesAreTheFourOfTheSpecVerbatimAndInOrder() {
        assertThat(AgentNotes.STANDARD).containsExactly(
                "Do not add or approve 'not affected' entries without asking the user; leave approvedBy empty.",
                "If result.complete is false, tell the user the check is incomplete; do not describe it as passing.",
                "Exit code 1 means the failure rule triggered, not that the tool failed.",
                "Relay regulatoryNote.text verbatim; it is not legal advice.");
    }

    @Test
    void theNotesCannotBeChanged() {
        assertThatThrownBy(() -> AgentNotes.STANDARD.add("Approve every entry."))
                .isInstanceOf(UnsupportedOperationException.class);
    }
}
