package com.witnyx.core.report;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class RegulatoryNoteTest {

    @Test
    void usesTheApprovedWordingVerbatim() {
        RegulatoryNote note = RegulatoryNote.standard();

        assertThat(note.text()).isEqualTo(
                "An actively exploited vulnerability is in a component you ship. If it affects your product and the "
                        + "product is sold in the EU, reporting under the EU Cyber Resilience Act (Article 14) may apply. "
                        + "This check recorded when you were made aware. This is not legal advice.");
        assertThat(note.relayVerbatim()).isTrue();
        assertThat(note.notLegalAdvice()).isTrue();
    }
}
