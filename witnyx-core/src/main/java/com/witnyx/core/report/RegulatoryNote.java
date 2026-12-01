package com.witnyx.core.report;

/** Fixed wording (spec §13.2). Agents must relay it verbatim; it is not legal advice. */
public record RegulatoryNote(String text, boolean relayVerbatim, boolean notLegalAdvice) {

    public static final String TEXT = "An actively exploited vulnerability is in a component you ship. If it affects "
            + "your product and the product is sold in the EU, reporting under the EU Cyber Resilience Act (Article 14) "
            + "may apply. This check recorded when you were made aware. This is not legal advice.";

    public static RegulatoryNote standard() {
        return new RegulatoryNote(TEXT, true, true);
    }
}
