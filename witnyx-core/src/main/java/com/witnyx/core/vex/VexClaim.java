package com.witnyx.core.vex;

import java.time.Instant;

/**
 * What one statement of a VEX document says about one vulnerability and one component (Plan X3). A statement about
 * several products or subcomponents gives one claim for each. Every text is outside text.
 *
 * @param index         the statement's position in the document, from 0: the later of two statements with the
 *                      same timestamp wins
 * @param vulnerability the vulnerability's name or ID; null when the statement names none
 * @param status        as the format writes it: OpenVEX {@code status}, CycloneDX {@code analysis.state}
 * @param justification as the format writes it; null when there is none
 * @param detail        OpenVEX {@code impact_statement}, CycloneDX {@code analysis.detail}; null when there is none
 * @param timestamp     when the statement was made or last updated, inherited from the document when the statement
 *                      has none; null when no date can be read
 * @param purl          the component's package URL as written; null when it has none
 * @param product       for an OpenVEX subcomponent, how the statement names the product it is part of; else null
 * @param subject       how messages name the component: the package URL, or else what the document names it by
 * @param problem       why the claim cannot become an entry, such as {@link VexReader#NO_PURL}; null when it can
 */
public record VexClaim(int index, String vulnerability, String status, String justification, String detail,
                       Instant timestamp, String purl, String product, String subject, String problem) {
}
