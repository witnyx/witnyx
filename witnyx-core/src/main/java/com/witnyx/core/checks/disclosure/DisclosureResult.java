package com.witnyx.core.checks.disclosure;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * The report's "disclosure" section (Plan 2B ruling 11). It says what was found even when there is no finding.
 *
 * @param securityMd         "found", "no-contact", "missing" or "unreadable" (a SECURITY.md exists but could not
 *                           be read, or a SECURITY.md URL was not fetched; a note, never a finding)
 * @param securityMdPath     the repository path ("SECURITY.md", ".github/..." or "docs/..."), or the SECURITY.md URL
 *                           that stood in for a repository without one
 * @param securityTxt        "valid", "expiring", "expired", "invalid", "missing", "unreachable" or "not-checked"
 *                           (a URL was given but not fetched: --offline, no SecurityTxtClient, or a URL from
 *                           .witnyx.yml that points to a private or local address)
 * @param securityTxtExpires the Expires value as a UTC instant (e.g. "2027-05-20T00:00:00Z"); null when unknown
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record DisclosureResult(String securityMd, String securityMdPath, String securityTxt, String securityTxtSource,
                               String securityTxtExpires) {

    /**
     * Whether the SECURITY.md reported came from a URL rather than the repository. A repository path never starts
     * with a scheme: it is the file name, or one under .github/ or docs/.
     */
    @JsonIgnore
    public boolean securityMdFromUrl() {
        return securityMdPath != null
                && (securityMdPath.startsWith("https://") || securityMdPath.startsWith("http://"));
    }
}
