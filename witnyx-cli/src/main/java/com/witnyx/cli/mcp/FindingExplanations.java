package com.witnyx.cli.mcp;

import com.witnyx.core.report.FindingKind;

/**
 * A fixed explanation of each kind of finding, for {@code explain_finding} (Plan 5 ruling 8), drawn from spec §7.
 * Each says what the finding means and what to do, in two to four sentences. None says anything about the law: the
 * regulatory note is separate and fixed (spec §13.2), and no text claims that a product is compliant.
 */
final class FindingExplanations {

    private FindingExplanations() {
    }

    static String of(FindingKind kind) {
        return switch (kind) {
            case EXPLOITED -> "CISA lists this vulnerability in its Known Exploited Vulnerabilities catalogue, so "
                    + "attackers are known to use it, and OSV reports it for the version of the component that the "
                    + "SBOM lists. It is the most urgent kind of finding. Upgrade the component to the version in the "
                    + "fix, in the files it names; when no fixed version is known yet, find one or remove the "
                    + "component.";
            case EOL -> "endoflife.date shows that the release cycle of this component has reached the end of its "
                    + "support, or will within 90 days. After that date its maintainers publish no more security "
                    + "fixes for it. Move to a supported release: the details give the end date and, when one "
                    + "is known, the oldest release still supported.";
            case QUALITY -> "This finding is about the SBOM itself, not about a component. Witnyx checks the "
                    + "EU legal minimum, its reading of what an SBOM must cover (the product and its direct "
                    + "dependencies, in a machine-readable format), and how completely the SBOM fills the fields of "
                    + "the BSI TR-03183-2 profile. A gap is not a vulnerability, but it can hide one from this check "
                    + "and from the people who use the SBOM. Generate the SBOM after the build, with a generator that "
                    + "fills the field the details name.";
            case DISCLOSURE -> "People who find a vulnerability in the product need a way to report it. Witnyx "
                    + "looks for SECURITY.md (in the repository root, .github or docs) with an email address or URL, "
                    + "and for a security.txt with a Contact and an Expires date in the future (RFC 9116). Add or fix "
                    + "the file the finding names: witnyx init creates a SECURITY.md template, and the security "
                    + "contact in it must come from the user.";
            case VULNERABILITY -> "OSV reports this known vulnerability for the version of the component that the "
                    + "SBOM lists; it is not in the CISA catalogue of actively exploited vulnerabilities. Upgrade the "
                    + "component to the version in the fix when one is known. Witnyx reports only the most "
                    + "severe of these findings and does not replace a full vulnerability scanner.";
        };
    }
}
