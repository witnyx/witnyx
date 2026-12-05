package com.witnyx.cli.mcp;

import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.ReportFindings;

/**
 * A fixed explanation of each kind of finding, for {@code explain_finding} (Plan 5 ruling 8), drawn from spec §7.
 * Each says what the finding means and what to do, in two to four sentences. None says anything about the law: the
 * regulatory note is separate and fixed (spec §13.2), and no text claims that a product is compliant.
 */
final class FindingExplanations {

    /** A known malicious package: a vulnerability finding with OpenSSF's MAL- record in OSV (Plan N1). */
    static final String MALICIOUS = "OSV lists this package version in OpenSSF's malicious-packages feed: it was "
            + "published to do harm, for example to steal secrets or to run code when it is installed. Remove it from "
            + "the product and its build. When only some versions of a genuine package were compromised, move to a "
            + "version the feed does not list. Check the machines that installed it, such as developer laptops and "
            + "CI runners.";

    /**
     * An end-of-life finding whose release cycle is still supported but ends before the product's declared support
     * period does (Plan X6): its details carry {@code beforeSupportPeriodEnd}. The date is a person's, so the text
     * tells an agent to leave it. A cycle already past its end keeps the end-of-life text, which is more urgent.
     */
    static final String BEFORE_SUPPORT_PERIOD_END = "endoflife.date shows that the release cycle of this component "
            + "reaches the end of its support on or before the end of the product's support period, which a person "
            + "declared in .witnyx.yml or with --support-until. After that date its "
            + "maintainers publish no more security fixes for it, so the product would carry an unsupported component "
            + "for the rest of its support period. Plan to move to a supported release before then: the details give "
            + "the end date and the declared end. The support period is the manufacturer's decision, so do not set or "
            + "change it to make this finding go away.";

    private FindingExplanations() {
    }

    /**
     * The explanation of one finding: {@link #MALICIOUS} for a known malicious package,
     * {@link #BEFORE_SUPPORT_PERIOD_END} for an end-of-life finding with the support-period marker that is not past its
     * end of life, else its kind's.
     */
    static String of(Finding finding) {
        if (ReportFindings.isMalicious(finding)) {
            return MALICIOUS;
        }
        return ReportFindings.isBeforeSupportPeriodEnd(finding) && !ReportFindings.isPastEndOfLife(finding)
                ? BEFORE_SUPPORT_PERIOD_END
                : of(finding.kind());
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
                    + "looks for SECURITY.md (in the repository root, .github or docs) with an email address or a URL "
                    + "for reporting, and for a security.txt with a Contact and an Expires date in the future (RFC "
                    + "9116). Add or fix the file the finding names: witnyx init creates a SECURITY.md template, and "
                    + "the security contact in it must come from the user.";
            case VULNERABILITY -> "OSV reports this known vulnerability for the version of the component that the "
                    + "SBOM lists; it is not in the CISA catalogue of actively exploited vulnerabilities. Upgrade the "
                    + "component to the version in the fix when one is known. Witnyx reports only the most "
                    + "severe of these findings and does not replace a full vulnerability scanner.";
        };
    }
}
