package com.witnyx.core;

import com.witnyx.core.policy.FailOnRule;
import com.witnyx.core.policy.WitnyxConfig;
import com.witnyx.core.report.Caller;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/**
 * @param sbomPath how the SBOM is named in the report (the path the user gave)
 * @param offline  use cached data only; the live vulnerability lookup and the security.txt and SECURITY.md URL
 *                 fetches are skipped
 * @param strict   an incomplete check exits with code 2
 * @param timeout  the time budget for all network work in one run (spec §6)
 * @param repoDir        the repository to check for SECURITY.md and security.txt; null skips repository files
 * @param securityTxtUrl where to fetch security.txt; null uses the config's URL, else the repository file. A URL
 *                       given here is the operator's and is fetched as given; the config's URL is repository
 *                       content and is fetched only from a public https host
 * @param securityMdUrl  where the SECURITY.md that applies to the repository is published, such as the owner's
 *                       default in its .github repository; fetched only when the repository has no SECURITY.md of its
 *                       own (GitHub's rule). Null means none. It is the operator's, and is fetched as given. Both
 *                       URLs are written into the report, so neither may hold user info, a query or a fragment
 * @param config         .witnyx.yml as loaded; null means none
 */
public record CheckOptions(Set<FailOnRule> failOn, boolean strict, boolean offline, String sbomPath, Caller caller,
                           Duration timeout, Path repoDir, URI securityTxtUrl, URI securityMdUrl,
                           WitnyxConfig config) {

    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(120);

    public CheckOptions {
        failOn = failOn == null || failOn.isEmpty()
                ? FailOnRule.defaults()
                : Collections.unmodifiableSortedSet(new TreeSet<>(failOn));
        // FailOnRule.parse refuses these for --fail-on and the config file; a library caller builds the set by hand.
        FailOnRule.combinationProblem(failOn).ifPresent(problem -> {
            throw new IllegalArgumentException(problem);
        });
        caller = caller == null ? Caller.unknown() : caller;
        timeout = timeout == null ? DEFAULT_TIMEOUT : timeout;
        if (timeout.isZero() || timeout.isNegative()) {
            throw new IllegalArgumentException("timeout must be positive, was " + timeout);
        }
        config = config == null ? WitnyxConfig.EMPTY : config;
    }

    /** Without a SECURITY.md URL. */
    public CheckOptions(Set<FailOnRule> failOn, boolean strict, boolean offline, String sbomPath, Caller caller,
                        Duration timeout, Path repoDir, URI securityTxtUrl, WitnyxConfig config) {
        this(failOn, strict, offline, sbomPath, caller, timeout, repoDir, securityTxtUrl, null, config);
    }

    public CheckOptions(Set<FailOnRule> failOn, boolean strict, boolean offline, String sbomPath, Caller caller,
                        Duration timeout) {
        this(failOn, strict, offline, sbomPath, caller, timeout, null, null, null, null);
    }

    public CheckOptions(Set<FailOnRule> failOn, boolean strict, boolean offline, String sbomPath, Caller caller) {
        this(failOn, strict, offline, sbomPath, caller, DEFAULT_TIMEOUT);
    }
}
