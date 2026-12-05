package com.witnyx.cli;

import com.witnyx.core.report.Caller;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Objects;

/**
 * One run of the check pipeline (Plan 5 interface 1). The caller has already checked {@code repoDir} (a folder) and
 * {@code timeout} (at least one second), and words those errors for its own options.
 *
 * @param sbom           where the SBOM comes from
 * @param repoDir        the repository: discovery, the config file, SECURITY.md, security.txt and manifest files
 * @param configFile     the config file the operator names; null reads .witnyx.yml in {@code repoDir}, if any
 * @param failOn         the rules, comma-separated as for {@code --fail-on}; null or blank uses the config's, then
 *                       the default
 * @param securityTxtUrl the operator's security.txt URL; null uses the config's, then the repository file
 * @param securityMdUrl  the operator's SECURITY.md URL, used when the repository has no SECURITY.md; null means none
 * @param productName    beats the config's product name; null or blank keeps it
 * @param productVersion beats the config's product version; null or blank keeps it
 * @param supportUntil   beats the config's product.supportUntil, a month or a day; null or blank keeps it (Plan X6)
 * @param strict         an incomplete check exits with code 2
 * @param offline        cached data only
 * @param timeout        the budget for reading a found SBOM, and then for the network requests
 * @param cacheDir       the cache folder; null is the platform's cache folder
 * @param feeds          where the four feeds are fetched
 * @param caller         who runs the check; an agent gets the agent notes
 */
public record CheckRequest(SbomSource sbom, Path repoDir, Path configFile, String failOn, URI securityTxtUrl,
                           URI securityMdUrl, String productName, String productVersion, String supportUntil,
                           boolean strict, boolean offline, Duration timeout, Path cacheDir, FeedUrls feeds,
                           Caller caller) {

    public CheckRequest {
        Objects.requireNonNull(sbom, "sbom");
        Objects.requireNonNull(repoDir, "repoDir");
        Objects.requireNonNull(timeout, "timeout");
        Objects.requireNonNull(feeds, "feeds");
        Objects.requireNonNull(caller, "caller");
    }
}
