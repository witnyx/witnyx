package com.witnyx.cli;

import com.witnyx.core.CheckOptions;
import com.witnyx.core.ReleaseCheck;
import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.feeds.FileCache;
import com.witnyx.core.feeds.HttpTransport;
import com.witnyx.core.feeds.SecurityTxtClient;
import com.witnyx.core.feeds.eol.EolClient;
import com.witnyx.core.feeds.euvd.EuvdClient;
import com.witnyx.core.feeds.kev.KevClient;
import com.witnyx.core.feeds.osv.OsvClient;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.FailOnRule;
import com.witnyx.core.policy.ProductOverride;
import com.witnyx.core.policy.SupportUntil;
import com.witnyx.core.policy.WitnyxConfig;
import com.witnyx.core.report.Report;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.SbomDiscovery;
import com.witnyx.core.sbom.SbomHints;
import com.witnyx.core.sbom.SbomLoader;

import java.net.http.HttpClient;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BiFunction;
import java.util.function.Consumer;

/**
 * The one check pipeline (Plan 5 ruling 6): what {@code witnyx check} and the MCP tools do between reading
 * their arguments and showing the result. {@link #load} resolves the config and the rules, checks the security.txt
 * URL and reads the SBOM, in that order and before any network request; {@link Loaded#run} builds the feed clients
 * and runs {@link ReleaseCheck}. Every error is a {@link WitnyxException}; the caller decides how to show it.
 */
public final class CheckRun {

    private CheckRun() {
    }

    /**
     * Resolves the request's config and rules, checks its security.txt URL and reads its SBOM. Nothing is sent over
     * the network.
     *
     * @throws WitnyxException for a bad config file, security.txt URL, rule or SBOM
     */
    public static Loaded load(CheckRequest request) {
        return load(request, found -> {
        });
    }

    /**
     * Like {@link #load(CheckRequest)}. {@code found} gets the SBOM that discovery found, before it is read:
     * {@code check} names it on standard error there (Plan 3B ruling 2), and the MCP server notes how it stands on
     * disk.
     */
    public static Loaded load(CheckRequest request, Consumer<Path> found) {
        return load(request, SbomHints.COMMAND_LINE, found);
    }

    /**
     * Like {@link #load(CheckRequest, Consumer)}, with the caller's hints for an SBOM it cannot find in the repository
     * or will not read there (issue #9). The MCP tools' hints name their sbom argument, where - is a file name.
     */
    public static Loaded load(CheckRequest request, SbomHints hints, Consumer<Path> found) {
        WitnyxConfig config = withProductFlags(loadConfig(request), request.productName(),
                request.productVersion(), request.supportUntil());
        if (request.securityTxtUrl() != null) {
            SecurityTxtClient.requireAllowed(request.securityTxtUrl()); // the config's URL was checked by ConfigLoader
        }
        if (request.securityMdUrl() != null) {
            SecurityTxtClient.requireAllowedSecurityMd(request.securityMdUrl());
        }
        // A blank failOn (e.g. an unset CI variable) counts as not given: the config's failOn, then the default.
        String failOn = request.failOn();
        Set<FailOnRule> rules = failOn != null && !failOn.isBlank() ? FailOnRule.parse(failOn)
                : config.failOnRules() != null ? config.failOnRules() : FailOnRule.defaults();
        SbomLoader loader = new SbomLoader(hints);
        return switch (request.sbom()) {
            case SbomSource.Given(String given) -> {
                Path path = pathOf(given);
                yield new Loaded(request, config, rules, loader.load(path), path.toString());
            }
            case SbomSource.Discover() -> {
                Path sbom = SbomDiscovery.find(request.repoDir(), hints);
                found.accept(sbom);
                yield new Loaded(request, config, rules, readInRepository(request.repoDir(), sbom,
                        request.timeout(), hints, loader::loadFromRepository), sbom.toString());
            }
            case SbomSource.InRepository(Path root, Path file) -> new Loaded(request, config, rules,
                    readInRepository(root, file, request.timeout(), hints, loader::loadFromRepository),
                    file.toString());
            case SbomSource.Bytes(byte[] bytes, String label) ->
                    new Loaded(request, config, rules, loader.load(bytes, label), null);
        };
    }

    /**
     * Reads an SBOM that must lie inside {@code root} (a found one, or {@link SbomSource.InRepository}) with
     * {@code reader}, on its own daemon thread, and waits at most {@code budget}, as {@code check -} waits for
     * standard input (Plan 4A ruling 4). The reader opens the file only when it is a regular file, but a local
     * process can swap a FIFO in after that check, and opening a FIFO blocks until something writes to it. The run
     * then ends in WX-TIMEOUT instead of never ending, and the blocked thread cannot keep the JVM alive. The hint is
     * {@code hints.notRead()}. Package-private so a test can open a FIFO the way the swap would.
     */
    static Sbom readInRepository(Path root, Path sbom, Duration budget, SbomHints hints,
                                 BiFunction<Path, Path, Sbom> reader) {
        FutureTask<Sbom> read = new FutureTask<>(() -> reader.apply(root, sbom));
        Thread.ofPlatform().daemon().name("witnyx-sbom").start(read);
        try {
            return read.get(budget.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            read.cancel(true);
            long seconds = budget.toSeconds();
            throw new WitnyxException(ErrorCode.TIMEOUT, sbom + " could not be read within "
                    + (seconds == 1 ? "1 second" : seconds + " seconds") + ".", hints.notRead(), false, e);
        } catch (InterruptedException e) {
            read.cancel(true);
            Thread.currentThread().interrupt();
            throw new WitnyxException(ErrorCode.SBOM_PARSE, "Could not read " + sbom + ": interrupted.",
                    hints.notRead(), false, e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException runtime) {
                throw runtime; // the reader's own WitnyxException, or anything unexpected for WX-INTERNAL
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new IllegalStateException(cause); // a BiFunction throws nothing checked
        }
    }

    /**
     * The config file the request names (operator input: it must be a regular file, links followed); else
     * .witnyx.yml in the repository when present, which is repository content and must be a regular file inside
     * the repository; else no config.
     */
    private static WitnyxConfig loadConfig(CheckRequest request) {
        ConfigLoader loader = new ConfigLoader();
        return request.configFile() != null ? loader.load(request.configFile())
                : loader.loadFromRepository(request.repoDir());
    }

    /**
     * The product name and version given beat the config's product, which beats the SBOM's (Plan 3A ruling 17); the
     * support period's end given beats the config's (Plan X6).
     *
     * @throws WitnyxException WX-CONFIG when {@code supportUntil} is not a month or a day
     */
    private static WitnyxConfig withProductFlags(WitnyxConfig config, String productName, String productVersion,
                                                 String supportUntil) {
        String name = blankToNull(productName);
        String version = blankToNull(productVersion);
        String until = blankToNull(supportUntil);
        if (name == null && version == null && until == null) {
            return config;
        }
        SupportUntil end = until == null ? null : SupportUntil.parse(until).orElseThrow(() -> new WitnyxException(
                ErrorCode.CONFIG, "--support-until: '" + until + "' is not a month or a day (" + SupportUntil.FORMAT
                        + ").", "Give the month the product's support period ends, such as --support-until 2031-12.",
                false));
        ProductOverride current = config.product();
        return config.withProduct(new ProductOverride(
                name != null ? name : current == null ? null : current.name(),
                version != null ? version : current == null ? null : current.version(),
                end != null ? end : current == null ? null : current.supportUntil()));
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }

    /** The SBOM path as given. One the file system cannot name is WX-SBOM-NOT-FOUND, as a missing file is. */
    private static Path pathOf(String given) {
        try {
            return Path.of(given);
        } catch (InvalidPathException e) {
            throw new WitnyxException(ErrorCode.SBOM_NOT_FOUND,
                    "Not a valid SBOM path: " + given + " (" + e.getReason() + ").",
                    "Pass the path of an SBOM file, or - to read it from standard input.", false, e);
        }
    }

    /** A request whose config, rules and SBOM are loaded: ready to run. */
    public static final class Loaded {

        private final CheckRequest request;
        private final WitnyxConfig config;
        private final Set<FailOnRule> rules;
        private final Sbom sbom;
        private final String sbomName;

        private Loaded(CheckRequest request, WitnyxConfig config, Set<FailOnRule> rules, Sbom sbom,
                       String sbomName) {
            this.request = request;
            this.config = config;
            this.rules = rules;
            this.sbom = sbom;
            this.sbomName = sbomName;
        }

        /**
         * How the report names the SBOM: the path as given, as found, or of {@link SbomSource.InRepository}; null
         * for {@link SbomSource.Bytes}.
         */
        public String sbomName() {
            return sbomName;
        }

        public int componentCount() {
            return sbom.components().size();
        }

        /**
         * Builds the feed clients and runs the check (spec §5.2). The feeds load within the request's timeout, which
         * starts now, after any wait for the SBOM.
         */
        public Report run(Clock clock) {
            HttpTransport http = HttpTransport.create(WitnyxVersion.get());
            FileCache cache = new FileCache(request.cacheDir() != null ? request.cacheDir() : FileCache.defaultDir());
            FeedUrls feeds = request.feeds();
            ReleaseCheck check = new ReleaseCheck(new OsvClient(http, feeds.osv()),
                    new KevClient(http, feeds.kev(), cache, clock), new EuvdClient(http, feeds.euvd(), cache, clock),
                    new EolClient(http, feeds.eol(), cache, clock),
                    new SecurityTxtClient(HttpTransport.create(WitnyxVersion.get(), HttpClient.Redirect.NEVER)),
                    clock);
            // Plan 2B contract: CheckOptions.securityTxtUrl carries only the operator's URL, never the config's.
            return check.run(sbom, new CheckOptions(rules, request.strict(), request.offline(), sbomName,
                    request.caller(), request.timeout(), request.repoDir(), request.securityTxtUrl(),
                    request.securityMdUrl(), config));
        }
    }
}
