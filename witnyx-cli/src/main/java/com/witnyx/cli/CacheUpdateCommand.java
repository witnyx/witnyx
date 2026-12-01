package com.witnyx.cli;

import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.feeds.CachedSource;
import com.witnyx.core.feeds.Deadline;
import com.witnyx.core.feeds.FeedException;
import com.witnyx.core.feeds.FileCache;
import com.witnyx.core.feeds.HttpTransport;
import com.witnyx.core.feeds.eol.EolClient;
import com.witnyx.core.feeds.euvd.EuvdClient;
import com.witnyx.core.feeds.kev.KevClient;
import com.witnyx.core.report.TerminalText;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

import java.io.PrintWriter;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.Callable;

/**
 * {@code witnyx cache update} (spec §9, Plan 3B ruling 14). It downloads the three cached sources whatever the
 * age of their cached copies, and validates each body as {@code check} would. A source that fails keeps its old copy
 * and gets an WX-NET error line on standard error. All three are tried; the exit code is 2 when any failed. The
 * output is the same in every mode (ruling 5).
 */
@Command(name = "update", mixinStandardHelpOptions = true,
        description = "Download CISA KEV, ENISA's exploited list and endoflife.date into the cache, whatever the age "
                + "of the cached copies, for --offline and air-gapped use.")
final class CacheUpdateCommand implements Callable<Integer> {

    /** OSV is queried live and has no cached copy (ruling 14). */
    static final String OSV_NOTE = "osv: not cached; OSV is queried live, so a check with --offline is incomplete "
            + "and --offline --strict never exits 0.";

    @Spec
    CommandSpec spec;

    @Mixin
    CacheDirOption cacheDir = new CacheDirOption();

    @Mixin
    TimeoutOption timeout = new TimeoutOption();

    /** The three hidden test options: null when not given, loopback only when given (Plan 4A ruling 2). */
    @Option(names = "--kev-url", hidden = true)
    URI kevUrl;

    @Option(names = "--euvd-url", hidden = true)
    URI euvdUrl;

    @Option(names = "--eol-url", hidden = true)
    URI eolUrl;

    /** Downloads one source and returns how many entries it holds. */
    @FunctionalInterface
    private interface Refresh {
        int entries(Deadline deadline) throws FeedException;
    }

    /** One cached source: how to refresh it, its error code, and what one and several of its entries are called. */
    private record Target(CachedSource source, ErrorCode code, String one, String many, Refresh refresh) {
    }

    @Override
    public Integer call() {
        Duration budget;
        URI kevSource;
        URI euvdSource;
        URI eolSource;
        try {
            budget = timeout.budget();
            kevSource = TestUrls.orDefault("--kev-url", kevUrl, KevClient.DEFAULT_URL);
            euvdSource = TestUrls.orDefault("--euvd-url", euvdUrl, EuvdClient.DEFAULT_URL);
            eolSource = TestUrls.orDefault("--eol-url", eolUrl, EolClient.DEFAULT_URL);
        } catch (WitnyxException e) {
            return ErrorOutput.fail(e, spec.commandLine(), false, List.of()); // the same output in every mode
        }
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        Clock clock = Clock.systemUTC();
        HttpTransport http = HttpTransport.create(WitnyxVersion.get());
        FileCache cache = cacheDir.cache();
        KevClient kev = new KevClient(http, kevSource, cache, clock);
        EuvdClient euvd = new EuvdClient(http, euvdSource, cache, clock);
        EolClient eol = new EolClient(http, eolSource, cache, clock);
        List<Target> targets = List.of(
                new Target(CachedSource.CISA_KEV, ErrorCode.NET_KEV, "vulnerability", "vulnerabilities",
                        d -> kev.refresh(d).byCve().size()),
                new Target(CachedSource.ENISA_EUVD, ErrorCode.NET_EUVD, "vulnerability", "vulnerabilities",
                        d -> euvd.refresh(d).byCve().size()),
                new Target(CachedSource.ENDOFLIFE_DATE, ErrorCode.NET_EOL, "product", "products",
                        d -> eol.refresh(d).bySlug().size()));
        Deadline deadline = Deadline.after(budget, clock);

        out.println("Cache folder: " + TerminalText.safe(cache.dir().toString()));
        boolean failed = false;
        for (Target target : targets) {
            String name = target.source().name();
            try {
                int entries = target.refresh().entries(deadline);
                out.println(name + ": updated, " + entries + " " + (entries == 1 ? target.one() : target.many()));
            } catch (FeedException e) {
                failed = true;
                // The feed's message is made safe on its own, as before, so a leading :: in it is escaped too.
                ErrorOutput.printHuman(new WitnyxException(target.code(),
                        name + " was not updated: " + TerminalText.safe(e.getMessage()),
                        (cache.fetchedAt(target.source().cacheKey()).isPresent()
                                ? "The cached copy from before is kept." : "There is no cached copy yet.")
                                + " Run witnyx cache update again later.", true, e), err);
            }
        }
        out.println(OSV_NOTE);
        out.flush();
        err.flush();
        return failed ? 2 : 0;
    }
}
