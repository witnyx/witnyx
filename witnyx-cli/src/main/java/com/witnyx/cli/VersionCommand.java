package com.witnyx.cli;

import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.feeds.CachedSource;
import com.witnyx.core.feeds.FileCache;
import com.witnyx.core.report.TerminalText;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Spec;

import java.io.PrintWriter;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.Callable;

/**
 * {@code witnyx version} (spec §9, Plan 3B ruling 15): the version, the cache folder and the age of each cached
 * source. The output is the same in every mode (ruling 5).
 */
@Command(name = "version", mixinStandardHelpOptions = true,
        description = "Print the version, the cache folder and the age of each cached data source.")
final class VersionCommand implements Callable<Integer> {

    /** The clock that ages are measured with. Package-private so a test can fix it. */
    Clock clock = Clock.systemUTC();

    @Spec
    CommandSpec spec;

    @Mixin
    CacheDirOption cacheDir = new CacheDirOption();

    @Override
    public Integer call() {
        FileCache cache = cacheDir.cache();
        PrintWriter out = spec.commandLine().getOut();
        out.println("witnyx " + WitnyxVersion.get());
        out.println("Cache folder: " + TerminalText.safe(cache.dir().toString()));
        for (CachedSource source : CachedSource.ALL) {
            out.println(source.name() + ": "
                    + cache.fetchedAt(source.cacheKey()).map(at -> age(at, clock)).orElse("not cached"));
        }
        out.flush();
        return 0;
    }

    /**
     * Ruling 15's wording: "less than an hour old", "N hours old" below 48 hours, else "N days old". A copy dated in
     * the future counts as new within the cache's clock skew, as {@link FileCache.Entry#age} decides; beyond that it
     * is "dated in the future".
     */
    static String age(Instant fetchedAt, Clock clock) {
        Duration age = new FileCache.Entry("", fetchedAt).age(clock);
        if (age.equals(FileCache.FOREVER)) {
            return "dated in the future";
        }
        if (age.compareTo(Duration.ofHours(1)) < 0) {
            return "less than an hour old";
        }
        if (age.compareTo(Duration.ofHours(48)) < 0) {
            return age.toHours() == 1 ? "1 hour old" : age.toHours() + " hours old";
        }
        return age.toDays() + " days old";
    }
}
