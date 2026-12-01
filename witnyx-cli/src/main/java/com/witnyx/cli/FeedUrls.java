package com.witnyx.cli;

import com.witnyx.core.feeds.eol.EolClient;
import com.witnyx.core.feeds.euvd.EuvdClient;
import com.witnyx.core.feeds.kev.KevClient;
import com.witnyx.core.feeds.osv.OsvClient;

import java.net.URI;
import java.util.Objects;

/**
 * Where the four feeds are fetched: OSV's base URL, and the CISA KEV, ENISA and endoflife.date downloads (Plan 5
 * interface 1). Only tests point them elsewhere, through the hidden test URL options (Plan 4A ruling 2).
 */
public record FeedUrls(URI osv, URI kev, URI euvd, URI eol) {

    public FeedUrls {
        Objects.requireNonNull(osv, "osv");
        Objects.requireNonNull(kev, "kev");
        Objects.requireNonNull(euvd, "euvd");
        Objects.requireNonNull(eol, "eol");
    }

    /** The public services. */
    public static FeedUrls defaults() {
        return new FeedUrls(OsvClient.DEFAULT_BASE, KevClient.DEFAULT_URL, EuvdClient.DEFAULT_URL,
                EolClient.DEFAULT_URL);
    }

    /**
     * The values of {@code --osv-url}, {@code --kev-url}, {@code --euvd-url} and {@code --eol-url}, checked in that
     * order. A null one is that source's public service; any other must be a loopback address.
     *
     * @throws com.witnyx.core.error.WitnyxException WX-CONFIG naming the first option that is not
     *                                                         loopback
     */
    public static FeedUrls of(URI osv, URI kev, URI euvd, URI eol) {
        return new FeedUrls(TestUrls.orDefault("--osv-url", osv, OsvClient.DEFAULT_BASE),
                TestUrls.orDefault("--kev-url", kev, KevClient.DEFAULT_URL),
                TestUrls.orDefault("--euvd-url", euvd, EuvdClient.DEFAULT_URL),
                TestUrls.orDefault("--eol-url", eol, EolClient.DEFAULT_URL));
    }
}
