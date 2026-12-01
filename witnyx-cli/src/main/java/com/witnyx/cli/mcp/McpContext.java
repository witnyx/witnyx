package com.witnyx.cli.mcp;

import com.witnyx.cli.FeedUrls;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;

/**
 * What the tools of one {@code witnyx mcp} session share (Plan 5, interface 2).
 *
 * @param repoDir  the server's root: the real path of --repo-dir (ruling 12); a tool works there when its arguments
 *                 name no folder, and never outside it
 * @param cacheDir the cache folder for public data: --cache-dir, or the platform's cache folder
 * @param timeout  the time budget of each check: --timeout
 * @param feeds    the feed URLs: the public services, or a loopback stub in tests
 * @param clock    the clock of every check
 * @param cache    the reports of this session's checks (ruling 10)
 */
public record McpContext(Path repoDir, Path cacheDir, Duration timeout, FeedUrls feeds, Clock clock,
                         ReportCache cache) {
}
