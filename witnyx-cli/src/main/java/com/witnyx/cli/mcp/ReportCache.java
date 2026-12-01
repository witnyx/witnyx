package com.witnyx.cli.mcp;

import com.witnyx.core.report.Report;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * This session's last report for each SBOM and repository folder, kept in memory for {@code explain_finding} (Plan 5
 * ruling 10). A new report for the same pair replaces the old one. Nothing is written to disk. Both paths are made
 * absolute and normalised, so {@code bom.json} and {@code ./bom.json} in the same folder are one SBOM.
 *
 * <p>A check reads the folder's {@code .witnyx.yml}. {@code propose_not_affected} changes that file and then
 * forgets the folder's reports, and a check that overlapped the change would put back a report built on the old file.
 * So each folder has a generation, which forgetting advances: a check takes it before it reads anything, and its report
 * is kept only if the generation is still the same when the check ends. Tool calls run on several threads, so every
 * method holds the cache's lock.
 */
public final class ReportCache {

    private record Key(Path sbom, Path repoDir) {
    }

    private final Map<Key, Report> reports = new HashMap<>();
    private final Map<Path, Long> generations = new HashMap<>();

    public ReportCache() {
    }

    /** The folder's generation now; take it before the check reads anything, and give it to {@link #put}. */
    public synchronized long generation(Path repoDir) {
        return generations.getOrDefault(normalised(repoDir), 0L);
    }

    /**
     * Keeps {@code report} as the last one for this SBOM and folder, replacing any earlier one, unless the folder was
     * forgotten after {@code generation} was taken: the report may then rest on an older {@code .witnyx.yml}, and
     * it is dropped.
     */
    public synchronized void put(Path sbom, Path repoDir, long generation, Report report) {
        Path folder = normalised(repoDir);
        if (generations.getOrDefault(folder, 0L) == generation) {
            reports.put(new Key(normalised(sbom), folder), report);
        }
    }

    /** The last report for this SBOM and folder; empty when this session has none. */
    public synchronized Optional<Report> get(Path sbom, Path repoDir) {
        return Optional.ofNullable(reports.get(new Key(normalised(sbom), normalised(repoDir))));
    }

    /**
     * Drops every report checked against {@code repoDir}, whatever its SBOM, and advances the folder's generation, so
     * a check still running there cannot put its report back: after {@code propose_not_affected} changed the folder's
     * {@code .witnyx.yml}, those reports are stale. The folder is made absolute and normalised, as {@link #put}
     * does.
     */
    public synchronized void forgetRepository(Path repoDir) {
        Path folder = normalised(repoDir);
        generations.merge(folder, 1L, Long::sum);
        reports.keySet().removeIf(key -> key.repoDir().equals(folder));
    }

    private static Path normalised(Path path) {
        return path.toAbsolutePath().normalize();
    }
}
