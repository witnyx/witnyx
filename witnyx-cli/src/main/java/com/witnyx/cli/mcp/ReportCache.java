package com.witnyx.cli.mcp;

import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.report.Report;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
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
 *
 * <p>The SBOM or {@code .witnyx.yml} can also change outside the server, for example when the agent edits them.
 * So each report keeps its {@link Basis}: how both files stood on disk before the check read them. A report is given
 * back only while both still stand that way (audit 2026-12-02). Other files the check reads, such as SECURITY.md, are
 * not compared; {@code check_sbom} checks them again.
 */
public final class ReportCache {

    private record Key(Path sbom, Path repoDir) {
    }

    private record Entry(Report report, Basis basis) {
    }

    /**
     * How a file stood on disk: its size, last-modified time and file key (the device and inode where the system has
     * them), read without opening it, so a FIFO cannot block the read. A missing or unreadable file has no
     * attributes. A change that keeps the size, the time to the file system's precision and the inode goes unseen.
     */
    record FileStamp(long size, FileTime modified, Object fileKey) {

        private static final FileStamp ABSENT = new FileStamp(-1, null, null);

        static FileStamp of(Path file) {
            try {
                BasicFileAttributes attributes = Files.readAttributes(file, BasicFileAttributes.class);
                return new FileStamp(attributes.size(), attributes.lastModifiedTime(), attributes.fileKey());
            } catch (IOException | RuntimeException e) {
                return ABSENT;
            }
        }
    }

    /** What a report rests on: the SBOM and the folder's {@code .witnyx.yml}, as they stood before the check. */
    record Basis(FileStamp sbom, FileStamp config) {
    }

    private final Map<Key, Entry> reports = new HashMap<>();
    private final Map<Path, Long> generations = new HashMap<>();

    public ReportCache() {
    }

    /** The folder's generation now; take it before the check reads anything, and give it to {@link #put}. */
    public synchronized long generation(Path repoDir) {
        return generations.getOrDefault(normalised(repoDir), 0L);
    }

    /** The folder's config file, as {@code mcp} reads it: {@code .witnyx.yml} in the folder. */
    static Path configOf(Path repoDir) {
        return repoDir.resolve(ConfigLoader.DEFAULT_FILE);
    }

    /** How {@code sbom} and the folder's {@code .witnyx.yml} stand on disk now. */
    static Basis basis(Path sbom, Path repoDir) {
        return new Basis(FileStamp.of(sbom), FileStamp.of(configOf(repoDir)));
    }

    /**
     * Keeps {@code report} as the last one for this SBOM and folder, replacing any earlier one, unless the folder was
     * forgotten after {@code generation} was taken: the report may then rest on an older {@code .witnyx.yml}, and
     * it is dropped. {@code basis} is how the SBOM and {@code .witnyx.yml} stood before the check read them.
     */
    synchronized void put(Path sbom, Path repoDir, long generation, Basis basis, Report report) {
        Path folder = normalised(repoDir);
        if (generations.getOrDefault(folder, 0L) == generation) {
            reports.put(new Key(normalised(sbom), folder), new Entry(report, basis));
        }
    }

    /**
     * The last report for this SBOM and folder; empty when this session has none, or when the SBOM or the folder's
     * {@code .witnyx.yml} changed since its check began, in which case the report is dropped.
     */
    public synchronized Optional<Report> get(Path sbom, Path repoDir) {
        Key key = new Key(normalised(sbom), normalised(repoDir));
        Entry entry = reports.get(key);
        if (entry == null) {
            return Optional.empty();
        }
        if (!entry.basis().equals(basis(sbom, repoDir))) {
            reports.remove(key);
            return Optional.empty();
        }
        return Optional.of(entry.report());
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
