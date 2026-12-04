package com.witnyx.cli.mcp;

import com.witnyx.core.testing.SampleReports;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileTime;

import static org.assertj.core.api.Assertions.assertThat;

/** One report per SBOM and repository folder, the last one kept (Plan 5 ruling 10). */
class ReportCacheTest {

    @TempDir
    Path dir;

    @Test
    void keepsTheLastReportPerSbomAndFolder() {
        ReportCache cache = new ReportCache();
        Path repo = dir.resolve("repo");
        Path sbom = repo.resolve("bom.json");

        assertThat(cache.get(sbom, repo)).isEmpty();
        cache.put(sbom, repo, cache.generation(repo), ReportCache.basis(sbom, repo), SampleReports.failing());
        cache.put(sbom, repo, cache.generation(repo), ReportCache.basis(sbom, repo), SampleReports.passing());

        assertThat(cache.get(sbom, repo)).contains(SampleReports.passing());
        assertThat(cache.get(sbom, dir)).isEmpty();
        assertThat(cache.get(repo.resolve("other.json"), repo)).isEmpty();
    }

    @Test
    void theSamePathWrittenAnotherWayIsTheSameKey() {
        ReportCache cache = new ReportCache();
        Path repo = dir.resolve("repo");
        cache.put(repo.resolve("bom.json"), repo, cache.generation(repo.resolve(".")),
                ReportCache.basis(repo.resolve("bom.json"), repo), SampleReports.failing());

        assertThat(cache.get(repo.resolve("./target/../bom.json"), repo.resolve(".")))
                .contains(SampleReports.failing());
    }

    /** After propose_not_affected changes a folder's .witnyx.yml, no report checked against it is kept. */
    @Test
    void forgettingAFolderDropsEveryReportCheckedThereAndNoOther() {
        ReportCache cache = new ReportCache();
        Path repo = dir.resolve("repo");
        Path other = dir.resolve("other");
        cache.put(repo.resolve("bom.json"), repo, cache.generation(repo),
                ReportCache.basis(repo.resolve("bom.json"), repo), SampleReports.failing());
        cache.put(repo.resolve("target/bom.json"), repo, cache.generation(repo),
                ReportCache.basis(repo.resolve("target/bom.json"), repo), SampleReports.failing());
        cache.put(repo.resolve("bom.json"), other, cache.generation(other),
                ReportCache.basis(repo.resolve("bom.json"), other), SampleReports.passing());

        cache.forgetRepository(repo.resolve("."));

        assertThat(cache.get(repo.resolve("bom.json"), repo)).isEmpty();
        assertThat(cache.get(repo.resolve("target/bom.json"), repo)).isEmpty();
        assertThat(cache.get(repo.resolve("bom.json"), other)).contains(SampleReports.passing());
    }

    /**
     * A check that began before the folder was forgotten read the old .witnyx.yml. When it ends afterwards, its
     * report is not kept; a check that began afterwards is. Another folder is not affected.
     */
    @Test
    void aReportFromACheckThatBeganBeforeTheFolderWasForgottenIsNotKept() {
        ReportCache cache = new ReportCache();
        Path repo = dir.resolve("repo");
        Path other = dir.resolve("other");
        Path sbom = repo.resolve("bom.json");
        long before = cache.generation(repo);
        long otherBefore = cache.generation(other);

        cache.forgetRepository(repo.resolve("."));
        cache.put(sbom, repo, before, ReportCache.basis(sbom, repo), SampleReports.failing());
        cache.put(sbom, other, otherBefore, ReportCache.basis(sbom, other), SampleReports.passing());

        assertThat(cache.get(sbom, repo)).isEmpty();
        assertThat(cache.get(sbom, other)).contains(SampleReports.passing());

        cache.put(sbom, repo, cache.generation(repo), ReportCache.basis(sbom, repo), SampleReports.passing());
        assertThat(cache.get(sbom, repo)).contains(SampleReports.passing());
    }

    /**
     * Audit 2026-12-02: a report is given back only while the SBOM and the folder's .witnyx.yml are as they were
     * when the check began; a changed, new or deleted file means the report may be stale.
     */
    @Test
    void aReportIsGivenBackOnlyWhileItsSbomAndConfigAreUnchanged() throws IOException {
        ReportCache cache = new ReportCache();
        Path repo = Files.createDirectories(dir.resolve("repo"));
        Path sbom = Files.writeString(repo.resolve("bom.json"), "{}");
        Path config = repo.resolve(".witnyx.yml");

        cache.put(sbom, repo, cache.generation(repo), ReportCache.basis(sbom, repo), SampleReports.failing());
        assertThat(cache.get(sbom, repo)).contains(SampleReports.failing());

        Files.writeString(sbom, "{ }");
        assertThat(cache.get(sbom, repo)).as("the SBOM changed").isEmpty();

        cache.put(sbom, repo, cache.generation(repo), ReportCache.basis(sbom, repo), SampleReports.failing());
        Files.writeString(config, "version: 1\n");
        assertThat(cache.get(sbom, repo)).as(".witnyx.yml appeared").isEmpty();

        cache.put(sbom, repo, cache.generation(repo), ReportCache.basis(sbom, repo), SampleReports.failing());
        Files.delete(config);
        assertThat(cache.get(sbom, repo)).as(".witnyx.yml was deleted").isEmpty();
    }

    /** A file swapped for another of the same size, as a rename does, is another file. */
    @Test
    void anSbomReplacedByAnotherFileOfTheSameSizeIsAChange() throws IOException {
        ReportCache cache = new ReportCache();
        Path repo = Files.createDirectories(dir.resolve("repo"));
        Path sbom = Files.writeString(repo.resolve("bom.json"), "{\"a\":1}");
        FileTime time = Files.getLastModifiedTime(sbom);
        cache.put(sbom, repo, cache.generation(repo), ReportCache.basis(sbom, repo), SampleReports.failing());

        Path other = Files.writeString(repo.resolve("other.json"), "{\"a\":2}");
        Files.setLastModifiedTime(other, time);
        Files.move(other, sbom, StandardCopyOption.REPLACE_EXISTING);

        assertThat(cache.get(sbom, repo)).isEmpty();
    }
}
