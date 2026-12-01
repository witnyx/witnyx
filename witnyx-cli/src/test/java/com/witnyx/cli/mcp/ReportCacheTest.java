package com.witnyx.cli.mcp;

import com.witnyx.core.testing.SampleReports;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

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
        cache.put(sbom, repo, cache.generation(repo), SampleReports.failing());
        cache.put(sbom, repo, cache.generation(repo), SampleReports.passing());

        assertThat(cache.get(sbom, repo)).contains(SampleReports.passing());
        assertThat(cache.get(sbom, dir)).isEmpty();
        assertThat(cache.get(repo.resolve("other.json"), repo)).isEmpty();
    }

    @Test
    void theSamePathWrittenAnotherWayIsTheSameKey() {
        ReportCache cache = new ReportCache();
        Path repo = dir.resolve("repo");
        cache.put(repo.resolve("bom.json"), repo, cache.generation(repo.resolve(".")), SampleReports.failing());

        assertThat(cache.get(repo.resolve("./target/../bom.json"), repo.resolve(".")))
                .contains(SampleReports.failing());
    }

    /** After propose_not_affected changes a folder's .witnyx.yml, no report checked against it is kept. */
    @Test
    void forgettingAFolderDropsEveryReportCheckedThereAndNoOther() {
        ReportCache cache = new ReportCache();
        Path repo = dir.resolve("repo");
        Path other = dir.resolve("other");
        cache.put(repo.resolve("bom.json"), repo, cache.generation(repo), SampleReports.failing());
        cache.put(repo.resolve("target/bom.json"), repo, cache.generation(repo), SampleReports.failing());
        cache.put(repo.resolve("bom.json"), other, cache.generation(other), SampleReports.passing());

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
        cache.put(sbom, repo, before, SampleReports.failing());
        cache.put(sbom, other, otherBefore, SampleReports.passing());

        assertThat(cache.get(sbom, repo)).isEmpty();
        assertThat(cache.get(sbom, other)).contains(SampleReports.passing());

        cache.put(sbom, repo, cache.generation(repo), SampleReports.passing());
        assertThat(cache.get(sbom, repo)).contains(SampleReports.passing());
    }
}
