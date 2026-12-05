package com.witnyx.core.report;

import com.witnyx.core.checks.disclosure.DisclosureResult;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.testing.SampleReports;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

class MarkdownReportWriterTest {

    private static final Pattern CODE_SPAN = Pattern.compile("(`+)(?!`)(.*?)(?<!`)\\1(?!`)");
    private static final Pattern UNESCAPED_PIPE = Pattern.compile("(?<!\\\\)\\|");

    private final MarkdownReportWriter writer = new MarkdownReportWriter();

    /** {@code base} with {@code count} exploited findings whose component names are {@code nameLength} long. */
    private static Report withExploited(int count, int nameLength) {
        Report base = SampleReports.failing();
        Finding template = base.findings().getFirst();
        List<Finding> findings = new ArrayList<>();
        for (int i = 1; i <= count; i++) {
            String name = "n".repeat(nameLength) + i;
            findings.add(new Finding(String.format("CVE-2099-%04d", i), FindingKind.EXPLOITED, Severity.CRITICAL,
                    FindingStatus.ACTIVE, new ComponentRef("pkg:maven/example/" + name + "@1.0", "example:" + name, "1.0"),
                    template.details(), template.fix(), template.docsUrl()));
        }
        return SampleReports.withFindings(base, findings);
    }

    private static Report copy(Report base, Summary summary, List<Finding> findings, List<String> nextActions) {
        return new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(), base.sbom(),
                base.result(), summary, base.quality(), base.disclosure(), findings, base.dataSources(), nextActions,
                base.regulatoryNote(), base.agentNotes());
    }

    @Test
    void startsWithTheMarkerTitleAndHeadline() {
        assertThat(writer.write(SampleReports.failing())).startsWith(String.join("\n",
                "<!-- witnyx:release-security-check -->",
                "## Witnyx release security check — `my-app 2.4.1`",
                "❌ **1 actively exploited vulnerability** — build failed",
                "",
                "| Check | Result |",
                "|---|---|",
                ""));
    }

    @Test
    void writesEveryKindOfHeadline() {
        assertThat(writer.write(SampleReports.failedOnQuality(SampleReports.minimalQuality(), "quality:80")))
                .contains("\n❌ **Build failed:** `--fail-on quality:80`\n");
        assertThat(writer.write(SampleReports.withResult(SampleReports.failing(),
                new Result(Result.PASS, true, List.of("none"), List.of(), 0))))
                .contains("\n⚠️ **1 actively exploited vulnerability**\n");
        assertThat(writer.write(SampleReports.incompleteWithEnisaDown()))
                .contains("\n⚠️ **Incomplete:** 3 components not checked (`osv: HTTP 503 from api.osv.dev`)\n");
        assertThat(writer.write(SampleReports.assessed()))
                .contains("\n✅ **No actively exploited vulnerabilities, apart from 1 assessed as not affected**\n");
    }

    @Test
    void separatesSeveralHeadlineLinesWithBlankLines() {
        Report report = SampleReports.withResult(SampleReports.failing(),
                new Result(Result.FAIL, false, List.of("eol"), List.of("eol"), 1));

        assertThat(writer.write(report)).contains("\n❌ **Build failed:** `--fail-on eol`\n\n"
                + "⚠️ **1 actively exploited vulnerability**\n\n"
                + "⚠️ **Incomplete:** 1 component not checked\n\n| Check | Result |\n");
    }

    @Test
    void saysNotCheckedForChecksThatDidNotRun() {
        Report base = SampleReports.passing();
        Report report = copy(base, new Summary(null, null, null, 0, 0), base.findings(), base.nextActions());

        assertThat(writer.write(report))
                .contains("| Actively exploited | not checked |\n")
                .contains("| End of life | not checked |\n")
                .contains("| SBOM quality | not checked |\n")
                .contains("| Disclosure | not checked |\n")
                .contains("| Other known vulnerabilities | not checked |\n");
    }

    @Test
    void neverShowsAZeroAsAnAllClearOnAnIncompleteRun() {
        Report report = SampleReports.withResult(SampleReports.passing(),
                new Result(Result.INCOMPLETE, false, List.of("exploited"), List.of(), 0));

        assertThat(writer.write(report))
                .contains("| Actively exploited | 0 (incomplete) |\n")
                .contains("| Other known vulnerabilities | 0 (incomplete) |\n")
                .doesNotContain("✅");
    }

    @Test
    void countsOtherKnownVulnerabilitiesBySeverity() {
        assertThat(writer.write(SampleReports.withVulnerabilities()))
                .contains("| Other known vulnerabilities | 1 critical · 2 high · 3 medium · 1 unknown |\n");
    }

    @Test
    void summarisesSbomQualityWithTheLegalFootnote() {
        assertThat(writer.write(SampleReports.withQuality(SampleReports.minimalQuality())))
                .contains("| SBOM quality | EU legal minimum ✅ · Completeness 21% "
                        + "(missing: Component creator, Filename, Dependencies) |\n")
                .contains("|\n\n" + QualityResult.LEGAL_NOTE + "\n");
        assertThat(writer.write(SampleReports.withQuality(SampleReports.failingQuality())))
                .contains("| SBOM quality | EU legal minimum ❌ · Completeness 50% |\n");
        assertThat(writer.write(SampleReports.passing())).doesNotContain(QualityResult.LEGAL_NOTE);
    }

    @Test
    void summarisesDisclosure() {
        assertThat(writer.write(SampleReports.withDisclosureGaps()))
                .contains("| Disclosure | SECURITY.md ⚠️ missing · security.txt ⚠️ expires `2026-12-01` |\n");
        assertThat(writer.write(SampleReports.withDisclosureFound()))
                .contains("| Disclosure | SECURITY.md ✅ · security.txt ✅ |\n");
        assertThat(writer.write(SampleReports.withHostileDisclosure()))
                .contains("| Disclosure | SECURITY.md ⚠️ no contact · security.txt ⚠️ could not be fetched |\n");
    }

    @Test
    void aSecurityMdUrlThatWasNotFetchedIsNotChecked() {
        Report base = SampleReports.withDisclosureFound();
        Report report = new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(), base.product(),
                base.sbom(), base.result(), base.summary(), base.quality(),
                new DisclosureResult("unreadable", "https://raw.githubusercontent.com/witnyx/.github/HEAD/SECURITY.md",
                        "valid", ".well-known/security.txt", "2027-05-20T00:00:00Z"),
                base.findings(), base.dataSources(), base.nextActions(), base.regulatoryNote(), base.agentNotes());

        assertThat(writer.write(report)).contains("| Disclosure | SECURITY.md not checked · security.txt ✅ |\n");
    }

    @Test
    void groupsEndOfLifePerProductAndCycle() {
        // Groups appear in first-seen order, and the findings are in ReportFindings.ORDER: Spring Boot first.
        assertThat(writer.write(SampleReports.withGroupedEndOfLife()))
                .contains("| End of life | 6 components past end of life |\n")
                .contains("\n### End of life\n"
                        + "- `Spring Boot 3.1` reached end of life on `2024-05-18` → upgrade to `3.5.7` "
                        + "(`org.springframework.boot:spring-boot 3.1.12`)\n"
                        + "- `Spring Framework 6.0` reached end of life on `2024-06-30` → upgrade to `7.0.10` "
                        + "(`org.springframework:spring-aop 6.0.23`, `org.springframework:spring-beans 6.0.23`, "
                        + "`org.springframework:spring-context 6.0.23` and 2 more)\n");
    }

    @Test
    void namesTheManifestFilesInTheUpgradeHint() {
        Report base = SampleReports.failing();
        Finding f = base.findings().getFirst();
        Finding withFiles = new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(), f.details(),
                new Fix("upgrade", "2.15.0", List.of("pom.xml", "core/pom.xml")), f.docsUrl());

        assertThat(writer.write(SampleReports.withFindings(base, List.of(withFiles))))
                .contains("→ upgrade to `2.15.0` in `pom.xml`, `core/pom.xml` (on CISA's exploited list");

        // A grouped end-of-life line names the files of every component in the group, at most five (ruling 8).
        Report grouped = SampleReports.withGroupedEndOfLife();
        List<Finding> inModules = new ArrayList<>();
        for (Finding eol : grouped.findings()) {
            String module = eol.component().name().substring(eol.component().name().indexOf(':') + 1);
            inModules.add(new Finding(eol.id(), eol.kind(), eol.severity(), eol.status(), eol.component(),
                    eol.details(), new Fix("upgrade", eol.fix().to(), List.of(module + "/pom.xml")), eol.docsUrl()));
        }
        assertThat(writer.write(SampleReports.withFindings(grouped, inModules)))
                .contains("- `Spring Framework 6.0` reached end of life on `2024-06-30` → upgrade to `7.0.10` in "
                        + "`spring-aop/pom.xml`, `spring-beans/pom.xml`, `spring-context/pom.xml`, "
                        + "`spring-core/pom.xml`, `spring-web/pom.xml` (`org.springframework:spring-aop 6.0.23`, ");
    }

    @Test
    void listsAssessmentsAndNotes() {
        assertThat(writer.write(SampleReports.assessed()))
                .contains("| Assessed as not affected | 1 · 1 pending human review |\n")
                .contains("\n### Assessed as not affected\n"
                        + "- `CVE-2021-44228` in `org.apache.logging.log4j:log4j-core 2.14.1`: "
                        + "`vulnerable_code_not_in_execute_path` (approved by `Jane Doe <jane@example.com>` on "
                        + "`2026-11-01`; expires `2027-05-01`)\n"
                        + "- `CVE-2020-8203` in `lodash 4.17.20`: `component_not_present` (pending human review; "
                        + "proposed by `claude-code (agent)`; needs approvedBy from a person)\n");
        assertThat(writer.write(SampleReports.staleKev())).contains("\n### Notes\n"
                + "- `cisa-kev`: `download failed (HTTP 503 from www.cisa.gov); using the cached copy`\n");
    }

    @Test
    void carriesTheRegulatoryNoteOnlyWithAnExploitedFinding() {
        assertThat(writer.write(SampleReports.failing())).contains("\n> " + RegulatoryNote.TEXT + "\n");
        assertThat(writer.write(SampleReports.passing())).doesNotContain(RegulatoryNote.TEXT);
        assertThat(writer.write(SampleReports.assessed())).doesNotContain(RegulatoryNote.TEXT);
    }

    @Test
    void capsEveryListAtTenItems() {
        String md = writer.write(withExploited(12, 1));

        assertThat(md).contains("| Actively exploited | 12 (`CVE-2099-0001` in `example:n1 1.0` → fixed in `2.15.0`; "
                + "`CVE-2099-0002` in `example:n2 1.0` → fixed in `2.15.0`; "
                + "`CVE-2099-0003` in `example:n3 1.0` → fixed in `2.15.0`; …and 9 more) |\n");
        assertThat(md.lines().filter(line -> line.startsWith("- `CVE-2099-"))).hasSize(10);
        assertThat(md).contains("\n- `CVE-2099-0010` in `example:n10 1.0`").contains("\n- …and 2 more\n")
                .doesNotContain("- `CVE-2099-0011`");
    }

    @Test
    void staysBelowGitHubsCommentLimit() {
        // Each span shows at most 1,000 characters (Plan 4A ruling 12), so only many spans can reach the limit: ten
        // findings that each name ten manifest files.
        Report base = withExploited(10, 1);
        List<String> files = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            files.add("module" + i + "/" + "m".repeat(2_000) + "/pom.xml");
        }
        List<Finding> findings = base.findings().stream()
                .map(f -> new Finding(f.id(), f.kind(), f.severity(), f.status(), f.component(), f.details(),
                        new Fix(Fix.UPGRADE, f.fix().to(), files), f.docsUrl()))
                .toList();

        String md = writer.write(SampleReports.withFindings(base, findings));

        assertThat(md.length()).isLessThanOrEqualTo(MarkdownReportWriter.MAX_LENGTH);
        assertThat(md).startsWith(MarkdownReportWriter.MARKER + "\n## Witnyx release security check")
                .contains("\n" + MarkdownReportWriter.TRUNCATED + "\n")
                .endsWith(MarkdownReportWriter.WHY + "\n");
        assertThat(writer.write(SampleReports.failing())).doesNotContain(MarkdownReportWriter.TRUNCATED);
    }

    @Test
    void oneHugeValueNoLongerPushesTheTitleAndHeadlineOut() {
        Report base = SampleReports.failing();
        Report huge = new Report(base.schema(), base.tool(), base.checkedAt(), base.caller(),
                new ProductInfo("x".repeat(100_000), "2.4.1"), base.sbom(), base.result(), base.summary(),
                base.quality(), base.disclosure(), base.findings(), base.dataSources(), base.nextActions(),
                base.regulatoryNote(), base.agentNotes());

        String md = writer.write(huge);

        assertThat(md).startsWith(String.join("\n",
                MarkdownReportWriter.MARKER,
                "## Witnyx release security check — `" + "x".repeat(1000) + "` (shortened)",
                "❌ **1 actively exploited vulnerability** — build failed",
                ""));
        assertThat(md).doesNotContain(MarkdownReportWriter.TRUNCATED);
    }

    @Test
    void outsideTextCannotBreakTheTable() {
        Report base = SampleReports.failing();
        Finding f = base.findings().getFirst();
        Finding piped = new Finding("CVE|1", f.kind(), f.severity(), f.status(),
                new ComponentRef("pkg:maven/a/b@1", "a|b", "1|2"), f.details(), new Fix("upgrade", "3|4", List.of()),
                f.docsUrl());

        String md = writer.write(SampleReports.withFindings(base, List.of(piped)));

        assertThat(md).contains("| Actively exploited | 1 (`CVE\\|1` in `a\\|b 1\\|2` → fixed in `3\\|4`) |\n");
        assertThat(md.lines().filter(line -> line.startsWith("|")).toList())
                .allSatisfy(line -> assertThat(UNESCAPED_PIPE.matcher(line).results().count()).isEqualTo(3));
        // Outside a table a "|" needs no escape (Plan 3B ruling 11).
        assertThat(md).contains("\n- `CVE|1` in `a|b 1|2` → upgrade to `3|4` (");
    }

    @Test
    void outsideTextCannotInjectHtmlOrMentions() {
        Report base = SampleReports.failing();
        Finding f = base.findings().getFirst();
        Finding html = new Finding(f.id(), f.kind(), f.severity(), f.status(),
                new ComponentRef("pkg:maven/a/b@1", "<img src=x onerror=alert(1)> @octocat", "1.0"), f.details(),
                f.fix(), f.docsUrl());
        Report withHtml = copy(base, base.summary(), List.of(html), List.of("Upgrade <b>x</b> and ping @octocat"));

        for (Report report : List.of(SampleReports.hostile(), SampleReports.hostileAssessment(),
                SampleReports.withHostileDisclosure(), withHtml)) {
            String md = writer.write(report);
            String outsideCode = CODE_SPAN.matcher(md.replace(MarkdownReportWriter.MARKER, "")).replaceAll("");

            assertThat(md).doesNotContainPattern("[\\p{Cc}&&[^\\n]]")
                    .doesNotContain(String.valueOf((char) 0x202E));
            assertThat(outsideCode).doesNotContain("<").doesNotContain("@");
        }
    }

    @Test
    void givesTheSupportPeriodAndHowManyComponentsWereCompared() {
        assertThat(writer.write(SampleReports.withSupportPeriodNoneFound())).contains("\n### End of life\n\n"
                + "**Support period until `2031-12`.** Compared 2 of 3 components. The other 1 could "
                + "not be compared.\n");
        assertThat(writer.write(SampleReports.withSupportPeriodNotCompared()))
                .contains("\n**Support period until `2031-12`.** Not compared: no end-of-life data.\n");
        assertThat(writer.write(SampleReports.withEndedSupportPeriod()))
                .contains("| End of life | 1 component past end of life |")
                .contains("\n**Support period until `2025-06`.** Compared 1 of 3 components: 1 ends before the "
                        + "support period ends. The other 2 could not be compared. The declared end of "
                        + "the support period, `2025-06`, has passed.\n");
    }

    @Test
    void saysNothingAboutASupportPeriodWhenNoneIsDeclared() {
        for (Report report : SampleReports.all().values()) {
            if (report.supportPeriod() == null) {
                assertThat(writer.write(report)).doesNotContain("support period").doesNotContain("Support period");
            }
        }
    }

    @Test
    void usesTheTextReportsWording() {
        // Plan 3B ruling 10: one wording for both writers.
        assertThat(writer.write(SampleReports.passing()))
                .contains("Checked 2026-11-14 09:12 UTC · 3 components (1 not checked: no package ID or version)");
        assertThat(writer.write(SampleReports.withEndOfLife()))
                .contains("| End of life | 1 component past end of life · ");
        // The pending CVE-2020-8203 is counted in the next row, not here.
        assertThat(writer.write(SampleReports.assessed()))
                .contains("| Other known vulnerabilities | 0 |\n"
                        + "| Assessed as not affected | 1 · 1 pending human review |\n");
        assertThat(writer.write(SampleReports.withActiveAndPendingVulnerability()))
                .contains("| Other known vulnerabilities | 1 high |\n");
    }

    @Test
    void namesAKnownMaliciousPackageInTheHeadlineAndTable() {
        String md = writer.write(SampleReports.malicious());

        assertThat(md).contains("❌ **1 known malicious package** — build failed");
        assertThat(md).contains("| Known malicious packages | 1 (`MAL-2025-20690` in `flatmap-stream 0.1.1`) |");
        assertThat(md).contains("`Remove flatmap-stream 0.1.1, a known malicious package (MAL-2025-20690), and check "
                + "the machines that installed it`");
    }

    @Test
    void leavesOutTheMaliciousRowWhenThereIsNone() {
        assertThat(writer.write(SampleReports.failing()))
                .doesNotContain("Known malicious packages");
    }

    // Spec §6, matching rules: components without a purl are counted as "not checked" and named in the report.
    @Test
    void namesTheComponentsThatWereNotChecked() {
        assertThat(writer.write(SampleReports.failing()))
                .contains("3 components (1 not checked: no package ID or version)\n\nNot checked: `nested-lib 1.0.0`\n");
    }

    @Test
    void namesTenComponentsThatWereNotCheckedAndCountsTheRest() {
        List<ComponentRef> components = IntStream.rangeClosed(1, 12)
                .mapToObj(i -> new ComponentRef(null, "lib-" + i, null))
                .toList();

        assertThat(writer.write(SampleReports.passingWithout(components)))
                .contains("Not checked: `lib-1`, `lib-2`, `lib-3`, `lib-4`, `lib-5`, `lib-6`, `lib-7`, `lib-8`, `lib-9`, "
                        + "`lib-10` and 2 more\n");
    }

    @Test
    void namesNoComponentWhenARequiredSourceFailed() {
        assertThat(writer.write(SampleReports.incomplete())).doesNotContain("Not checked:");
    }

    @Test
    void aComponentNameCannotStartANewLineOrCloseItsCode() {
        String markdown = writer.write(SampleReports.passingWithout(
                List.of(new ComponentRef(null, "evil`\n# Forged heading", null))));

        assertThat(markdown).contains("Not checked: ").doesNotContain("\n# Forged heading");
    }
}
