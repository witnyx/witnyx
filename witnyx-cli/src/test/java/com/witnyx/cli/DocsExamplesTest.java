package com.witnyx.cli;

import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/**
 * The runnable examples of the docs site (Plan D, "Runnable examples"; ruling 6). The unit tests build their blocks in
 * memory, as if at line 7 of a page; the last test runs every runnable example of the site's pages.
 */
class DocsExamplesTest {

    private static final Path PAGE = DocsSite.CONTENT.resolve("guides").resolve("example.mdx");
    /** How a problem names the block: the page from the repository root, and the line of the opening fence. */
    private static final String AT = "docs/site/src/content/docs/guides/example.mdx:7: ";
    private static final String MINIMAL = "cyclonedx-1.6-minimal.json";
    /** The release of the minimal SBOM's product before it, for diff. */
    private static final String PREVIOUS = "cyclonedx-1.6-previous.json";
    private static final String TITLE = "Witnyx release security check — my-app 2.4.1";

    private static DocsSite.Fence fence(Map<String, String> attributes, Set<String> flags, String... lines) {
        return new DocsSite.Fence(PAGE, 7, "console", attributes, flags, List.of(lines));
    }

    /** A block that shows the whole output. */
    private static DocsSite.Fence example(Map<String, String> attributes, String... lines) {
        return fence(attributes, Set.of("run"), lines);
    }

    /** A block that shows some lines of the output. */
    private static DocsSite.Fence excerpt(Map<String, String> attributes, String... lines) {
        return fence(attributes, Set.of("run", "excerpt"), lines);
    }

    @Test
    void aFailingCheckShowsItsReportAsAnExcerpt(@TempDir Path run) {
        DocsSite.Fence fence = excerpt(Map.of("exit", "1", "sbom", MINIMAL),
                "$ witnyx check bom.json",
                TITLE,
                "[FAIL] 1 actively exploited vulnerability — build failed",
                "Checked 2026-11-14T09:12:03Z · 3 components (1 not checked: no package ID or version)");

        assertThat(DocsExampleRunner.run(fence, run)).isEmpty();
        assertThat(run.resolve("bom.json")).hasContent(TestResources.text("/sboms/" + MINIMAL));
    }

    /** With osv="none", OSV knows no vulnerability, so the same SBOM passes. */
    @Test
    void withOsvNoneTheSameCheckPasses(@TempDir Path run) {
        DocsSite.Fence fence = excerpt(Map.of("exit", "0", "sbom", MINIMAL, "osv", "none"),
                "$ witnyx check bom.json",
                TITLE,
                "[PASS] No actively exploited vulnerabilities found");

        assertThat(DocsExampleRunner.run(fence, run)).isEmpty();
    }

    /**
     * OSV's client refuses an answer without one result per package it asked about, and the check is then
     * incomplete. The stub's answer fits the SBOM, so a check of one package or of three is complete: --strict
     * exits 0, not 2.
     */
    @ParameterizedTest
    @ValueSource(strings = {"cyclonedx-eol.json", "bsi-complete-1.6.json"})
    void osvAnswersForEveryPackageOfTheSbom(String sbom, @TempDir Path run) {
        DocsSite.Fence fence = excerpt(Map.of("exit", "0", "sbom", sbom, "osv", "none"),
                "$ witnyx check bom.json --strict");

        assertThat(DocsExampleRunner.run(fence, run)).isEmpty();
    }

    /**
     * By default OSV knows Log4Shell in log4j-core, at any version, and nothing in any other package. The minimal SBOM
     * and the SPDX one, whose first package is lodash, show one exploited vulnerability, in log4j-core; the
     * end-of-life SBOM, whose one package is spring-core, shows none.
     */
    @Test
    void byDefaultOsvKnowsLog4ShellInLog4jCoreOnly(@TempDir Path dir) throws IOException {
        String failed = "[FAIL] 1 actively exploited vulnerability — build failed";
        String log4Shell = "  CVE-2021-44228  org.apache.logging.log4j:log4j-core 2.14.1 -> upgrade to 2.15.0 (on "
                + "CISA's exploited list since 2021-12-10; used in ransomware; also listed by ENISA as "
                + "EUVD-2021-34768)";
        List<DocsSite.Fence> fences = List.of(
                excerpt(Map.of("exit", "1", "sbom", MINIMAL), "$ witnyx check bom.json", failed, log4Shell),
                excerpt(Map.of("exit", "1", "sbom", "spdx-2.3-github.json"), "$ witnyx check bom.json",
                        failed, log4Shell),
                excerpt(Map.of("exit", "0", "sbom", "cyclonedx-eol.json"), "$ witnyx check bom.json",
                        "[PASS] No actively exploited vulnerabilities found", "[WARN] 1 component past end of life"));

        List<String> problems = new ArrayList<>();
        for (int i = 0; i < fences.size(); i++) {
            problems.addAll(DocsExampleRunner.run(fences.get(i), Files.createDirectory(dir.resolve("run-" + i))));
        }

        assertThat(problems).withFailMessage(() -> String.join("\n\n", problems)).isEmpty();
    }

    /**
     * The end-of-life stub serves the sample with every date after the day it was taken (its generated_at, a fixed
     * "today" here) moved to 2099-12-31. Dates up to that day stay; generated_at itself is not a date value.
     */
    @Test
    void theEndOfLifeStubMovesTheSamplesLaterDatesTo2099() {
        String json = "{\"generated_at\":\"2026-11-13T00:09:58+00:00\",\"releases\":["
                + "{\"eolFrom\":\"2027-07-31\",\"eoesFrom\":\"2028-07-31\"},"
                + "{\"eolFrom\":\"2026-06-30\",\"eoesFrom\":\"2032-06-30\"},"
                + "{\"eolFrom\":\"2026-11-13\",\"eoesFrom\":null}]}";

        assertThat(DocsExampleRunner.eolSample(json, LocalDate.of(2026, 11, 13))).isEqualTo(
                "{\"generated_at\":\"2026-11-13T00:09:58+00:00\",\"releases\":["
                        + "{\"eolFrom\":\"2099-12-31\",\"eoesFrom\":\"2099-12-31\"},"
                        + "{\"eolFrom\":\"2026-06-30\",\"eoesFrom\":\"2099-12-31\"},"
                        + "{\"eolFrom\":\"2026-11-13\",\"eoesFrom\":null}]}");

        assertThat(DocsExampleRunner.EOL_SAMPLE_DATE).isEqualTo(LocalDate.of(2026, 11, 13));
        String sample = DocsExampleRunner.eolSample(TestResources.text("/eol/products-full-sample.json"),
                DocsExampleRunner.EOL_SAMPLE_DATE);
        assertThat(sample).contains("\"2024-06-30\"", "\"2026-06-30\"", "\"2026-10-22\"")
                .doesNotContain("\"2027-01-31\"", "\"2027-07-31\"", "\"2028-07-31\"", "\"2032-06-30\"");
        assertThat(sample.split("\"2099-12-31\"", -1)).hasSize(5);
    }

    /**
     * In the sample, Example Framework 3 ends on 2027-01-31, within 90 days of this plan, and Spring Framework 7.0,
     * the upgrade for 6.0, on 2027-07-31. Against the sample as it is, a check would first say that 3 ends soon, then
     * that it ended, and from 2027-07-31 that 6.0 has no supported release to move to. With the stub, the output is
     * the same on every day.
     */
    @Test
    void anExampleDoesNotChangeWhenTheSamplesDatesCome(@TempDir Path dir) throws IOException {
        Path soon = Files.createDirectory(dir.resolve("soon"));
        Files.writeString(soon.resolve("bom.json"), "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"metadata\":"
                + "{\"component\":{\"type\":\"application\",\"name\":\"example-app\",\"version\":\"1.0.0\"}},"
                + "\"components\":[{\"type\":\"library\",\"name\":\"example-core\",\"version\":\"3.0.0\","
                + "\"purl\":\"pkg:maven/com.example/example-core@3.0.0\"}]}");
        DocsSite.Fence endsSoon = excerpt(Map.of("exit", "0", "osv", "none"), "$ witnyx check bom.json",
                "  Example Framework 3 reaches end of life on 2027-01-31 (com.example:example-core 3.0.0)");
        DocsSite.Fence upgrade = excerpt(Map.of("exit", "0", "sbom", "cyclonedx-eol.json"),
                "$ witnyx check bom.json", "[WARN] 1 component past end of life",
                "  Spring Framework 6.0 reached end of life on 2024-06-30 -> upgrade to 7.0.10 "
                        + "(org.springframework:spring-core 6.0.23)");

        assertThat(DocsExampleRunner.run(endsSoon, soon)).singleElement().asString()
                .contains("is not in the actual standard output")
                .contains("[PASS] No actively exploited vulnerabilities found\n\nSBOM quality")
                .doesNotContain("[INFO]");
        assertThat(DocsExampleRunner.run(upgrade, Files.createDirectory(dir.resolve("upgrade")))).isEmpty();
    }

    /** Without excerpt the block shows the whole output; init writes into the run folder, not the working folder. */
    @Test
    void anExactExampleShowsTheWholeOutput(@TempDir Path run) {
        DocsSite.Fence fence = example(Map.of("exit", "0"),
                "$ witnyx init",
                "created .witnyx.yml",
                "created SECURITY.md",
                "created .github/workflows/release-security-check.yml",
                "next: Add a security contact (email address or URL) to SECURITY.md");

        assertThat(DocsExampleRunner.run(fence, run)).isEmpty();
        assertThat(run.resolve(".witnyx.yml")).isRegularFile();
        assertThat(Path.of(".witnyx.yml")).doesNotExist();
    }

    /** stream="err" compares standard error. The run folder shows as ".", here at the end of a sentence. */
    @Test
    void anErrorExampleShowsStandardError(@TempDir Path run) {
        DocsSite.Fence fence = example(Map.of("exit", "2", "stream", "err"),
                "$ witnyx check",
                "error WX-SBOM-NOT-FOUND: No SBOM found in .. Looked for bom.json, bom.xml, *.cdx.json, *.cdx.xml, "
                        + "*.spdx.json, target/bom.json, build/reports/bom.json.",
                "hint: Pass the SBOM's path, or - to read it from standard input. Generate one after building, for "
                        + "example: syft dir:. -o cyclonedx-json@1.6=bom.json");

        assertThat(DocsExampleRunner.run(fence, run)).isEmpty();
    }

    /**
     * Each command runs with the options a reader never sees: cache update gets the stub feeds and the cache, version
     * the cache, schema and any --help nothing. A command that may not run, such as mcp, runs with --help.
     */
    @Test
    void eachCommandRunsWithTheOptionsTheRunnerAppends(@TempDir Path dir) throws IOException {
        List<DocsSite.Fence> fences = List.of(
                excerpt(Map.of("exit", "0"), "$ witnyx cache update",
                        "Cache folder: cache",
                        "cisa-kev: updated, 2 vulnerabilities"),
                excerpt(Map.of("exit", "0"), "$ witnyx version",
                        "Cache folder: cache",
                        "cisa-kev: not cached"),
                excerpt(Map.of("exit", "0"), "$ witnyx schema report",
                        "  \"$id\": \"https://witnyx.dev/schemas/report/v1.json\","),
                excerpt(Map.of("exit", "0"), "$ witnyx schema --help",
                        "Usage: witnyx schema [-hV] [--format=FORMAT] [NAME]"),
                excerpt(Map.of("exit", "0"), "$ witnyx mcp --help",
                        "Usage: witnyx mcp [-hV] [--cache-dir=DIR] [--format=FORMAT] [--repo-dir=DIR]"));

        List<String> problems = new ArrayList<>();
        for (int i = 0; i < fences.size(); i++) {
            problems.addAll(DocsExampleRunner.run(fences.get(i), Files.createDirectory(dir.resolve("run-" + i))));
        }

        assertThat(problems).isEmpty();
    }

    /** A path in the shown command is taken from the run folder, as for a reader who runs the command there. */
    @Test
    void aPathInTheCommandIsTakenFromTheRunFolder(@TempDir Path run) {
        DocsSite.Fence fence = excerpt(Map.of("exit", "1", "sbom", MINIMAL),
                "$ witnyx check bom.json --output json=report.json", TITLE);

        assertThat(DocsExampleRunner.run(fence, run)).isEmpty();
        assertThat(run.resolve("report.json")).isRegularFile();
        assertThat(Path.of("report.json")).doesNotExist();
    }

    /** diff gets the old SBOM as old-bom.json, and every file it names, after --old too, from the run folder. */
    @Test
    void diffComparesTheOldSbomWithTheSbomInTheRunFolder(@TempDir Path run) throws IOException {
        DocsSite.Fence shortForm = excerpt(Map.of("exit", "0", "sbom", MINIMAL, "old-sbom", PREVIOUS),
                "$ witnyx diff old-bom.json bom.json --output markdown=diff.md",
                "Witnyx diff — my-app 2.4.0 → 2.4.1",
                "Old: old-bom.json (CycloneDX 1.6, 3 components)");
        DocsSite.Fence longForm = excerpt(Map.of("exit", "0", "sbom", MINIMAL, "old-sbom", MINIMAL),
                "$ witnyx diff --old old-bom.json --new bom.json", "Components: no changes");

        assertThat(DocsExampleRunner.run(shortForm, run)).isEmpty();
        assertThat(run.resolve("old-bom.json")).hasContent(TestResources.text("/sboms/" + PREVIOUS));
        assertThat(run.resolve("diff.md")).isRegularFile();
        assertThat(Path.of("diff.md")).doesNotExist();
        assertThat(DocsExampleRunner.run(longForm, Files.createDirectory(run.resolve("long")))).isEmpty();
    }

    @Test
    void aWrongExitCodeShowsBothStreams(@TempDir Path run) {
        DocsSite.Fence fence = excerpt(Map.of("exit", "0", "sbom", MINIMAL), "$ witnyx check bom.json", TITLE);

        assertThat(DocsExampleRunner.run(fence, run)).singleElement().asString()
                .startsWith(AT + "$ witnyx check bom.json\nexpected exit code 0, got 1\n")
                .contains("--- standard output (normalised)\n" + TITLE + "\n")
                .contains("Checked <instant> · 3 components")
                .contains("--- standard error (normalised)\n");
    }

    @Test
    void aWrongLineShowsTheShownAndTheActualOutput(@TempDir Path run) {
        DocsSite.Fence fence = example(Map.of("exit", "0"),
                "$ witnyx init",
                "created .witnyx.yml",
                "created SECURITY.txt",
                "created .github/workflows/release-security-check.yml");

        assertThat(DocsExampleRunner.run(fence, run)).singleElement().asString()
                .startsWith(AT + "$ witnyx init\n")
                .contains("the shown output is not the actual standard output; first difference at line 10: shown "
                        + "\"created SECURITY.txt\", actual \"created SECURITY.md\"")
                .contains("--- shown (normalised)\ncreated .witnyx.yml\ncreated SECURITY.txt\n")
                .contains("--- actual standard output (normalised)\ncreated .witnyx.yml\ncreated SECURITY.md\n");
    }

    @Test
    void aMissingLastLineIsADifferenceToo(@TempDir Path run) {
        DocsSite.Fence fence = example(Map.of("exit", "0"),
                "$ witnyx init",
                "created .witnyx.yml",
                "created SECURITY.md",
                "created .github/workflows/release-security-check.yml");

        assertThat(DocsExampleRunner.run(fence, run)).singleElement().asString().contains("first difference at line "
                + "12: shown nothing, actual \"next: Add a security contact (email address or URL) to SECURITY.md\"");
    }

    /** An excerpt's lines are whole lines of the output, in the output's order. */
    @Test
    void anExcerptKeepsWholeLinesInOrder(@TempDir Path dir) throws IOException {
        DocsSite.Fence reversed = excerpt(Map.of("exit", "0"),
                "$ witnyx init", "created SECURITY.md", "created .witnyx.yml");
        DocsSite.Fence partial = excerpt(Map.of("exit", "0"), "$ witnyx init", "created SECURITY");

        assertThat(DocsExampleRunner.run(reversed, Files.createDirectory(dir.resolve("reversed")))).singleElement()
                .asString().startsWith(AT + "$ witnyx init\nline 10: \"created .witnyx.yml\" is not in "
                        + "the actual standard output after the lines shown before it\n--- actual standard output "
                        + "(normalised)\ncreated .witnyx.yml\n");
        assertThat(DocsExampleRunner.run(partial, Files.createDirectory(dir.resolve("partial")))).singleElement()
                .asString().contains("line 9: \"created SECURITY\" is not in the actual standard output");
    }

    /**
     * Both sides lose Windows line ends, trailing spaces and empty last lines; UTC instants become "<instant>"; a date
     * after the end-of-life sample's day becomes "<future date>", so a page may show the sample's own date where the
     * stub has 2099-12-31; a path in the run folder loses the folder, and the folder alone becomes ".", by its path or
     * its real path.
     */
    @Test
    void normalisationReplacesInstantsTheRunFolderAndLineEnds(@TempDir Path dir) throws IOException {
        Path real = Files.createDirectory(dir.resolve("real"));
        Path run = Files.createSymbolicLink(dir.resolve("run"), real);
        String text = "Checked 2026-11-14T09:12:03Z and 2026-11-18T11:42:50.212020Z  \r\n"
                + "using " + run + "/bom.json\r\n"
                + "found " + run.toRealPath() + "/target/bom.json\n"
                + "No SBOM found in " + run + ".\n"
                + "until 2032-06-30 or 2099-12-31; 2026-11-13 and 2026-11-12 09:12:03Z stay   \n\n\n";

        assertThat(DocsExampleRunner.normalise(text, run)).isEqualTo("Checked <instant> and <instant>\n"
                + "using bom.json\nfound target/bom.json\nNo SBOM found in ..\n"
                + "until <future date> or <future date>; 2026-11-13 and 2026-11-12 09:12:03Z stay");
        assertThat(DocsExampleRunner.normalise(dir.toRealPath() + "/a\n" + dir + "/b\n", dir)).isEqualTo("a\nb");
    }

    @Test
    void aBlockIsAnExampleWhenItIsMarkedAsOne() {
        assertThat(DocsExampleRunner.isExample(example(Map.of("exit", "0"), "$ witnyx version"))).isTrue();
        assertThat(DocsExampleRunner.isExample(fence(Map.of("exit", "0"), Set.of(), "$ witnyx version")))
                .isTrue();
        assertThat(DocsExampleRunner.isExample(new DocsSite.Fence(PAGE, 7, "run", Map.of(), Set.of(), List.of())))
                .isTrue();
        assertThat(DocsExampleRunner.isExample(fence(Map.of(), Set.of(), "$ witnyx version"))).isFalse();
        assertThat(DocsExampleRunner.isExample(new DocsSite.Fence(PAGE, 7, "js", Map.of("title", "astro.config.mjs"),
                Set.of(), List.of()))).isFalse();
    }

    @Test
    void aWellFormedExampleHasNoProblems() {
        assertThat(DocsExampleRunner.problems(excerpt(Map.of("exit", "1", "sbom", MINIMAL, "osv", "none",
                "stream", "out"), "$ witnyx check bom.json --fail-on \"exploited,eol\"", TITLE))).isEmpty();
    }

    static Stream<Arguments> markupErrors() {
        Map<String, String> exit0 = Map.of("exit", "0");
        return Stream.of(
                arguments("no exit", example(Map.of(), "$ witnyx version"),
                        "the attribute exit=\"N\" is missing: the expected exit code"),
                arguments("exit not a number", example(Map.of("exit", "one"), "$ witnyx version"),
                        "exit=\"one\" is not an exit code"),
                arguments("unknown attribute", example(Map.of("exit", "0", "title", "Version"),
                        "$ witnyx version"),
                        "unknown attribute 'title'; a runnable example takes exit, sbom, old-sbom, osv and stream"),
                arguments("unknown flag", fence(exit0, Set.of("run", "wrap"), "$ witnyx version"),
                        "unknown flag 'wrap'; a runnable example takes run and excerpt"),
                arguments("not console", new DocsSite.Fence(PAGE, 7, "bash", exit0, Set.of("run"),
                        List.of("$ witnyx version")), "the language of a runnable example is console, not 'bash'"),
                arguments("no run flag", fence(exit0, Set.of("excerpt"), "$ witnyx version"),
                        "the flag run is missing"),
                arguments("no command", example(exit0, "witnyx version"),
                        "the first line is not the command; it starts with \"$ witnyx \""),
                arguments("two commands", example(exit0, "$ witnyx version", "$ witnyx schema"),
                        "a runnable example runs one command, but line 9 starts with \"$ \" too"),
                arguments("a pipe", example(exit0, "$ witnyx schema report | head -3"),
                        "the command uses shell syntax ('|'); a runnable example runs one witnyx command with no "
                                + "pipe, redirection, variable, glob or comment"),
                arguments("a redirection", example(exit0, "$ witnyx schema report > report.json"),
                        "the command uses shell syntax ('>'); a runnable example runs one witnyx command with no "
                                + "pipe, redirection, variable, glob or comment"),
                arguments("a variable", example(exit0, "$ witnyx check --product-name \"$NAME\""),
                        "the command uses shell syntax ('$'); a runnable example runs one witnyx command with no "
                                + "pipe, redirection, variable, glob or comment"),
                arguments("a comment", example(exit0, "$ witnyx version # the cache ages"),
                        "the command uses shell syntax ('#'); a runnable example runs one witnyx command with no "
                                + "pipe, redirection, variable, glob or comment"),
                arguments("check gets --cache-dir", example(exit0, "$ witnyx check bom.json --cache-dir cache"),
                        "the runner appends --cache-dir to check, so the shown command must not give it"),
                arguments("check gets --osv-url", example(exit0, "$ witnyx check --osv-url=http://127.0.0.1:1"),
                        "the runner appends --osv-url to check, so the shown command must not give it"),
                arguments("cache update gets --kev-url", example(exit0,
                        "$ witnyx cache update --kev-url http://127.0.0.1:1/kev.json"),
                        "the runner appends --kev-url to cache update, so the shown command must not give it"),
                arguments("init gets --repo-dir", example(exit0, "$ witnyx init --repo-dir=."),
                        "the runner appends --repo-dir to init, so the shown command must not give it"),
                arguments("version gets --cache-dir", example(exit0, "$ witnyx version --cache-dir cache"),
                        "the runner appends --cache-dir to version, so the shown command must not give it"),
                arguments("mcp may not run", example(exit0, "$ witnyx mcp --repo-dir ."),
                        "'witnyx mcp --repo-dir .' may not run; runnable examples run check, diff, cache update, "
                                + "init, version and schema, and any command with --help"),
                arguments("upload may not run", example(exit0,
                        "$ witnyx upload --sbom \"bom.json\" --env \"production\""),
                        "'witnyx upload --sbom \"bom.json\" --env \"production\"' may not run; runnable examples "
                                + "run check, diff, cache update, init, version and schema, and any command with "
                                + "--help"),
                arguments("--version may not run", example(exit0, "$ witnyx --version"),
                        "'witnyx --version' may not run; runnable examples run check, diff, cache update, init, "
                                + "version and schema, and any command with --help"),
                arguments("security.txt from the network", example(exit0,
                        "$ witnyx check --security-txt-url https://example.com/.well-known/security.txt"),
                        "--security-txt-url fetches from the network, so a runnable example must not give it"),
                arguments("unknown SBOM", example(Map.of("exit", "0", "sbom", "no-such.json"), "$ witnyx check"),
                        "sbom=\"no-such.json\" is not a file under /sboms/ in the core test resources"),
                arguments("SBOM with a folder", example(Map.of("exit", "0", "sbom", "../golden/text/failing.txt"),
                        "$ witnyx check"),
                        "sbom=\"../golden/text/failing.txt\" is not a file under /sboms/ in the core test resources"),
                arguments("unknown old SBOM", example(Map.of("exit", "0", "old-sbom", "no-such.json"),
                        "$ witnyx diff old-bom.json bom.json"),
                        "old-sbom=\"no-such.json\" is not a file under /sboms/ in the core test resources"),
                arguments("diff out of the run folder", example(exit0,
                        "$ witnyx diff --old ../old.json --new bom.json"),
                        "the path '../old.json' must be relative and stay in the run folder"),
                arguments("osv other than none", example(Map.of("exit", "0", "osv", "all"), "$ witnyx check"),
                        "osv=\"all\" is not allowed; the only value is \"none\""),
                arguments("stream other than out or err", example(Map.of("exit", "0", "stream", "both"),
                        "$ witnyx check"),
                        "stream=\"both\" is not allowed; it is \"out\" (the default) or \"err\""),
                arguments("absolute path", example(exit0, "$ witnyx check /tmp/bom.json"),
                        "the path '/tmp/bom.json' must be relative and stay in the run folder"),
                arguments("path out of the run folder", example(exit0,
                        "$ witnyx check bom.json --output json=../report.json"),
                        "the path '../report.json' must be relative and stay in the run folder"),
                arguments("absolute config", example(exit0, "$ witnyx check --config=/etc/witnyx.yml"),
                        "the path '/etc/witnyx.yml' must be relative and stay in the run folder"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("markupErrors")
    void aMarkupErrorNamesThePageAndLineAndNothingRuns(String name, DocsSite.Fence fence, String problem,
                                                       @TempDir Path run) {
        assertThat(DocsExampleRunner.problems(fence)).contains(AT + problem);
        assertThat(DocsExampleRunner.run(fence, run)).contains(AT + problem);
        assertThat(run).isEmptyDirectory();
    }

    /** The plan's syntax, read from a page: the attribute values lose their quotes. */
    @Test
    void aBlockOnAPageRunsAsWritten(@TempDir Path dir) throws IOException {
        Path page = dir.resolve("first-check.mdx");
        Files.writeString(page, "---\ntitle: Your first check\n---\n\n```console run exit=\"1\" sbom=\"" + MINIMAL
                + "\" excerpt\n$ witnyx check bom.json\n" + TITLE + "\n```\n");

        DocsSite.Fence fence = DocsSite.fences(page).getFirst();

        assertThat(DocsExampleRunner.isExample(fence)).isTrue();
        assertThat(DocsExampleRunner.run(fence, Files.createDirectory(dir.resolve("run")))).isEmpty();
    }

    @Test
    void everyRunnableExampleOnTheSitePasses(@TempDir Path dir) throws IOException {
        List<String> problems = new ArrayList<>();
        int examples = 0;
        for (Path page : DocsSite.pages()) {
            for (DocsSite.Fence fence : DocsSite.fences(page)) {
                if (DocsExampleRunner.isExample(fence)) {
                    examples++;
                    Path run = Files.createDirectory(dir.resolve("run-" + examples));
                    problems.addAll(DocsExampleRunner.run(fence, run));
                }
            }
        }

        assertThat(problems).withFailMessage(() -> String.join("\n\n", problems)).isEmpty();
    }
}
