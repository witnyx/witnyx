package com.witnyx.cli;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The "Get started" pages and the home page (Plan D, Task 10). Every page exists with its title, and the sidebar lists
 * them in order. The install and CI pages name exactly the release assets that
 * release.yml builds, and verify SHA256SUMS. Every CI recipe runs a check that keeps its data cache and its
 * report; the GitHub recipe uploads SARIF with actions pinned to a commit. Your first check runs an example. The home
 * page shows the failing example report and links to Install and Your first check.
 */
class DocsGetStartedPagesTest {

    private static final Path RELEASE_WORKFLOW = Path.of("..", ".github", "workflows", "release.yml");
    private static final Path SIDEBAR = DocsSite.ROOT.resolve("src").resolve("sidebar").resolve("get-started.mjs");

    /** The pages of the group in sidebar order, each with its title. */
    private static final Map<String, String> PAGES = pages();

    private static final List<String> CI_PAGES = List.of("ci/github-actions", "ci/gitlab", "ci/jenkins", "ci/docker");

    /** The pages that download a release binary. The Docker recipe uses the image instead. */
    private static final List<String> DOWNLOADS = List.of("install", "ci/github-actions", "ci/gitlab", "ci/jenkins");

    /** One entry of the workflow's build matrix: "asset: witnyx-linux-x64". */
    private static final Pattern ASSET = Pattern.compile("(?m)^\\s+asset:\\s+(\\S+)\\s*$");

    /** A word that names a platform's binary; each must be one the release workflow builds. */
    private static final Pattern PLATFORM_ASSET =
            Pattern.compile("witnyx-(?:linux|macos|darwin|osx|windows|win)[A-Za-z0-9._-]*");

    /** The image a page runs. The words after it are the arguments of witnyx. */
    private static final String IMAGE = "ghcr.io/witnyx/witnyx:";

    /** A "uses:" line pinned to a full commit, with the version as a comment. */
    private static final Pattern PINNED =
            Pattern.compile("uses: [\\w.-]+/[\\w./-]+@[0-9a-f]{40} # v[0-9]+(\\.[0-9]+){1,2}$");

    /** The home page's import of the failing example, from src/content/docs/index.mdx. */
    private static final Pattern FAILING_IMPORT =
            Pattern.compile("(?m)^import (\\w+) from '\\.\\./\\.\\./generated/examples/text-failing\\.txt\\?raw';$");

    private static Map<String, String> pages() {
        Map<String, String> pages = new LinkedHashMap<>();
        pages.put("install", "Install");
        pages.put("first-check", "Your first check");
        pages.put("ci/github-actions", "GitHub Actions");
        pages.put("ci/gitlab", "GitLab CI");
        pages.put("ci/jenkins", "Jenkins");
        pages.put("ci/docker", "Docker");
        pages.put("build-from-source", "Build from source");
        return pages;
    }

    /** The asset names of the release workflow's build matrix, in its order. */
    static List<String> releaseAssets(String workflow) {
        List<String> assets = new ArrayList<>();
        Matcher m = ASSET.matcher(workflow);
        while (m.find()) {
            assets.add(m.group(1));
        }
        return assets;
    }

    /** Every word of the text that names a platform's binary. */
    static Set<String> platformAssets(String text) {
        Set<String> found = new TreeSet<>();
        Matcher m = PLATFORM_ASSET.matcher(text);
        while (m.find()) {
            found.add(m.group());
        }
        return found;
    }

    /**
     * The witnyx command of each line of the fenced blocks that runs the image: "witnyx" followed by the
     * words after the image. A line that ends with a backslash is joined to the next one first.
     */
    static List<String> imageCommands(List<DocsSite.Fence> fences) {
        List<String> commands = new ArrayList<>();
        for (DocsSite.Fence fence : fences) {
            String joined = String.join("\n", fence.lines()).replaceAll("\\s*\\\\\\n\\s*", " ");
            for (String line : joined.split("\n")) {
                int at = line.indexOf(IMAGE);
                if (at >= 0) {
                    String rest = line.substring(at + IMAGE.length()).strip();
                    int space = rest.indexOf(' ');
                    commands.add("witnyx" + (space < 0 ? "" : rest.substring(space)));
                }
            }
        }
        return commands;
    }

    /** The commands of a page's fenced blocks that start with "witnyx check". */
    private static List<String> checks(Path page) {
        List<String> checks = new ArrayList<>();
        for (DocsSite.Fence fence : DocsSite.fences(page)) {
            for (DocsCommandsTest.Command command : DocsCommandsTest.commands(fence)) {
                if (command.text().startsWith("witnyx check")) {
                    checks.add(command.text());
                }
            }
        }
        return checks;
    }

    /** The lines of the page outside its fenced blocks. */
    private static List<String> prose(Path page) {
        String[] lines = DocsSite.read(page).split("\n", -1);
        Set<Integer> fenced = new LinkedHashSet<>();
        for (DocsSite.Fence fence : DocsSite.fences(page)) {
            for (int i = fence.line(); i <= fence.line() + fence.lines().size() + 1; i++) {
                fenced.add(i);
            }
        }
        List<String> prose = new ArrayList<>();
        for (int i = 0; i < lines.length; i++) {
            if (!fenced.contains(i + 1)) {
                prose.add(lines[i]);
            }
        }
        return prose;
    }

    /** A check that keeps its public data between runs and writes its report to a file. */
    private static boolean keepsCacheAndReport(String command) {
        List<String> arguments = DocsCommandsTest.arguments(command);
        return arguments.contains("--cache-dir") && arguments.contains("--output");
    }

    @Test
    void theAssetNamesAreReadFromTheBuildMatrix() {
        String workflow = """
                jobs:
                  native:
                    strategy:
                      matrix:
                        include:
                          - runner: ubuntu-24.04
                            asset: witnyx-linux-x64
                          - runner: windows-2025
                            asset: witnyx-windows-x64.exe
                    env:
                      ASSET: ${{ matrix.asset }}
                """;

        assertThat(releaseAssets(workflow)).containsExactly("witnyx-linux-x64", "witnyx-windows-x64.exe");
        assertThat(platformAssets("`witnyx-macos-x64`, witnyx-cli-0.1.0.jar and `witnyx-linux-x64`"))
                .containsExactly("witnyx-linux-x64", "witnyx-macos-x64");
    }

    @Test
    void theImageCommandIsTheWordsAfterTheImage() {
        DocsSite.Fence fence = new DocsSite.Fence(Path.of("page.mdx"), 1, "sh", Map.of(), Set.of(), List.of(
                "docker pull " + IMAGE + "0.1.0",
                "docker run --rm \\", "  --volume \"$PWD:/work\" \\", "  " + IMAGE + "0.1.0 \\",
                "  check bom.json --cache-dir .witnyx-cache"));

        assertThat(imageCommands(List.of(fence)))
                .containsExactly("witnyx", "witnyx check bom.json --cache-dir .witnyx-cache");
    }

    @Test
    void everyPageExistsWithItsTitle() {
        PAGES.forEach((slug, title) -> assertThat(DocsSite.title(DocsSite.page(slug))).as(slug).isEqualTo(title));
    }

    @Test
    void theSidebarListsThePagesInOrderUnderTheirTitles() {
        String sidebar = DocsSite.read(SIDEBAR);
        Map<String, String> items = new LinkedHashMap<>();
        Matcher m = Pattern.compile("\\{ label: '([^']+)', slug: '([^']+)' \\}").matcher(sidebar);
        while (m.find()) {
            items.put(m.group(2), m.group(1));
        }

        assertThat(items).containsExactlyEntriesOf(PAGES);
        assertThat(sidebar).contains("label: 'Use in CI'");
    }

    @Test
    void noPageMarksAChannelAsComingAtLaunch() throws IOException {
        try (Stream<Path> files = Files.walk(DocsSite.ROOT.resolve("src").resolve("content").resolve("docs"))) {
            List<String> marked = files.filter(Files::isRegularFile)
                    .filter(file -> DocsSite.read(file).contains("AtLaunch"))
                    .map(Path::toString)
                    .toList();
            assertThat(marked).as("pages that still import or use AtLaunch").isEmpty();
        }
        assertThat(DocsSite.ROOT.resolve("src").resolve("components").resolve("AtLaunch.astro")).doesNotExist();
    }

    @Test
    void theInstallPageNamesExactlyTheReleaseAssets() {
        List<String> assets = releaseAssets(DocsSite.read(RELEASE_WORKFLOW));
        assertThat(assets).as("the assets of release.yml").hasSize(4);

        String install = DocsSite.read(DocsSite.page("install"));
        assertThat(install).contains(assets);
        assertThat(install).contains("witnyx-sbom.cdx.json", "SHA256SUMS");
        for (String slug : concat(List.of("install"), CI_PAGES)) {
            assertThat(platformAssets(DocsSite.read(DocsSite.page(slug)))).as(slug).isSubsetOf(assets);
        }
    }

    @Test
    void theInstallPageNamesTheWitnyxMavenRepositoryAndTheReleaseKey() {
        String install = DocsSite.read(DocsSite.page("install"));
        assertThat(install).contains("## Maven", "https://maven.witnyx.dev", "com.witnyx:witnyx-cli",
                "includeGroup(\"com.witnyx\")", "Maven Central",
                "curl -fLO https://maven.witnyx.dev/com/witnyx/witnyx-cli/0.6.0/witnyx-cli-0.6.0.jar",
                "gpg --verify witnyx-cli-0.6.0.jar.asc witnyx-cli-0.6.0.jar");
        assertThat(install).containsPattern("release key, `[0-9A-F]{40}`");
    }

    @Test
    void everyDownloadIsCheckedAgainstSha256Sums() {
        for (String slug : DOWNLOADS) {
            assertThat(DocsSite.read(DocsSite.page(slug))).as(slug)
                    .contains("SHA256SUMS", "sha256sum --check --ignore-missing SHA256SUMS");
        }
    }

    @Test
    void everyCiRecipeRunsACheckThatKeepsItsCacheAndItsReport() {
        for (String slug : List.of("ci/github-actions", "ci/gitlab", "ci/jenkins")) {
            assertThat(checks(DocsSite.page(slug))).as(slug)
                    .anyMatch(DocsGetStartedPagesTest::keepsCacheAndReport);
        }
        List<String> docker = imageCommands(DocsSite.fences(DocsSite.page("ci/docker")));
        assertThat(docker).anyMatch(DocsGetStartedPagesTest::keepsCacheAndReport);
    }

    @Test
    void everyCommandGivenToTheImageParses() {
        List<String> problems = new ArrayList<>();
        for (String slug : List.of("install", "ci/docker")) {
            for (String command : imageCommands(DocsSite.fences(DocsSite.page(slug)))) {
                String refusal = DocsCommandsTest.refusal(command);
                if (refusal != null) {
                    problems.add(slug + ": " + command + " -> " + refusal);
                }
            }
        }
        assertThat(imageCommands(DocsSite.fences(DocsSite.page("ci/docker")))).isNotEmpty();
        assertThat(problems).isEmpty();
    }

    @Test
    void theGitHubRecipeUploadsSarifWithActionsPinnedToACommit() {
        Path page = DocsSite.page("ci/github-actions");
        List<String> uses = new ArrayList<>();
        for (DocsSite.Fence fence : DocsSite.fences(page)) {
            for (String line : fence.lines()) {
                if (line.contains("uses:")) {
                    uses.add(line.strip());
                }
            }
        }

        assertThat(uses).isNotEmpty().allMatch(line -> PINNED.matcher(line).find());
        assertThat(uses).anyMatch(line -> line.contains("uses: github/codeql-action/upload-sarif@"));
        assertThat(checks(page)).anyMatch(command -> DocsCommandsTest.arguments(command).stream()
                .anyMatch(argument -> argument.startsWith("sarif=")));
    }

    @Test
    void yourFirstCheckRunsAnExampleOfCheck() {
        List<DocsSite.Fence> examples = DocsSite.fences(DocsSite.page("first-check")).stream()
                .filter(DocsExampleRunner::isExample)
                .toList();

        assertThat(examples).isNotEmpty();
        assertThat(examples).anyMatch(fence -> fence.lines().getFirst().startsWith("$ witnyx check"));
    }

    @Test
    void theInstallPageLinksToBuildFromSource() {
        assertThat(DocsSite.read(DocsSite.page("install"))).contains("](/build-from-source)");
    }

    @Test
    void theHomePageShowsTheFailingReportAndLinksToTheFirstSteps() {
        String home = DocsSite.read(DocsSite.page(""));
        Matcher m = FAILING_IMPORT.matcher(home);

        assertThat(m.find()).as("index.mdx imports examples/text-failing.txt").isTrue();
        assertThat(home).contains("<Code code={" + m.group(1) + "}");
        assertThat(home).contains("link: /install\n", "link: /first-check\n");
    }

    private static List<String> concat(List<String> first, List<String> second) {
        List<String> all = new ArrayList<>(first);
        all.addAll(second);
        return all;
    }
}
