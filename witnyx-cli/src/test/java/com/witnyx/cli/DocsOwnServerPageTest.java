package com.witnyx.cli;

import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The page "Your own server" at its old URL /cloud/ (plan M9a, Task 6). It links the server's self-host guide, shows
 * the demo command and an upload step for GitHub Actions and GitLab CI, and names no hosted service. The sidebar, the
 * home page and the links say the same.
 */
class DocsOwnServerPageTest {

    private static final String GUIDE = "https://github.com/witnyx/server/blob/main/docs/self-host.md";
    private static final Pattern VERSION = Pattern.compile("WITNYX_VERSION: \"([0-9.]+)\"");

    private static String page() {
        return DocsSite.read(DocsSite.page("cloud"));
    }

    private static List<DocsSite.Fence> yamlFences() {
        return DocsSite.fences(DocsSite.page("cloud")).stream().filter(f -> "yaml".equals(f.language())).toList();
    }

    private static boolean hasUploadCommand(DocsSite.Fence fence) {
        return DocsCommandsTest.commands(fence).stream().anyMatch(c -> c.text().startsWith("witnyx upload "));
    }

    @Test
    void thePageIsYourOwnServerAtItsOldUrl() {
        assertThat(DocsSite.title(DocsSite.page("cloud"))).isEqualTo("Your own server");
    }

    @Test
    void itLinksTheGuide() {
        assertThat(page()).contains(GUIDE);
    }

    @Test
    void itShowsTheDemoCommand() {
        assertThat(DocsSite.fences(DocsSite.page("cloud")))
                .anyMatch(f -> f.lines().stream().anyMatch(l -> l.strip().equals("docker compose -f compose.demo.yaml up")));
    }

    @Test
    void itShowsAnUploadStepForGitHubActions() {
        assertThat(yamlFences()).anyMatch(f -> {
            String text = String.join("\n", f.lines());
            return text.contains("WITNYX_API_URL: ${{ vars.WITNYX_API_URL }}")
                    && text.contains("WITNYX_API_KEY: ${{ secrets.WITNYX_API_KEY }}")
                    && hasUploadCommand(f);
        });
    }

    @Test
    void itShowsAnUploadJobForGitLabCi() {
        Matcher gitlab = VERSION.matcher(DocsSite.read(DocsSite.page("ci/gitlab")));
        assertThat(gitlab.find()).isTrue();
        assertThat(yamlFences()).anyMatch(f -> {
            Matcher own = VERSION.matcher(String.join("\n", f.lines()));
            return hasUploadCommand(f) && own.find() && own.group(1).equals(gitlab.group(1));
        });
    }

    @Test
    void itMakesNoClaimAndNamesNoHostedService() {
        String lower = page().toLowerCase(Locale.ROOT);
        for (String word : List.of("compliant", "guarantee", "app.witnyx.dev", "hosted", "in development")) {
            assertThat(lower).as(word).doesNotContain(word);
        }
        // Outside fences only: the GitLab job installs the ca-certificates package, and that is not a claim.
        String prose = String.join("\n", DocsSite.linesOutsideFences(page())).toLowerCase(Locale.ROOT);
        assertThat(prose).as("certif").doesNotContain("certif");
    }

    @Test
    void theSidebarTheHomePageAndTheLinksSayYourOwnServer() {
        assertThat(DocsSite.read(DocsSite.ROOT.resolve("src").resolve("sidebar").resolve("index.mjs")))
                .contains("label: 'Your own server'");
        assertThat(DocsSite.read(DocsSite.page(""))).contains("title=\"Your own server\"");
        for (Path page : DocsSite.pages()) {
            String text = DocsSite.read(page);
            assertThat(text).as(page.toString()).doesNotContain("Hosted service").doesNotContain("[Witnyx server](/cloud)");
        }
    }
}
