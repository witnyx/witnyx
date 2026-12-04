package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.cli.mcp.McpContext;
import com.witnyx.cli.mcp.ReportCache;
import com.witnyx.core.agent.AgentNotes;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.policy.WitnyxConfig;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The guides (Plan D, Task 9). The six pages exist with their titles, in the sidebar's order. Every YAML block on
 * them is a whole .witnyx.yml that ConfigLoader loads. The agents guide quotes the agent notes and names the
 * detection variables in the order CallerDetector reads them. The MCP guide names every tool the server registers.
 * The guides show real output in runnable examples, which DocsExamplesTest runs.
 */
class DocsGuidePagesTest {

    /** A guide: its slug, its title, and the least number of runnable examples it shows. */
    private record Guide(String slug, String title, int examples) {
    }

    /** The guides in sidebar order. */
    private static final List<Guide> GUIDES = List.of(
            new Guide("guides/configure", "Configure .witnyx.yml", 2),
            new Guide("guides/fail-on", "Choose when the build fails", 3),
            new Guide("guides/not-affected", "Mark a finding \"not affected\"", 0),
            new Guide("guides/vex", "Export and import VEX", 0),
            new Guide("guides/compare-releases", "Compare two releases", 0),
            new Guide("guides/offline", "Work offline", 3),
            new Guide("guides/agents", "Use from an AI agent", 3),
            new Guide("guides/mcp", "Connect the MCP server", 1));

    private static final Path SIDEBAR = DocsSite.ROOT.resolve("src").resolve("sidebar").resolve("guides.mjs");
    private static final Pattern SLUG = Pattern.compile("slug: '([^']+)'");
    /** The section of the agents guide that lists how agent mode is detected. */
    private static final String DETECTION = "How agent mode is detected";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static Path page(String slug) {
        return DocsSite.page(slug);
    }

    /** The fenced blocks of every guide whose language is yaml. */
    private static List<DocsSite.Fence> yamlBlocks(String slug) {
        return DocsSite.fences(page(slug)).stream().filter(fence -> fence.language().equals("yaml")).toList();
    }

    /** The block as a whole .witnyx.yml, read by ConfigLoader; messages name the page and line. */
    private static WitnyxConfig load(DocsSite.Fence fence) {
        return new ConfigLoader().parse(String.join("\n", fence.lines()) + "\n",
                DocsCommandsTest.fromRoot(fence.file()) + ":" + fence.line());
    }

    /** The text between the "## " heading {@code heading} and the next "## " heading. */
    private static String section(String text, String heading) {
        int start = text.indexOf("\n## " + heading + "\n");
        assertThat(start).as("a section '## " + heading + "'").isNotNegative();
        int end = text.indexOf("\n## ", start + 1);
        return end < 0 ? text.substring(start) : text.substring(start, end);
    }

    @Test
    void everyGuideExistsWithItsTitle() {
        for (Guide guide : GUIDES) {
            assertThat(DocsSite.title(page(guide.slug()))).as(guide.slug()).isEqualTo(guide.title());
        }
    }

    @Test
    void theSidebarListsTheGuidesInOrder() {
        List<String> slugs = SLUG.matcher(DocsSite.read(SIDEBAR)).results().map(m -> m.group(1)).toList();

        assertThat(slugs).containsExactlyElementsOf(GUIDES.stream().map(Guide::slug).toList());
    }

    @Test
    void everyYamlBlockOfAGuideIsAConfigFileThatLoads() {
        List<String> problems = new ArrayList<>();
        int blocks = 0;
        for (Guide guide : GUIDES) {
            for (DocsSite.Fence fence : yamlBlocks(guide.slug())) {
                blocks++;
                try {
                    load(fence);
                } catch (WitnyxException e) {
                    problems.add(e.getMessage());
                }
            }
        }

        assertThat(problems).isEmpty();
        assertThat(blocks).isGreaterThanOrEqualTo(3);
    }

    @Test
    void theNotAffectedGuideShowsAnApprovedAndAPendingEntryAndTheAgentsTool() {
        List<NotAffectedEntry> entries = yamlBlocks("guides/not-affected").stream()
                .flatMap(fence -> load(fence).notAffected().stream())
                .toList();

        assertThat(entries).anyMatch(NotAffectedEntry::approved);
        assertThat(entries).anyMatch(entry -> !entry.approved() && entry.assessedBy() != null);
        assertThat(DocsSite.read(page("guides/not-affected"))).contains("`propose_not_affected`");
    }

    @Test
    void theAgentsGuideQuotesEveryAgentNote() {
        String text = DocsSite.read(page("guides/agents"));

        for (String note : AgentNotes.STANDARD) {
            assertThat(text).as("guides/agents quotes: " + note).contains(note);
        }
    }

    /**
     * CallerDetector's order: the flag, WITNYX_AGENT, AGENT, AI_AGENT, then the variables of the bundled
     * agents.json in file order, then the CI variables that make the caller CI instead of a person. A variable added
     * to agents.json fails this test until the guide lists it.
     */
    @Test
    void theAgentsGuideNamesTheDetectionVariablesInTheOrderTheyAreRead() throws IOException {
        List<String> order = new ArrayList<>(
                List.of("--agent", "--no-agent", "WITNYX_AGENT", "AGENT", "AI_AGENT"));
        JsonNode agents = MAPPER.readTree(TestResources.text("/com/witnyx/core/agent/agents.json"));
        for (JsonNode agent : agents.path("agents")) {
            order.add(agent.path("variable").asText());
        }
        order.addAll(List.of("GITHUB_ACTIONS", "CI"));
        String detection = section(DocsSite.read(page("guides/agents")), DETECTION);

        int last = -1;
        for (String name : order) {
            int at = detection.indexOf("`" + name + "`");
            assertThat(at).as("`" + name + "` after the names before it in '" + DETECTION + "'").isGreaterThan(last);
            last = at;
        }
        assertThat(agents.path("agents").size()).isGreaterThanOrEqualTo(4);
    }

    /** The repository is private until launch: the guides name the skill and AGENTS.md, but link to no repository. */
    @Test
    void theAgentsGuideNamesTheSkillAndAgentsMdWithoutARepositoryUrl() {
        assertThat(DocsSite.read(page("guides/agents"))).contains("skills/witnyx-release-check", "`AGENTS.md`");
        for (Guide guide : GUIDES) {
            assertThat(DocsSite.read(page(guide.slug()))).as(guide.slug()).doesNotContain("github.com/witnyx");
        }
    }

    /** The names come from the server itself: tools/list of a server with the real tools. */
    @Test
    void theMcpGuideNamesEveryToolTheServerRegisters(@TempDir Path dir) throws IOException {
        List<String> tools = new ArrayList<>();
        try (McpTestClient client = McpTestClient.start(new McpContext(dir.toRealPath(), dir.resolve("cache"),
                Duration.ofSeconds(30), FeedUrls.defaults(), Clock.systemUTC(), new ReportCache()))) {
            client.initialize("docs-test");
            for (JsonNode tool : client.listTools().path("tools")) {
                tools.add(tool.path("name").asText());
            }
        }
        String text = DocsSite.read(page("guides/mcp"));

        assertThat(tools).hasSizeGreaterThanOrEqualTo(4);
        for (String tool : tools) {
            assertThat(text).as("guides/mcp names the tool " + tool).contains("`" + tool + "`");
        }
    }

    @Test
    void theMcpGuideSetsUpEachClient() {
        assertThat(DocsSite.headings(page("guides/mcp"), 3)).contains("Claude Code", "Cursor", "VS Code");
    }

    /** DocsExamplesTest runs every runnable example of the site; this keeps the guides showing real output. */
    @Test
    void theGuidesShowRunnableExamples() {
        for (Guide guide : GUIDES) {
            long examples = DocsSite.fences(page(guide.slug())).stream().filter(DocsExampleRunner::isExample).count();
            assertThat(examples).as(guide.slug()).isGreaterThanOrEqualTo(guide.examples());
        }
    }

    /** The two helpers: a section ends at the next "## " heading, and the sidebar's slugs are found. */
    @Test
    void theHelpersReadASectionAndTheSidebarSlugs() {
        String text = "intro `CI`\n## " + DETECTION + "\n1. `AGENT`\n## Next\n`CI`\n";

        assertThat(section(text, DETECTION)).contains("`AGENT`").doesNotContain("`CI`", "Next");
        Matcher slug = SLUG.matcher("{ label: 'Work offline', slug: 'guides/offline' }");
        assertThat(slug.find()).isTrue();
        assertThat(slug.group(1)).isEqualTo("guides/offline");
    }
}
