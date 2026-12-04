package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.feeds.CachedSource;
import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.reflect.RecordComponent;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The Concepts pages (Plan D, Task 8). Their facts come from the code: the addresses on the privacy page from the
 * CLI's defaults and from every address literal in the main sources, the body OSV receives from a real run, and the
 * data sources of the how-it-works page from a real report. A new data source fails here until the pages name it.
 */
class DocsConceptPagesTest {

    private static final String HOW_IT_WORKS = "concepts/how-it-works";
    private static final String ACT = "concepts/eu-cyber-resilience-act";
    private static final String PRIVACY = "concepts/privacy";

    /** Regulation (EU) 2024/2847 on EUR-Lex, by its European Legislation Identifier. */
    private static final String EUR_LEX = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj";

    /** The title of the privacy page's block that shows the body OSV receives. */
    private static final String OSV_BODY_TITLE = "POST https://api.osv.dev/v1/querybatch";

    /** How the privacy page names the User-Agent header; the code puts the version in place of the placeholder. */
    private static final String USER_AGENT = "witnyx/<version> (+https://witnyx.dev)";

    /** The Java sources of the two modules. Surefire runs the CLI tests in witnyx-cli. */
    private static final List<Path> MAIN_SOURCES = List.of(Path.of("..", "witnyx-core", "src", "main", "java"),
            Path.of("src", "main", "java"));

    /** An address written in the code, the way every default address is written. */
    private static final Pattern ADDRESS = Pattern.compile("URI\\.create\\(\\s*\"(https?://[^\"]+)\"");

    private static final Pattern DATE = Pattern.compile("\\b\\d{1,2} (?:January|February|March|April|May|June|July"
            + "|August|September|October|November|December) \\d{4}\\b");
    private static final Pattern PERIOD = Pattern.compile(
            "(?i)\\b(?:\\d+|one|two|three|four|five|six|seven|ten)[ -](?:hours?|days?|weeks?|months?|years?)\\b");
    private static final Pattern LINK = Pattern.compile("\\]\\(https://[^)\\s]+\\)");

    /** A line of a page, outside fenced blocks, with its 1-based number. */
    record Line(int number, String text) {
    }

    @ParameterizedTest
    @CsvSource({
            "concepts/how-it-works, How a check works",
            "concepts/eu-cyber-resilience-act, EU Cyber Resilience Act basics",
            "concepts/privacy, Privacy"})
    void eachConceptPageHasItsTitle(String slug, String title) {
        assertThat(DocsSite.title(DocsSite.page(slug))).isEqualTo(title);
    }

    @ParameterizedTest
    @CsvSource({
            "concepts/how-it-works, data-sources",
            "concepts/how-it-works, complete-and-incomplete-checks",
            "concepts/eu-cyber-resilience-act, key-dates"})
    void eachFixedAnchorIsASectionOfItsPage(String slug, String anchor) {
        assertThat(DocsSite.headings(DocsSite.page(slug), 2).stream().map(DocsSite::anchor)).contains(anchor);
    }

    @Test
    void theActPageLinksTheRegulationOnEurLex() {
        assertThat(DocsSite.read(DocsSite.page(ACT))).contains("](" + EUR_LEX);
    }

    @Test
    void theActPageSaysItIsNotLegalAdvice() {
        assertThat(DocsSite.read(DocsSite.page(ACT))).containsIgnoringCase("not legal advice");
    }

    @Test
    void theSourceRuleFindsADateOrPeriodWithoutALink() {
        List<Line> lines = List.of(
                new Line(1, "It applies from 11 December 2027."),
                new Line(2, "It applies from 11 December 2027 ([Article 71](https://eur-lex.europa.eu/x))."),
                new Line(3, "An early warning within 24 hours."),
                new Line(4, "The same 24-hour and 72-hour steps."),
                new Line(5, "At least five years."),
                new Line(6, "Article 14 and Annex VII."),
                new Line(7, "A link to [a page](/config) is not a source: 10 years."));

        assertThat(unsourced(lines)).extracting(Line::number).containsExactly(1, 3, 4, 5, 7);
    }

    @Test
    void everyDateAndPeriodOnTheActPageHasALinkedSource() {
        Path page = DocsSite.page(ACT);
        List<Line> lines = linesOutsideFences(page);

        assertThat(lines.stream().filter(line -> DATE.matcher(line.text()).find()).count())
                .as("lines with a date").isGreaterThanOrEqualTo(5);
        assertThat(unsourced(lines)).as("lines of %s with a date or a period but no https link (writing rules: "
                + "every number and date about the Act has a linked source)", page).isEmpty();
    }

    @Test
    void theScanOfTheCodeFindsEveryDefaultAddress() {
        assertThat(addressesInTheCode()).isNotEmpty().containsAll(defaultAddresses());
    }

    @Test
    void thePrivacyPageNamesEveryAddressTheCliContacts() {
        Set<URI> addresses = new LinkedHashSet<>(defaultAddresses());
        addresses.addAll(addressesInTheCode());
        String text = DocsSite.read(DocsSite.page(PRIVACY));

        assertThat(addresses.stream().map(URI::toString).filter(address -> !text.contains(address)).toList())
                .as("addresses the CLI contacts that concepts/privacy.md does not name").isEmpty();
    }

    @Test
    void thePrivacyPageSaysUploadsGoOnlyToTheServerYouName() {
        String text = DocsSite.read(DocsSite.page(PRIVACY));

        assertThat(text).contains("`--api-url`", "`WITNYX_API_URL`", "no default server")
                .doesNotContain("app.witnyx.dev", "unless you run `witnyx upload`", "hosted");
    }

    @Test
    void thePrivacyPageNamesEveryFileOfTheCache() {
        String text = DocsSite.read(DocsSite.page(PRIVACY));

        assertThat(CachedSource.ALL.stream().map(CachedSource::cacheKey).filter(key -> !text.contains("`" + key + "`"))
                .toList()).as("cache files that concepts/privacy.md does not name").isEmpty();
    }

    @Test
    void aCheckSendsWhatThePrivacyPageShows(@TempDir Path dir) {
        try (CliHarness cli = new CliHarness(dir)) {
            Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

            CliHarness.Run run = cli.run(cli.checkArgs("check", sbom.toString()));

            assertThat(run.exitCode()).as(run.err()).isEqualTo(1);
            List<StubHttpServer.Recorded> requests = cli.server().requests();
            assertThat(requests).extracting(r -> r.method() + " " + r.path()).containsExactlyInAnyOrder(
                    "POST /v1/querybatch", "GET /v1/vulns/GHSA-jfh8-c2jp-5v3q", "GET /kev.json", "GET /euvd.json",
                    "GET /eol.json");
            String body = requests.stream().filter(r -> r.path().equals("/v1/querybatch")).findFirst().orElseThrow()
                    .body();
            assertThat(String.join("\n", osvBodyBlock().lines())).isEqualTo(body);
            assertThat(requests).allSatisfy(r -> assertThat(header(r.headers(), "User-Agent"))
                    .containsExactly(USER_AGENT.replace("<version>", WitnyxVersion.get())));
            assertThat(DocsSite.read(DocsSite.page(PRIVACY))).contains("`User-Agent: " + USER_AGENT + "`");
        }
    }

    @Test
    void anOfflineCheckSendsNothing(@TempDir Path dir) {
        try (CliHarness cli = new CliHarness(dir)) {
            Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");

            CliHarness.Run run = cli.run(cli.checkArgs("check", sbom.toString(), "--offline"));

            assertThat(run.exitCode()).as(run.err()).isZero();
            assertThat(cli.server().requests()).isEmpty();
        }
    }

    @Test
    void cacheUpdateDownloadsTheThreeListsOnly(@TempDir Path dir) {
        try (CliHarness cli = new CliHarness(dir)) {
            CliHarness.Run run = cli.run(cli.cacheArgs("cache", "update"));

            assertThat(run.exitCode()).as(run.err()).isZero();
            assertThat(cli.server().requests()).extracting(r -> r.method() + " " + r.path() + " " + r.body())
                    .containsExactlyInAnyOrder("GET /kev.json ", "GET /euvd.json ", "GET /eol.json ");
        }
    }

    @Test
    void theDataSourcesTableHasEverySourceOfAReportAndWhetherItIsRequired(@TempDir Path dir) throws IOException {
        JsonNode sources;
        try (CliHarness cli = new CliHarness(dir)) {
            Path sbom = TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
            // Offline, so every source is in the report without a request, the security.txt URL included.
            CliHarness.Run run = cli.run(cli.checkArgs("check", sbom.toString(), "--offline", "--agent",
                    "--security-txt-url", "https://example.com/.well-known/security.txt"));
            assertThat(run.exitCode()).as(run.err()).isZero();
            sources = new ObjectMapper().readTree(run.out()).path("dataSources");
        }
        List<String> section = section(DocsSite.page(HOW_IT_WORKS), "Data sources");

        assertThat(sources).hasSizeGreaterThanOrEqualTo(5);
        for (JsonNode source : sources) {
            String name = "`" + source.path("name").asText() + "`";
            List<String> rows = section.stream().filter(line -> line.startsWith("|") && line.contains(name)).toList();
            assertThat(rows).as("rows of the data sources table that name %s", name).hasSize(1);
            String[] cells = rows.getFirst().split("\\|");
            assertThat(cells[cells.length - 1].strip()).as("the Required cell of %s", name)
                    .isEqualTo(source.path("required").asBoolean() ? "yes" : "no");
        }
    }

    /** The lines that name a date or a period but have no https link. */
    private static List<Line> unsourced(List<Line> lines) {
        return lines.stream()
                .filter(line -> DATE.matcher(line.text()).find() || PERIOD.matcher(line.text()).find())
                .filter(line -> !LINK.matcher(line.text()).find())
                .toList();
    }

    private static List<Line> linesOutsideFences(Path page) {
        Set<Integer> inside = new LinkedHashSet<>();
        for (DocsSite.Fence fence : DocsSite.fences(page)) {
            for (int n = fence.line(); n <= fence.line() + fence.lines().size() + 1; n++) {
                inside.add(n);
            }
        }
        String[] lines = DocsSite.read(page).split("\n", -1);
        List<Line> outside = new ArrayList<>();
        for (int i = 0; i < lines.length; i++) {
            if (!inside.contains(i + 1)) {
                outside.add(new Line(i + 1, lines[i]));
            }
        }
        return outside;
    }

    /** The lines of the {@code ## heading} section, up to the next {@code ## } heading. */
    private static List<String> section(Path page, String heading) {
        List<String> section = new ArrayList<>();
        boolean in = false;
        for (Line line : linesOutsideFences(page)) {
            if (line.text().startsWith("## ")) {
                in = line.text().equals("## " + heading);
            } else if (in) {
                section.add(line.text());
            }
        }
        assertThat(section).as("the section '%s' of %s", heading, page).isNotEmpty();
        return section;
    }

    /** The {@code json} block of the privacy page titled {@link #OSV_BODY_TITLE}. */
    private static DocsSite.Fence osvBodyBlock() {
        List<DocsSite.Fence> blocks = DocsSite.fences(DocsSite.page(PRIVACY)).stream()
                .filter(f -> f.language().equals("json") && OSV_BODY_TITLE.equals(f.attributes().get("title")))
                .toList();
        assertThat(blocks).as("json blocks titled \"%s\" on the privacy page", OSV_BODY_TITLE).hasSize(1);
        return blocks.getFirst();
    }

    private static List<String> header(Map<String, List<String>> headers, String name) {
        return headers.entrySet().stream().filter(e -> e.getKey().equalsIgnoreCase(name))
                .flatMap(e -> e.getValue().stream()).toList();
    }

    /** The address of each data source of {@link FeedUrls#defaults()}. */
    private static List<URI> defaultAddresses() {
        FeedUrls defaults = FeedUrls.defaults();
        List<URI> addresses = new ArrayList<>();
        for (RecordComponent component : FeedUrls.class.getRecordComponents()) {
            try {
                addresses.add((URI) component.getAccessor().invoke(defaults));
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(e);
            }
        }
        return addresses;
    }

    /** Every http or https address that the main sources of both modules create a URI from. */
    private static Set<URI> addressesInTheCode() {
        Set<URI> addresses = new LinkedHashSet<>();
        for (Path root : MAIN_SOURCES) {
            assertThat(root).isDirectory();
            try (Stream<Path> files = Files.walk(root)) {
                for (Path file : files.filter(p -> p.toString().endsWith(".java")).sorted().toList()) {
                    Matcher m = ADDRESS.matcher(Files.readString(file));
                    while (m.find()) {
                        addresses.add(URI.create(m.group(1)));
                    }
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        return addresses;
    }
}
