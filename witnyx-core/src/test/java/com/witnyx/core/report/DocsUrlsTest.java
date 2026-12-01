package com.witnyx.core.report;

import com.witnyx.core.checks.DisclosureCheck;
import com.witnyx.core.checks.EolCheck;
import com.witnyx.core.checks.ExploitedCheck;
import com.witnyx.core.checks.QualityCheck;
import com.witnyx.core.checks.VulnerabilityCheck;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** The docs host has one owner, DocsUrls (Plan D ruling 2): every docs link the CLI prints comes from it. */
class DocsUrlsTest {

    /** Maven runs the core tests from witnyx-core, so the CLI module is "..", as in SourceHygieneTest. */
    private static final Path CORE_MAIN = Path.of("src", "main");
    private static final Path CLI_MAIN = Path.of("..", "witnyx-cli", "src", "main");
    private static final Path INIT_TEMPLATE = CLI_MAIN.resolve(Path.of("resources", "com", "witnyx", "cli",
            "init", "witnyx.yml"));

    @Test
    void theSiteAndTheConfigPageHaveFixedAddresses() {
        assertThat(DocsUrls.BASE).isEqualTo("https://docs.witnyx.dev");
        assertThat(DocsUrls.CONFIG).isEqualTo("https://docs.witnyx.dev/config");
    }

    @ParameterizedTest
    @EnumSource(FindingKind.class)
    void eachKindOfFindingHasItsPageUnderFindings(FindingKind kind) {
        assertThat(DocsUrls.finding(kind)).isEqualTo("https://docs.witnyx.dev/findings/" + kind.id());
    }

    @Test
    void theFindingPagesAreTheFivePermanentUrls() {
        assertThat(Arrays.stream(FindingKind.values()).map(DocsUrls::finding)).containsExactly(
                "https://docs.witnyx.dev/findings/exploited",
                "https://docs.witnyx.dev/findings/eol",
                "https://docs.witnyx.dev/findings/quality",
                "https://docs.witnyx.dev/findings/disclosure",
                "https://docs.witnyx.dev/findings/vulnerability");
    }

    @Test
    void eachCheckTakesItsDocsUrlFromDocsUrls() {
        Map<FindingKind, String> checks = new EnumMap<>(Map.of(
                FindingKind.EXPLOITED, ExploitedCheck.DOCS_URL,
                FindingKind.EOL, EolCheck.DOCS_URL,
                FindingKind.QUALITY, QualityCheck.DOCS_URL,
                FindingKind.DISCLOSURE, DisclosureCheck.DOCS_URL,
                FindingKind.VULNERABILITY, VulnerabilityCheck.DOCS_URL));

        assertThat(checks).containsOnlyKeys(FindingKind.values());
        checks.forEach((kind, url) -> assertThat(url).as("DOCS_URL of the %s check", kind.id())
                .isEqualTo(DocsUrls.finding(kind)));
    }

    @Test
    void theInitTemplateNamesTheConfigPage() throws IOException {
        List<String> lines = Files.readAllLines(INIT_TEMPLATE, StandardCharsets.UTF_8);

        assertThat(lines.get(1)).isEqualTo("# Every field is described at " + DocsUrls.CONFIG);
    }

    @Test
    void onlyDocsUrlsAndTheInitTemplateNameTheDocsHost() throws IOException {
        List<Path> oldHost = new ArrayList<>();
        List<Path> newHost = new ArrayList<>();
        for (Path root : List.of(CORE_MAIN, CLI_MAIN)) {
            assertThat(root).isDirectory();
            try (Stream<Path> files = Files.walk(root)) {
                for (Path file : files.filter(Files::isRegularFile).sorted().toList()) {
                    // Latin-1 decodes any bytes, and the ASCII needles read the same in it as in UTF-8.
                    String text = new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1);
                    if (text.contains("witnyx.com/docs") || text.contains("docs.witnyx.com")) {
                        oldHost.add(file);
                    }
                    if (text.contains("docs.witnyx.dev")) {
                        newHost.add(file);
                    }
                }
            }
        }

        assertThat(oldHost).as("files that still link to an old docs address").isEmpty();
        assertThat(newHost).as("files that name the docs host").containsExactlyInAnyOrder(
                CORE_MAIN.resolve(Path.of("java", "com", "witnyx", "core", "report", "DocsUrls.java")),
                INIT_TEMPLATE);
    }
}
