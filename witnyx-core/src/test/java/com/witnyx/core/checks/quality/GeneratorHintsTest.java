package com.witnyx.core.checks.quality;

import com.witnyx.core.checks.quality.GeneratorHints.Detected;
import com.witnyx.core.checks.quality.GeneratorHints.Generator;
import com.witnyx.core.sbom.SbomFacts;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class GeneratorHintsTest {

    private final GeneratorHints hints = GeneratorHints.bundled();

    @Test
    void loadsTheBundledFileInDetectionOrder() {
        assertThat(hints.generators()).extracting(Generator::name).containsExactly(
                "cdxgen", "syft", "cyclonedx-npm", "cyclonedx-gradle-plugin", "cyclonedx-maven-plugin");
    }

    @Test
    void holdsOnlyTheHintsTheResearchConfirmed() {
        Map<String, Set<String>> fields = new LinkedHashMap<>();
        hints.generators().forEach(g -> fields.put(g.name(), g.hints().keySet()));

        Map<String, Set<String>> expected = new LinkedHashMap<>();
        expected.put("cdxgen", Set.of("dependencies"));
        expected.put("syft", Set.of());
        expected.put("cyclonedx-npm", Set.of("timestamp"));
        expected.put("cyclonedx-gradle-plugin", Set.of("sbom-creator"));
        expected.put("cyclonedx-maven-plugin", Set.of("timestamp"));
        assertThat(fields).containsExactlyEntriesOf(expected);
    }

    @Test
    void everyHintIsForARequiredFieldOfTheBundledProfile() {
        BsiProfile profile = BsiProfile.bundled();
        for (Generator generator : hints.generators()) {
            for (String field : generator.hints().keySet()) {
                // field(...) throws for an ID the profile does not have.
                assertThat(profile.field(field).level()).as(generator.name() + " " + field).isEqualTo("required");
            }
        }
    }

    @Test
    void everyHintNamesItsOptionSourceVersionAndCheckDate() {
        for (Generator generator : hints.generators()) {
            generator.hints().forEach((field, hint) -> {
                String where = generator.name() + " " + field;
                assertThat(hint.option()).as(where).isNotBlank();
                URI source = URI.create(hint.source());
                assertThat(source.getScheme()).as(where).isEqualTo("https");
                assertThat(source.getHost()).as(where).isNotBlank();
                assertThat(hint.version()).as(where).isNotBlank();
                assertThat(hint.checked()).as(where).isEqualTo("2026-11-15");
                assertThat(hint.text()).as(where).contains(hint.version());
            });
        }
    }

    @Test
    void acceptsAValidFile() {
        GeneratorHints parsed = parse(generator("tool", "timestamp", hint("https://example.com/docs", "--flag",
                "2026-11-15")));

        assertThat(parsed.generator("tool").hints()).containsOnlyKeys("timestamp");
        assertThat(parsed.generator("tool").hints().get("timestamp").option()).isEqualTo("--flag");
    }

    @Test
    void rejectsAHintThatCouldNeverBeShownOrCannotBeTraced() {
        String ok = hint("https://example.com/docs", "--flag", "2026-11-15");

        assertRejected(generator("tool", "no-such-field", ok), "no-such-field: not a required field");
        assertRejected(generator("tool", "sbom-uri", ok), "sbom-uri: not a required field");
        assertRejected(generator("tool", "timestamp", hint("http://example.com/docs", "--flag", "2026-11-15")),
                "source must be an https URL");
        assertRejected(generator("tool", "timestamp", hint("https://example.com/docs", " ", "2026-11-15")),
                "text, option and version are required");
        assertRejected(generator("tool", "timestamp", hint("https://example.com/docs", "--flag", "15.11.2026")),
                "checked must be a date");
    }

    @Test
    void rejectsAMalformedGeneratorList() {
        String ok = generator("tool", "timestamp", hint("https://example.com/docs", "--flag", "2026-11-15"));

        assertRejected("", "no generators");
        assertRejected(ok + ", " + ok, "duplicate generator tool");
        assertRejected("{\"name\": \"tool\", \"match\": [], \"hints\": {}}", "tool has no match");
        assertRejected("{\"name\": \"tool\", \"match\": [{\"group\": \"x\"}], \"hints\": {}}",
                "tool has a match without a name");
        assertRejected("{\"name\": \"tool\", \"match\": [{\"name\": \"tool\"}], \"hint\": {}}",
                "Invalid generator hints");
    }

    @Test
    void detectsByAnyMatchAndComparesExactly() {
        Detected legacy = hints.detect(List.of(new SbomFacts.Tool("cyclonedx", null, "cdxgen", "12.9.2")));
        assertThat(legacy.name()).isEqualTo("cdxgen");
        assertThat(legacy.version()).isEqualTo("12.9.2");
        Detected current = hints.detect(List.of(new SbomFacts.Tool(null, "@cyclonedx", "cdxgen", null)));
        assertThat(current.name()).isEqualTo("cdxgen");
        assertThat(current.version()).isNull();

        // A vendor or group that a match gives must match too, and case counts.
        assertThat(hints.detect(List.of(new SbomFacts.Tool("someone-else", null, "cdxgen", "1.0.0")))).isNull();
        assertThat(hints.detect(List.of(new SbomFacts.Tool(null, "@CycloneDX", "cdxgen", "1.0.0")))).isNull();
        assertThat(hints.detect(List.of(new SbomFacts.Tool(null, null, "Syft", "1.0.0")))).isNull();
        assertThat(hints.detect(List.of())).isNull();
    }

    @Test
    void cdxgenWinsOverTheToolsItWraps() {
        Detected detected = hints.detect(List.of(
                new SbomFacts.Tool(null, "org.cyclonedx", "cyclonedx-maven-plugin", "2.9.3"),
                new SbomFacts.Tool(null, "@cyclonedx", "cdxgen", "12.9.2")));

        assertThat(detected.name()).isEqualTo("cdxgen");
        assertThat(detected.version()).isEqualTo("12.9.2");
    }

    @Test
    void aDetectedGeneratorCarriesTheTextsOfItsHints() {
        Detected gradle = hints.detect(List.of(new SbomFacts.Tool("CycloneDX", null, "cyclonedx-gradle-plugin",
                "3.6.1")));

        assertThat(gradle.hints()).containsOnly(Map.entry("sbom-creator",
                hints.generator("cyclonedx-gradle-plugin").hints().get("sbom-creator").text()));
        assertThat(hints.detect(List.of(new SbomFacts.Tool(null, null, "syft", "1.57.1"))).hints()).isEmpty();
    }

    private static GeneratorHints parse(String generators) {
        return GeneratorHints.parse("{\"description\": \"test\", \"generators\": [" + generators + "]}",
                BsiProfile.bundled());
    }

    private static void assertRejected(String generators, String message) {
        assertThatThrownBy(() -> parse(generators))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(message);
    }

    private static String generator(String name, String field, String hint) {
        return "{\"name\": \"" + name + "\", \"match\": [{\"name\": \"" + name + "\"}], \"hints\": {\"" + field
                + "\": " + hint + "}}";
    }

    private static String hint(String source, String option, String checked) {
        return "{\"text\": \"Do this in 1.0.0.\", \"option\": \"" + option + "\", \"source\": \"" + source
                + "\", \"version\": \"1.0.0\", \"checked\": \"" + checked + "\"}";
    }
}
