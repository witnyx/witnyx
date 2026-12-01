package com.witnyx.core.checks.quality;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.witnyx.core.checks.CheckContext;
import com.witnyx.core.checks.QualityCheck;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.JsonReportWriter;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.SampleReports;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.TestResources;
import com.witnyx.core.testing.TestSboms;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;

/** From SBOM to report: detection, the hint in each field finding, the completeness JSON and its schema. */
class GeneratorReportTest {

    private static final Instant NOW = Instant.parse("2026-11-15T09:00:00Z");
    private static final String SCHEMA = Schemas.resource("report");
    private static final QualityResult VERSIONLESS = new QualityResult(true, null, "bsi-tr-03183-2@2.1.0", 100, 2, 2,
            List.of(), List.of(), false, false, List.of(), new GeneratorHints.Detected("syft", null, Map.of()));

    private final ObjectMapper mapper = new ObjectMapper();

    private static QualityResult assess(String resource) {
        return new QualityAssessor().assess(TestSboms.sbom(TestResources.text(resource)));
    }

    /** Field ID to details.hint of each field finding that QualityCheck makes for this result, in finding order. */
    private static Map<String, String> fieldHints(QualityResult quality) {
        Map<String, String> hints = new LinkedHashMap<>();
        for (Finding f : new QualityCheck().run(CheckContext.of(List.of(), NOW).withQuality(quality))) {
            if (f.details().containsKey("field")) {
                hints.put(f.id().substring("quality:".length()), String.valueOf(f.details().get("hint")));
            }
        }
        return hints;
    }

    private static String generic(String field) {
        return BsiProfile.bundled().field(field).hint();
    }

    private static String hintOf(String generator, String field) {
        return GeneratorHints.bundled().generator(generator).hints().get(field).text();
    }

    private static String report(QualityResult quality) {
        return new JsonReportWriter().write(SampleReports.withQuality(quality));
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({
            "syft-1.6.json, syft, 1.57.1",
            "syft-1.6.xml, syft, 1.57.1",
            "syft-2.3.spdx.json, syft, 1.57.1",
            "cdxgen-1.6.json, cdxgen, 12.9.2",
            "cdxgen-1.4.xml, cdxgen, 12.9.2",
            "maven-1.4.json, cyclonedx-maven-plugin, 2.9.3",
            "maven-1.6.xml, cyclonedx-maven-plugin, 2.9.3",
            "gradle-1.6.json, cyclonedx-gradle-plugin, 3.6.1",
            "gradle-1.4.xml, cyclonedx-gradle-plugin, 3.6.1",
            "npm-1.6.json, cyclonedx-npm, 7.0.1",
            "npm-1.6.xml, cyclonedx-npm, 7.0.1"
    })
    void detectsEachGeneratorFromItsSbom(String fixture, String name, String version) {
        QualityResult quality = assess("/sboms/generators/" + fixture);

        assertThat(quality.generator()).isNotNull();
        assertThat(quality.generator().name()).isEqualTo(name);
        assertThat(quality.generator().version()).isEqualTo(version);
    }

    /**
     * cyclonedx-1.6-minimal.json lists cyclonedx-maven-plugin without the group org.cyclonedx that the plugin
     * writes, so it is not recognised; the SPDX fixtures name tools the file does not know.
     */
    @ParameterizedTest
    @ValueSource(strings = {"/sboms/generators/unknown-1.6.json", "/sboms/cyclonedx-1.6-minimal.json",
            "/sboms/spdx-2.3-bsi.json", "/sboms/spdx-2.3-github.json"})
    void recognisesNoOtherTool(String resource) {
        assertThat(assess(resource).generator()).isNull();
    }

    @Test
    void aGeneratorHintReplacesTheGenericHintOfItsFieldOnly() {
        QualityResult quality = assess("/sboms/generators/cdxgen-1.6.json");

        // The gap IDs do not change; only the hint in the dependencies finding does.
        assertThat(quality.biggestGaps()).containsExactly("component-creator", "filename", "dependencies");
        assertThat(fieldHints(quality)).containsExactly(
                Map.entry("sbom-creator", generic("sbom-creator")),
                Map.entry("component-creator", generic("component-creator")),
                Map.entry("filename", generic("filename")),
                Map.entry("dependencies", hintOf("cdxgen", "dependencies")));
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({
            "maven-1.6.xml, cyclonedx-maven-plugin, timestamp",
            "npm-1.6.json, cyclonedx-npm, timestamp",
            "gradle-1.6.json, cyclonedx-gradle-plugin, sbom-creator"
    })
    void anSbomLevelFieldGetsTheGeneratorHintToo(String fixture, String generator, String field) {
        assertThat(fieldHints(assess("/sboms/generators/" + fixture))).containsEntry(field, hintOf(generator, field));
    }

    @Test
    void aKnownGeneratorWithoutHintsKeepsTheGenericOnes() {
        QualityResult quality = assess("/sboms/generators/syft-1.6.json");

        assertThat(quality.generator().name()).isEqualTo("syft");
        assertThat(fieldHints(quality)).isNotEmpty()
                .allSatisfy((field, hint) -> assertThat(hint).as(field).isEqualTo(generic(field)));
    }

    @Test
    void anUnknownGeneratorKeepsTheGenericHints() {
        QualityResult quality = assess("/sboms/generators/unknown-1.6.json");
        JsonNode json = mapper.valueToTree(quality);

        assertThat(quality.generator()).isNull();
        assertThat(quality.generatorHint("dependencies")).isEmpty();
        assertThat(fieldHints(quality)).containsKeys("component-creator", "filename", "dependencies")
                .allSatisfy((field, hint) -> assertThat(hint).as(field).isEqualTo(generic(field)));
        assertThat(json.path("completeness").has("generator")).isFalse();
    }

    @Test
    void writesTheGeneratorIntoTheCompletenessObject() {
        JsonNode json = mapper.valueToTree(assess("/sboms/generators/gradle-1.6.json"));

        assertThat(json.fieldNames()).toIterable().containsExactly("euMinimum", "completeness");
        JsonNode completeness = json.path("completeness");
        assertThat(completeness.fieldNames()).toIterable().containsExactly("profile", "generator", "score", "filled",
                "expected", "biggestGaps", "formatBelowBaseline", "containsVulnerabilityData", "fields", "notes");
        JsonNode generator = completeness.path("generator");
        assertThat(generator.fieldNames()).toIterable().containsExactly("name", "version");
        assertThat(generator.path("name").asText()).isEqualTo("cyclonedx-gradle-plugin");
        assertThat(generator.path("version").asText()).isEqualTo("3.6.1");
    }

    @Test
    void leavesTheVersionOutWhenTheSbomGivesNone() {
        JsonNode json = mapper.valueToTree(VERSIONLESS);

        assertThat(json.path("completeness").path("generator").fieldNames()).toIterable().containsExactly("name");
    }

    @Test
    void aReportWithAGeneratorMatchesTheSchema() {
        SchemaAssert.assertValid(SCHEMA, report(assess("/sboms/generators/cdxgen-1.6.json")));
        SchemaAssert.assertValid(SCHEMA, report(VERSIONLESS));
    }

    /** cdxgen's own SBOM, with the version of its cdxgen tool entry replaced. */
    private static QualityResult cdxgenWithVersion(String version) {
        ObjectNode sbom = (ObjectNode) TestResources.json("/sboms/generators/cdxgen-1.6.json");
        ((ObjectNode) sbom.at("/metadata/tools/components/1")).put("version", version);
        return new QualityAssessor().assess(TestSboms.sbom(sbom.toString()));
    }

    @Test
    void leavesOutAHostileGeneratorVersion() {
        // A terminal escape, a bidi override and padding: 129 characters in all (Plan 4A ruling 12).
        String hostile = "12.9.2" + (char) 0x1B + "[2J" + (char) 0x202E + "x".repeat(118);
        assertThat(hostile).hasSize(129);

        QualityResult quality = cdxgenWithVersion(hostile);

        assertThat(quality.generator().name()).isEqualTo("cdxgen");
        assertThat(quality.generator().version()).isNull();
        SchemaAssert.assertValid(SCHEMA, report(quality));
    }

    @Test
    void keepsAGeneratorVersionOf128CharactersAndEscapesItsControlCharacters() {
        String version = "12.9.2" + (char) 0x1B + "[2J" + (char) 0x202E + "x".repeat(117);
        assertThat(version).hasSize(128);

        QualityResult quality = cdxgenWithVersion(version);
        String json = JsonReportWriter.ascii().write(SampleReports.withQuality(quality));

        assertThat(quality.generator().version()).isEqualTo(version);
        SchemaAssert.assertValid(SCHEMA, json);
        // Agent mode writes ASCII JSON: neither control character reaches the output as itself.
        assertThat(json).doesNotContain(String.valueOf((char) 0x1B)).doesNotContain(String.valueOf((char) 0x202E))
                .contains("12.9.2" + "\\" + "u001B[2J" + "\\" + "u202E");
    }

    @Test
    void theSchemaRejectsAnUnknownGeneratorAnExtraKeyOrNoName() throws Exception {
        assertThat(problemsAfter(g -> { })).isEmpty();
        assertThat(problemsAfter(g -> g.put("name", "some-other-tool"))).isNotEmpty();
        assertThat(problemsAfter(g -> g.put("url", "https://example.com"))).isNotEmpty();
        assertThat(problemsAfter(g -> g.remove("name"))).isNotEmpty();
        assertThat(problemsAfter(g -> g.put("version", ""))).isNotEmpty();
        assertThat(problemsAfter(g -> g.put("version", "1".repeat(128)))).isEmpty();
        assertThat(problemsAfter(g -> g.put("version", "1".repeat(129)))).isNotEmpty();
    }

    @Test
    void theSchemaNamesExactlyTheBundledGenerators() {
        JsonNode names = TestResources.json(SCHEMA)
                .at("/properties/quality/properties/completeness/properties/generator/properties/name/enum");
        List<String> listed = new ArrayList<>();
        names.forEach(n -> listed.add(n.asText()));

        assertThat(listed).containsExactlyElementsOf(
                GeneratorHints.bundled().generators().stream().map(GeneratorHints.Generator::name).toList());
    }

    private List<String> problemsAfter(Consumer<ObjectNode> change) throws Exception {
        JsonNode report = mapper.readTree(report(assess("/sboms/generators/cdxgen-1.6.json")));
        change.accept((ObjectNode) report.path("quality").path("completeness").path("generator"));
        return SchemaAssert.problems(SCHEMA, report);
    }
}
