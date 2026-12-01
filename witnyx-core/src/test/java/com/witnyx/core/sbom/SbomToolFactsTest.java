package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;

import static com.witnyx.core.testing.TestSboms.facts;
import static com.witnyx.core.testing.TestSboms.factsOf;
import static org.assertj.core.api.Assertions.assertThat;

class SbomToolFactsTest {

    @Test
    void readsTheToolComponentsOfCycloneDx15AndLaterInDocumentOrder() {
        assertThat(facts("/sboms/generators/cdxgen-1.6.json").tools()).containsExactly(
                new SbomFacts.Tool(null, "org.cyclonedx", "cyclonedx-maven-plugin", "2.9.3"),
                new SbomFacts.Tool(null, "@cyclonedx", "cdxgen", "12.9.2"));
        assertThat(facts("/sboms/generators/maven-1.6.xml").tools()).containsExactly(
                new SbomFacts.Tool(null, "org.cyclonedx", "cyclonedx-maven-plugin", "2.9.3"));
    }

    @Test
    void readsTheLegacyToolsOfCycloneDx14() {
        assertThat(facts("/sboms/cyclonedx-1.4-tools-array.json").tools())
                .containsExactly(new SbomFacts.Tool("anchore", null, "syft", "1.18.1"));
        assertThat(facts("/sboms/generators/maven-1.4.json").tools())
                .containsExactly(new SbomFacts.Tool("OWASP Foundation", null, "CycloneDX Maven plugin", "2.9.3"));
        assertThat(facts("/sboms/cyclonedx-1.4-tools.xml").tools())
                .containsExactly(new SbomFacts.Tool("anchore", null, "syft", "1.18.0"));
        assertThat(facts("/sboms/generators/gradle-1.4.xml").tools())
                .containsExactly(new SbomFacts.Tool("CycloneDX", null, "cyclonedx-gradle-plugin", "3.6.1"));
    }

    @Test
    void leavesOutServicesAndToolsWithoutAName() {
        SbomFacts json = factsOf("""
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "metadata": {
                    "tools": {
                      "components": [ { "type": "application", "version": "1.0" }, { "name": "real-tool" } ],
                      "services": [ { "name": "a-service" } ]
                    }
                  },
                  "components": [ { "type": "library", "name": "left-pad", "version": "1.3.0" } ]
                }
                """);
        SbomFacts xml = factsOf("""
                <?xml version="1.0" encoding="UTF-8"?>
                <bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
                  <metadata>
                    <tools>
                      <components>
                        <component type="application"><version>1.0</version></component>
                        <component type="application"><name>real-tool</name></component>
                      </components>
                      <services>
                        <service><name>a-service</name></service>
                      </services>
                    </tools>
                  </metadata>
                  <components>
                    <component type="library"><name>left-pad</name><version>1.3.0</version></component>
                  </components>
                </bom>
                """);

        assertThat(json.tools()).containsExactly(new SbomFacts.Tool(null, null, "real-tool", null));
        assertThat(xml.tools()).containsExactly(new SbomFacts.Tool(null, null, "real-tool", null));
    }

    @Test
    void readsTheToolCreatorsOfAnSpdxDocument() {
        assertThat(facts("/sboms/generators/syft-2.3.spdx.json").tools())
                .containsExactly(new SbomFacts.Tool(null, null, "syft", "1.57.1"));
        assertThat(facts("/sboms/spdx-2.3-bsi.json").tools())
                .containsExactly(new SbomFacts.Tool(null, null, "example-sbom-builder", "1.0.0"));
        assertThat(facts("/sboms/spdx-2.3-github.json").tools()).containsExactly(
                new SbomFacts.Tool(null, null, "protobom-v0.0.0", null),
                new SbomFacts.Tool(null, null, "GitHub.com-Dependency-Graph", null));
    }

    @Test
    void splitsAnSpdxToolIntoNameAndVersion() {
        assertThat(SpdxJsonFacts.tool("Tool: syft-1.57.1")).isEqualTo(new SbomFacts.Tool(null, null, "syft", "1.57.1"));
        assertThat(SpdxJsonFacts.tool("Tool:   syft-1.57.1  "))
                .isEqualTo(new SbomFacts.Tool(null, null, "syft", "1.57.1"));
        // The version is split off only when the part after the last "-" starts with a digit.
        assertThat(SpdxJsonFacts.tool("Tool: syft")).isEqualTo(new SbomFacts.Tool(null, null, "syft", null));
        assertThat(SpdxJsonFacts.tool("Tool: protobom-v0.0.0"))
                .isEqualTo(new SbomFacts.Tool(null, null, "protobom-v0.0.0", null));
        assertThat(SpdxJsonFacts.tool("Tool: syft-")).isEqualTo(new SbomFacts.Tool(null, null, "syft-", null));
        assertThat(SpdxJsonFacts.tool("Tool: -1.0")).isEqualTo(new SbomFacts.Tool(null, null, "-1.0", null));
        assertThat(SpdxJsonFacts.tool("Tool:")).isNull();
        assertThat(SpdxJsonFacts.tool("Organization: Anchore, Inc")).isNull();
        assertThat(SpdxJsonFacts.tool(null)).isNull();
        assertThat(SpdxJsonFacts.tool("Tool: x-" + "1".repeat(5000))).isNull();
    }

    @Test
    void leavesOutAToolVersionLongerThan128Characters() {
        String longest = "1." + "0".repeat(126);
        String tooLong = longest + "0";

        assertThat(SbomFacts.Tool.MAX_VERSION_LENGTH).isEqualTo(128);
        assertThat(new SbomFacts.Tool(null, null, "syft", longest).version()).isEqualTo(longest);
        assertThat(new SbomFacts.Tool(null, null, "syft", tooLong).version()).isNull();
        // Every reader builds its tools through the same constructor (Plan 4A ruling 12).
        assertThat(factsOf("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"tools": {"components": [{"type": "application", "name": "syft", "version": "%s"}]}},
                 "components": [{"type": "library", "name": "left-pad", "version": "1.3.0"}]}
                """.formatted(tooLong)).tools()).containsExactly(new SbomFacts.Tool(null, null, "syft", null));
        assertThat(factsOf("""
                <?xml version="1.0" encoding="UTF-8"?>
                <bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
                  <metadata><tools><components>
                    <component type="application"><name>syft</name><version>%s</version></component>
                  </components></tools></metadata>
                  <components>
                    <component type="library"><name>left-pad</name><version>1.3.0</version></component>
                  </components>
                </bom>
                """.formatted(tooLong)).tools()).containsExactly(new SbomFacts.Tool(null, null, "syft", null));
        assertThat(SpdxJsonFacts.tool("Tool: syft-" + tooLong)).isEqualTo(new SbomFacts.Tool(null, null, "syft", null));
    }

    @Test
    void anSbomWithoutToolsHasNone() {
        SbomFacts facts = factsOf("""
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "components": [ { "type": "library", "name": "left-pad", "version": "1.3.0" } ]
                }
                """);

        assertThat(facts.tools()).isEmpty();
        assertThat(new SbomFacts(null, null, null, null, false, null, null).tools()).isEmpty();
    }
}
