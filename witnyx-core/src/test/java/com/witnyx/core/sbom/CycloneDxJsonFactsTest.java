package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static com.witnyx.core.testing.TestSboms.HASH;
import static com.witnyx.core.testing.TestSboms.facts;
import static com.witnyx.core.testing.TestSboms.factsOf;
import static org.assertj.core.api.Assertions.assertThat;

class CycloneDxJsonFactsTest {

    @Test
    void readsTheSbomLevelFields() {
        SbomFacts facts = facts("/sboms/bsi-complete-1.6.json");

        assertThat(facts.timestamp()).isEqualTo("2026-11-14T08:00:00Z");
        assertThat(facts.creators()).containsExactly("psirt@example.com", "https://example.com");
        assertThat(facts.creatorFallbacks()).isEmpty();
        assertThat(facts.serialNumber()).isEqualTo("urn:uuid:5b0f3c2e-8d4a-4f6b-9c1e-2a7d3e4f5a6b");
        assertThat(facts.containsVulnerabilities()).isFalse();
        assertThat(facts.components()).extracting(ComponentFacts::ref)
                .containsExactly("my-device", "core-lib", "core-lib-shaded", "left-pad");
        assertThat(facts.components()).extracting(ComponentFacts::primary).containsExactly(true, false, false, false);
    }

    @Test
    void readsTheProductComponentAtTheTrLocations() {
        ComponentFacts product = facts("/sboms/bsi-complete-1.6.json").components().getFirst();

        assertThat(product.name()).isEqualTo("my-device");
        assertThat(product.version()).isEqualTo("3.1.0");
        assertThat(product.creators()).containsExactly("psirt@example.com", "https://example.com");
        assertThat(product.creatorFallbacks()).isEmpty();
        assertThat(product.properties()).containsExactly(
                Map.entry("bsi:component:filename", List.of("my-device-3.1.0.tar.gz")),
                Map.entry("bsi:component:executable", List.of("non-executable")),
                Map.entry("bsi:component:archive", List.of("archive")),
                Map.entry("bsi:component:structured", List.of("structured")));
        assertThat(product.dependenciesListed()).isTrue();
        assertThat(product.dependencyCompleteness()).isEqualTo("complete");
        assertThat(product.concludedLicenses()).containsExactly("LicenseRef-example-proprietary");
        assertThat(product.declaredLicenses()).isEmpty();
        assertThat(product.unmarkedLicenses()).isEmpty();
        assertThat(product.distributionSha512()).containsExactly(HASH);
        assertThat(product.componentSha512()).isEmpty();
        assertThat(product.deployableUris()).containsExactly("https://downloads.example.com/my-device-3.1.0.tar.gz");
        assertThat(product.sourceUris()).isEmpty();
        assertThat(product.securityTxtUrls()).containsExactly("https://example.com/.well-known/security.txt");
        assertThat(product.otherIdentifiers()).containsExactly("pkg:generic/example/my-device@3.1.0");
        assertThat(product.referenced()).isFalse();
    }

    @Test
    void readsLicencesSourcesAndTheAssemblyOfANestedComponent() {
        List<ComponentFacts> components = facts("/sboms/bsi-complete-1.6.json").components();
        ComponentFacts coreLib = components.get(1);
        ComponentFacts shaded = components.get(2);
        ComponentFacts leftPad = components.get(3);

        assertThat(coreLib.creators()).containsExactly("oss@example.com");
        assertThat(coreLib.concludedLicenses()).containsExactly("Apache-2.0");
        assertThat(coreLib.declaredLicenses()).containsExactly("Apache-2.0");
        assertThat(coreLib.sourceUris())
                .containsExactly("https://repo.example.com/org/example/core-lib/2.0.0/core-lib-2.0.0-sources.jar");
        assertThat(coreLib.sourceSha512()).containsExactly(HASH);
        // core-lib has a nested component, so it must also be under compositions[].assemblies; it is.
        assertThat(coreLib.dependencyCompleteness()).isEqualTo("complete");
        assertThat(shaded.dependencyCompleteness()).isEqualTo("complete");
        assertThat(shaded.dependenciesListed()).isTrue();
        assertThat(leftPad.creators()).containsExactly("https://github.com/left-pad/left-pad");
        assertThat(leftPad.sourceUris()).containsExactly("https://github.com/left-pad/left-pad");
        assertThat(leftPad.property("bsi:component:effectiveLicence")).containsExactly("MIT");
        assertThat(leftPad.properties()).doesNotContainKey("build:note");
        assertThat(leftPad.property("bsi:component:effectiveLicense")).isEmpty();
    }

    @Test
    void readsTypicalGeneratorOutputWithoutJudgingIt() {
        SbomFacts facts = facts("/sboms/bsi-gaps-1.5.json");
        List<ComponentFacts> c = facts.components();

        assertThat(facts.creators()).isEmpty();
        assertThat(facts.creatorFallbacks()).containsExactly("build@example.org");
        assertThat(facts.containsVulnerabilities()).isTrue();
        assertThat(c).extracting(ComponentFacts::name)
                .containsExactly("shop-api", "jackson-databind", "guava", "vendor-sdk", "libfoo");
        assertThat(c).extracting(ComponentFacts::dependenciesListed).containsExactly(true, true, false, false, false);
        assertThat(c).extracting(ComponentFacts::dependencyCompleteness).containsOnlyNulls();
        assertThat(c.get(0).unmarkedLicenses()).containsExactly("Apache-2.0");
        assertThat(c.get(0).componentSha512()).containsExactly(HASH);
        assertThat(c.get(0).distributionSha512()).isEmpty();
        assertThat(c.get(1).creatorFallbacks()).containsExactly("FasterXML <info@fasterxml.com>");
        assertThat(c.get(1).componentSha512()).containsExactly(HASH); // the SHA-1 is not collected
        assertThat(c.get(1).sourceUris()).containsExactly("https://github.com/FasterXML/jackson-databind");
        assertThat(c.get(2).unmarkedLicenses()).containsExactly("Apache-2.0");
        assertThat(c.get(3).referenced()).isTrue();
        assertThat(c.get(3).creatorFallbacks()).containsExactly("Vendor Inc.");
        assertThat(c.get(4).ref()).isNull();
        assertThat(c.get(4).version()).isNull();
        assertThat(c.get(4).otherIdentifiers()).isEmpty();
    }

    @Test
    void readsTheMinimalFixture() {
        SbomFacts facts = facts("/sboms/cyclonedx-1.6-minimal.json");
        List<ComponentFacts> c = facts.components();

        assertThat(c).extracting(ComponentFacts::name).containsExactly("my-app", "log4j-core", "nested-lib", "core");
        assertThat(facts.creators()).isEmpty();
        assertThat(c.get(1).creators()).isEmpty(); // a supplier is not the component creator (R1)
        assertThat(c.get(1).componentSha512()).containsExactly("abc123");
        assertThat(c.get(1).unmarkedLicenses()).containsExactly("Apache-2.0");
        assertThat(c.get(2).dependenciesListed()).isFalse();
        assertThat(c.get(3).unmarkedLicenses()).containsExactly("MIT OR Apache-2.0");
    }

    @Test
    void readsMarkersThatOnlySomeGeneratorsWrite() {
        SbomFacts facts = factsOf("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1",
                     "manufacturer": {"name": "No contact given"},
                     "licenses": [{"expression": "MIT", "acknowledgement": "declared"}]}},
                 "components": [{"bom-ref": "lib", "name": "lib", "version": "1",
                     "authors": [{"name": "A", "email": "a@example.org"}],
                     "cpe": "cpe:2.3:a:example:lib:1:*:*:*:*:*:*:*",
                     "swid": {"tagId": "example.lib-1", "name": "lib"},
                     "properties": [{"name": "bsi:component:executable", "value": "executable"},
                                    {"name": "bsi:component:executable", "value": " "}]}],
                 "dependencies": [{"ref": "app", "dependsOn": ["lib"]}, {"ref": "lib"}],
                 "compositions": [{"aggregate": "incomplete_first_party_only", "dependencies": ["app"],
                                   "vulnerabilities": ["v-1"]}]}
                """);
        ComponentFacts app = facts.components().get(0);
        ComponentFacts lib = facts.components().get(1);

        assertThat(facts.containsVulnerabilities()).isTrue(); // vulnerabilities inside a composition count too
        assertThat(app.creators()).isEmpty();
        assertThat(app.declaredLicenses()).containsExactly("MIT");
        assertThat(app.dependencyCompleteness()).isEqualTo("incomplete_first_party_only");
        assertThat(lib.creatorFallbacks()).containsExactly("a@example.org");
        assertThat(lib.otherIdentifiers()).containsExactly("cpe:2.3:a:example:lib:1:*:*:*:*:*:*:*", "example.lib-1");
        assertThat(lib.property("bsi:component:executable")).containsExactly("executable", ""); // both occurrences
        assertThat(lib.dependenciesListed()).isTrue();
        assertThat(lib.dependencyCompleteness()).isNull(); // no composition lists "lib"
    }

    @Test
    void visitsTheProductsNestedComponents() {
        SbomFacts facts = factsOf("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1",
                     "components": [{"bom-ref": "app-core", "name": "app-core", "version": "1",
                         "components": [{"bom-ref": "app-core-util", "name": "app-core-util", "version": "1"}]}]}},
                 "components": [{"bom-ref": "lib", "name": "lib", "version": "1"}]}
                """);

        // The product first, then its own parts (depth first), then the SBOM's components.
        assertThat(facts.components()).extracting(ComponentFacts::ref)
                .containsExactly("app", "app-core", "app-core-util", "lib");
        assertThat(facts.components()).extracting(ComponentFacts::primary).containsExactly(true, false, false, false);
    }

    @Test
    void anAggregateThatStatesCompletenessReplacesNotSpecified() {
        SbomFacts facts = factsOf("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1"}},
                 "components": [{"bom-ref": "lib", "name": "lib", "version": "1",
                                 "components": [{"bom-ref": "inner", "name": "inner", "version": "1"}]},
                                {"bom-ref": "other", "name": "other", "version": "1",
                                 "components": [{"bom-ref": "other-inner", "name": "other-inner", "version": "1"}]}],
                 "dependencies": [{"ref": "app", "dependsOn": ["lib"]}, {"ref": "lib"}, {"ref": "inner"},
                                  {"ref": "other"}, {"ref": "other-inner"}],
                 "compositions": [{"aggregate": "not_specified", "dependencies": ["app", "lib", "other"],
                                   "assemblies": ["lib", "other"]},
                                  {"aggregate": "complete", "dependencies": ["app", "lib", "other"],
                                   "assemblies": ["lib"]},
                                  {"aggregate": "unknown", "dependencies": ["app"]}]}
                """);

        assertThat(facts.components()).extracting(ComponentFacts::ref)
                .containsExactly("app", "lib", "inner", "other", "other-inner");
        // app and lib: "complete" replaces "not_specified", and the later "unknown" does not replace "complete".
        // other: its dependencies are covered by "complete", but its assemblies only by "not_specified".
        assertThat(facts.components()).extracting(ComponentFacts::dependencyCompleteness)
                .containsExactly("complete", "complete", null, "not_specified", null);
    }

    @Test
    void keepsAnIdentifierOnlyWithThePrefixOfItsKind() {
        SbomFacts facts = factsOf("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "components": [{"name": "kept", "purl": "pkg:maven/org.example/kept@1",
                                 "cpe": "cpe:/a:example:kept:1", "swid": {"tagId": "pkg-like.tag"}},
                                {"name": "dropped", "purl": "maven/org.example/dropped@1",
                                 "cpe": "example:dropped:1", "swid": {"tagId": " "}}]}
                """);

        assertThat(facts.components().get(0).otherIdentifiers())
                .containsExactly("pkg:maven/org.example/kept@1", "cpe:/a:example:kept:1", "pkg-like.tag");
        assertThat(facts.components().get(1).otherIdentifiers()).isEmpty();
    }

    @Test
    void factsAreImmutableCopies() {
        ComponentFacts product = facts("/sboms/bsi-complete-1.6.json").components().getFirst();

        assertThat(product.properties()).isUnmodifiable();
        assertThat(product.property("bsi:component:filename")).isUnmodifiable();
        assertThat(product.creators()).isUnmodifiable();
    }
}
