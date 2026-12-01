package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static com.witnyx.core.testing.TestSboms.HASH;
import static com.witnyx.core.testing.TestSboms.facts;
import static com.witnyx.core.testing.TestSboms.factsOf;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class SpdxJsonFactsTest {

    @Test
    void readsTheDocumentLevelFields() {
        SbomFacts facts = facts("/sboms/spdx-2.3-bsi.json");

        assertThat(facts.timestamp()).isEqualTo("2026-11-12T10:00:00Z");
        assertThat(facts.creators()).containsExactly("psirt@example.com"); // the Tool: creator has no contact
        assertThat(facts.creatorFallbacks()).isEmpty();
        assertThat(facts.serialNumber()).isEqualTo("https://example.com/spdx/thermostat-firmware-5.0.0-9f1c2d3e");
        assertThat(facts.containsVulnerabilities()).isFalse();
        assertThat(facts.components()).extracting(ComponentFacts::ref)
                .containsExactly("SPDXRef-Package-firmware", "SPDXRef-Package-zlib", "SPDXRef-Package-mbedtls");
        assertThat(facts.components()).extracting(ComponentFacts::primary).containsExactly(true, false, false);
    }

    @Test
    void readsAFullyDescribedPackage() {
        ComponentFacts firmware = facts("/sboms/spdx-2.3-bsi.json").components().get(0);

        assertThat(firmware.name()).isEqualTo("thermostat-firmware");
        assertThat(firmware.version()).isEqualTo("5.0.0");
        assertThat(firmware.creators()).containsExactly("psirt@example.com", "https://example.com");
        assertThat(firmware.properties()).containsExactly(
                Map.entry("bsi:component:filename", List.of("thermostat-firmware-5.0.0.bin")),
                Map.entry("bsi:component:executable", List.of("executable")), // the REVIEW annotation is ignored
                Map.entry("bsi:component:archive", List.of("no archive")),
                Map.entry("bsi:component:structured", List.of("unstructured")));
        assertThat(firmware.dependenciesListed()).isTrue(); // DEPENDS_ON zlib, and mbedtls DEPENDENCY_OF firmware
        assertThat(firmware.dependencyCompleteness()).isEqualTo(ComponentFacts.NOT_EXPRESSIBLE);
        assertThat(firmware.concludedLicenses()).containsExactly("LicenseRef-example-proprietary");
        assertThat(firmware.declaredLicenses()).containsExactly("LicenseRef-example-proprietary");
        assertThat(firmware.unmarkedLicenses()).isEmpty();
        assertThat(firmware.distributionSha512()).containsExactly(HASH);
        assertThat(firmware.componentSha512()).isEmpty();
        assertThat(firmware.sourceUris()).isEmpty();
        assertThat(firmware.deployableUris()).containsExactly("https://downloads.example.com/thermostat-firmware-5.0.0.bin");
        assertThat(firmware.otherIdentifiers()).containsExactly("pkg:generic/example/thermostat-firmware@5.0.0");
        assertThat(firmware.referenced()).isFalse();
    }

    @Test
    void readsVcsDownloadsCpesAndNoAssertionValues() {
        List<ComponentFacts> c = facts("/sboms/spdx-2.3-bsi.json").components();
        ComponentFacts zlib = c.get(1);
        ComponentFacts mbedtls = c.get(2);

        assertThat(zlib.creators()).containsExactly("jloup@gzip.org", "https://zlib.net");
        assertThat(zlib.dependenciesListed()).isTrue(); // DEPENDS_ON NONE states "no dependencies"
        assertThat(zlib.distributionSha512()).containsExactly(HASH); // the SHA256 is not collected
        assertThat(zlib.sourceUris()).containsExactly("git+https://github.com/madler/zlib.git@v1.3.1");
        assertThat(zlib.deployableUris()).isEmpty();
        assertThat(zlib.otherIdentifiers())
                .containsExactly("pkg:github/madler/zlib@1.3.1", "cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*");
        assertThat(mbedtls.version()).isEqualTo("NOASSERTION"); // kept raw; the quality rules judge it
        assertThat(mbedtls.creators()).isEmpty();
        assertThat(mbedtls.properties()).isEmpty();
        assertThat(mbedtls.dependenciesListed()).isFalse();
        assertThat(mbedtls.concludedLicenses()).containsExactly("NOASSERTION");
        assertThat(mbedtls.declaredLicenses()).containsExactly("Apache-2.0 OR GPL-2.0-or-later");
        assertThat(mbedtls.sourceUris()).isEmpty();
        assertThat(mbedtls.deployableUris()).isEmpty();
    }

    @Test
    void readsTheGithubExport() {
        List<ComponentFacts> c = facts("/sboms/spdx-2.3-github.json").components();

        assertThat(c).extracting(ComponentFacts::ref).containsExactly("SPDXRef-com.github.example-my-app",
                "SPDXRef-npm-lodash-4.17.20", "SPDXRef-maven-log4j-core-2.14.1");
        // my-app DEPENDS_ON lodash, and log4j-core DEPENDENCY_OF my-app: both are edges out of my-app
        assertThat(c).extracting(ComponentFacts::dependenciesListed).containsExactly(true, false, false);
    }

    @Test
    void theReaderAndTheFactsShareOneDependencyGraph() {
        Sbom sbom = new SbomLoader().load("""
                {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "documentDescribes": ["SPDXRef-app"],
                 "packages": [{"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1"},
                              {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1"},
                              {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "1"},
                              {"SPDXID": "SPDXRef-c", "name": "c", "versionInfo": "1"}],
                 "relationships": [
                   {"spdxElementId": "SPDXRef-app", "relationshipType": "STATIC_LINK", "relatedSpdxElement": "SPDXRef-a"},
                   {"spdxElementId": "SPDXRef-b", "relationshipType": "RUNTIME_DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-app"},
                   {"spdxElementId": "SPDXRef-c", "relationshipType": "CONTAINED_BY", "relatedSpdxElement": "SPDXRef-a"},
                   {"spdxElementId": "SPDXRef-b", "relationshipType": "DYNAMIC_LINK", "relatedSpdxElement": "NOASSERTION"}]}
                """.getBytes(StandardCharsets.UTF_8), "bom");

        assertThat(sbom.dependencies()).containsOnly(
                Map.entry("SPDXRef-app", List.of("SPDXRef-a", "SPDXRef-b")),
                Map.entry("SPDXRef-a", List.of("SPDXRef-c")),
                Map.entry("SPDXRef-b", List.of("NOASSERTION")));
        // app, a and b have an outgoing edge; c has none.
        assertThat(sbom.facts().components()).extracting(ComponentFacts::dependenciesListed)
                .containsExactly(true, true, true, false);
    }

    @Test
    void anOriginatorUrlIsNotACreatorButTheHomepageIs() {
        SbomFacts facts = factsOf("""
                {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "documentDescribes": ["SPDXRef-app"],
                 "packages": [{"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1"},
                              {"SPDXID": "SPDXRef-lib", "name": "lib", "versionInfo": "1",
                               "originator": "Organization: Example GmbH (https://example.com/contact)",
                               "homepage": "https://example.com"},
                              {"SPDXID": "SPDXRef-other", "name": "other", "versionInfo": "1",
                               "originator": "Person: Jane Doe (jane)"}]}
                """);

        // R1: only an email address counts in originator; a URL counts only as the homepage.
        assertThat(facts.components().get(1).creators()).containsExactly("https://example.com");
        // Not a URL, so it is kept; Task 6's isEmail rejects it.
        assertThat(facts.components().get(2).creators()).containsExactly("jane");
    }

    @Test
    void aFilenameAnnotationCountsOnlyWithoutPackageFileName() {
        SbomFacts facts = factsOf("""
                {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "documentDescribes": ["SPDXRef-app"],
                 "packages": [{"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1",
                               "packageFileName": "app-1.bin",
                               "annotations": [{"annotationType": "OTHER",
                                                "comment": "bsi:component:filename=app.bin"}]},
                              {"SPDXID": "SPDXRef-lib", "name": "lib", "versionInfo": "1",
                               "annotations": [{"annotationType": "OTHER",
                                                "comment": "bsi:component:filename=lib-1.jar"}]}]}
                """);

        // Two values would fail the "exactly one" rule; packageFileName is the SPDX field, so it wins.
        assertThat(facts.components().get(0).property("bsi:component:filename")).containsExactly("app-1.bin");
        assertThat(facts.components().get(1).property("bsi:component:filename")).containsExactly("lib-1.jar");
    }

    @Test
    void aSourcePackagesDownloadIsItsSourceCodeOnly() {
        SbomFacts facts = factsOf("""
                {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "documentDescribes": ["SPDXRef-app"],
                 "packages": [{"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1"},
                              {"SPDXID": "SPDXRef-src", "name": "zlib-src", "versionInfo": "1.3.1",
                               "primaryPackagePurpose": "SOURCE",
                               "downloadLocation": "https://zlib.net/zlib-1.3.1.tar.gz"}]}
                """);
        ComponentFacts source = facts.components().get(1);

        assertThat(source.sourceUris()).containsExactly("https://zlib.net/zlib-1.3.1.tar.gz");
        assertThat(source.deployableUris()).isEmpty();
    }

    @Test
    void readsTheContactOutOfAnSpdxAgent() {
        assertThat(SpdxJsonFacts.contact("Person: Jane Doe (jane@example.com)")).isEqualTo("jane@example.com");
        assertThat(SpdxJsonFacts.contact("Organization: Example GmbH (https://example.com)"))
                .isEqualTo("https://example.com");
        assertThat(SpdxJsonFacts.contact("Organization: Example GmbH ()")).isNull();
        assertThat(SpdxJsonFacts.contact("Organization: Example GmbH")).isNull();
        assertThat(SpdxJsonFacts.contact("Tool: syft-1.18.0 (x@example.com)")).isNull();
        assertThat(SpdxJsonFacts.contact("NOASSERTION")).isNull();
        assertThat(SpdxJsonFacts.contact(null)).isNull();
    }

    @Test
    void rejectsAHostileAgentStringQuickly() {
        String hostile = "Person:" + " ".repeat(100_000) + "x";
        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> assertThat(SpdxJsonFacts.contact(hostile)).isNull());
    }

    @Test
    void rejectsAnOverlongAgentString() {
        String longName = "x".repeat(5000);
        assertThat(SpdxJsonFacts.contact("Person: " + longName + " (a@example.com)")).isNull();
    }

    @Test
    void keepsParenthesesInTheNameAndTrailingWhitespace() {
        assertThat(SpdxJsonFacts.contact("Person: Jane (QA) Doe (jane@example.com)")).isEqualTo("jane@example.com");
        assertThat(SpdxJsonFacts.contact("Person: Jane Doe (jane@example.com) \t ")).isEqualTo("jane@example.com");
        assertThat(SpdxJsonFacts.contact("Person: Jane (a) (b) c (d)")).isEqualTo("d");
        assertThat(SpdxJsonFacts.contact("Person: Jane (a)b)")).isNull();
    }
}
