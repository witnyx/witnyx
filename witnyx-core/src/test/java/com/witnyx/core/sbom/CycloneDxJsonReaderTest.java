package com.witnyx.core.sbom;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CycloneDxJsonReaderTest {

    private final CycloneDxJsonReader reader = new CycloneDxJsonReader();

    private Sbom minimal() {
        return reader.read(TestResources.json("/sboms/cyclonedx-1.6-minimal.json"), "abc");
    }

    @Test
    void readsProductAndFlattensNestedComponents() {
        Sbom sbom = minimal();

        assertThat(sbom.format()).isEqualTo(SbomFormat.CYCLONEDX);
        assertThat(sbom.specVersion()).isEqualTo("1.6");
        assertThat(sbom.sha256()).isEqualTo("abc");
        assertThat(sbom.productName()).isEqualTo("my-app");
        assertThat(sbom.productVersion()).isEqualTo("2.4.1");
        assertThat(sbom.rootRef()).isEqualTo("pkg:maven/com.example/my-app@2.4.1");
        assertThat(sbom.productPurl()).isEqualTo("pkg:maven/com.example/my-app@2.4.1");
        assertThat(sbom.components()).extracting(Component::name).containsExactly("log4j-core", "nested-lib", "core");
        assertThat(sbom.tools()).containsExactly("cyclonedx-maven-plugin");
    }

    @Test
    void readsComponentDetails() {
        Sbom sbom = minimal();
        Component log4j = sbom.components().getFirst();

        assertThat(log4j.purl().canonical()).isEqualTo("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
        assertThat(log4j.supplier()).isEqualTo("The Apache Software Foundation");
        assertThat(log4j.hashes()).containsEntry("SHA-512", "abc123");
        assertThat(log4j.licenses()).containsExactly("Apache-2.0");
        assertThat(sbom.components().get(1).purl()).isNull();
        assertThat(sbom.components().get(2).licenses()).containsExactly("MIT OR Apache-2.0");
    }

    @Test
    void readsDependencies() {
        assertThat(minimal().dependencies()).containsEntry(
                "pkg:maven/com.example/my-app@2.4.1",
                List.of("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:npm/%40angular/core@17.0.0"));
    }

    @Test
    void readsTheOlderToolsArray() {
        Sbom sbom = reader.read(TestResources.json("/sboms/cyclonedx-1.4-tools-array.json"), "x");

        assertThat(sbom.specVersion()).isEqualTo("1.4");
        assertThat(sbom.tools()).containsExactly("syft");
        assertThat(sbom.components()).hasSize(1);
    }

    private Sbom read(String json) throws Exception {
        return reader.read(new ObjectMapper().readTree(json), "abc");
    }

    @Test
    void readsLicenceNamesPublishersAndServiceTools() throws Exception {
        Sbom sbom = read("""
                {"bomFormat": "CycloneDX", "specVersion": "1.5",
                 "metadata": {"tools": {"components": [{"name": "cdxgen"}], "services": [{"name": "sbom-service"}]}},
                 "components": [{"type": "library", "name": "custom", "version": "1", "publisher": "ACME",
                                 "licenses": [{"license": {"name": "Custom licence"}}]}]}
                """);

        assertThat(sbom.tools()).containsExactly("cdxgen", "sbom-service");
        assertThat(sbom.components().getFirst().supplier()).isEqualTo("ACME");
        assertThat(sbom.components().getFirst().licenses()).containsExactly("Custom licence");
    }

    @Test
    void readsTheDistroAndEpochQualifiersBesideThePackageUrl() throws Exception {
        Sbom sbom = read("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "components": [
                   {"type": "library", "name": "openssl-libs", "version": "1:1.1.1k-9.el8_7",
                    "purl": "pkg:rpm/redhat/openssl-libs@1.1.1k-9.el8_7?arch=x86_64&epoch=1&distro=rhel-8.7"},
                   {"type": "library", "name": "a", "version": "1", "purl": "pkg:npm/a@1"}]}
                """);

        assertThat(sbom.components()).extracting(Component::qualifiers)
                .containsExactly(new PurlQualifiers("rhel-8.7", "1"), PurlQualifiers.NONE);
        assertThat(sbom.components().getFirst().purl())
                .isEqualTo(Purl.parse("pkg:rpm/redhat/openssl-libs@1.1.1k-9.el8_7"));
    }

    @Test
    void readsADocumentWithoutMetadata() throws Exception {
        Sbom sbom = read("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "components": [{"type": "library", "name": "a", "version": "1"}]}
                """);

        assertThat(sbom.productName()).isNull();
        assertThat(sbom.rootRef()).isNull();
        assertThat(sbom.productPurl()).isNull();
        assertThat(sbom.tools()).isEmpty();
        assertThat(sbom.components()).extracting(Component::name).containsExactly("a");
    }

    @Test
    void keepsTheProductPurlAsWrittenWithItsQualifiersAndDropsOneThatIsNoPackageUrl() throws Exception {
        Sbom image = read("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"name": "app", "purl": " pkg:oci/app@sha256%3Aabc?repository_url=ghcr.io/acme/app "}},
                 "components": [{"type": "library", "name": "a", "version": "1"}]}
                """);
        Sbom broken = read("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"name": "app", "purl": "not a package URL"}},
                 "components": [{"type": "library", "name": "a", "version": "1"}]}
                """);

        assertThat(image.productPurl()).isEqualTo("pkg:oci/app@sha256%3Aabc?repository_url=ghcr.io/acme/app");
        assertThat(broken.productPurl()).isNull();
    }

    @Test
    void listsTheProductsOwnPartsAfterTheComponentsEachOnce() throws Exception {
        Sbom sbom = read("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1",
                     "components": [
                         {"bom-ref": "app-core", "name": "app-core", "version": "1",
                          "purl": "pkg:maven/com.example/app-core@1",
                          "components": [{"bom-ref": "app-util", "name": "app-util", "version": "1",
                                          "purl": "pkg:maven/com.example/app-util@1"}]},
                         {"bom-ref": "lib", "name": "lib", "version": "2", "purl": "pkg:npm/lib@2"},
                         {"bom-ref": "lib-x64", "name": "lib", "version": "2", "purl": "pkg:npm/lib@2?arch=x64"}]}},
                 "components": [{"bom-ref": "lib", "name": "lib", "version": "2", "purl": "pkg:npm/lib@2"}]}
                """);

        // The components first, then the product's parts depth first (Plan 3B ruling 12). "lib" is listed already
        // by its bom-ref, and "lib-x64" by its package URL, which drops qualifiers.
        assertThat(sbom.components()).extracting(Component::ref).containsExactly("lib", "app-core", "app-util");
        assertThat(sbom.components()).extracting(c -> c.purl().canonical()).containsExactly(
                "pkg:npm/lib@2", "pkg:maven/com.example/app-core@1", "pkg:maven/com.example/app-util@1");
    }
}
