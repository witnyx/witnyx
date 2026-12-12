package com.witnyx.core.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class SpdxJsonReaderTest {

    private final Sbom sbom = new SpdxJsonReader().read(TestResources.json("/sboms/spdx-2.3-github.json"), "abc");

    @Test
    void readsDocumentAndProduct() {
        assertThat(sbom.format()).isEqualTo(SbomFormat.SPDX);
        assertThat(sbom.specVersion()).isEqualTo("2.3");
        assertThat(sbom.productName()).isEqualTo("com.github.example/my-app");
        assertThat(sbom.productVersion()).isNull();
        assertThat(sbom.rootRef()).isEqualTo("SPDXRef-com.github.example-my-app");
        assertThat(sbom.productPurl()).isEqualTo("pkg:github/example/my-app");
        assertThat(sbom.tools()).containsExactly("protobom-v0.0.0", "GitHub.com-Dependency-Graph");
    }

    @Test
    void excludesTheProductFromComponents() {
        assertThat(sbom.components()).extracting(Component::name)
                .containsExactly("npm:lodash", "maven:org.apache.logging.log4j:log4j-core");
    }

    @Test
    void readsComponentDetails() {
        Component lodash = sbom.components().getFirst();
        Component log4j = sbom.components().get(1);

        assertThat(lodash.purl()).isEqualTo(Purl.parse("pkg:npm/lodash@4.17.20"));
        assertThat(lodash.version()).isEqualTo("4.17.20");
        assertThat(lodash.supplier()).isEqualTo("OpenJS Foundation");
        assertThat(lodash.licenses()).containsExactly("MIT");
        assertThat(lodash.hashes()).containsEntry("SHA-512", "def456");
        assertThat(log4j.licenses()).containsExactly("Apache-2.0");
        assertThat(log4j.supplier()).isNull();
    }

    @Test
    void readsDependenciesInBothDirections() {
        assertThat(sbom.dependencies()).containsEntry(
                "SPDXRef-com.github.example-my-app",
                List.of("SPDXRef-npm-lodash-4.17.20", "SPDXRef-maven-log4j-core-2.14.1"));
    }

    private static final String SMALL_SPDX = """
            {
              "spdxVersion": "SPDX-2.3",
              "SPDXID": "SPDXRef-DOCUMENT",
              "name": "small",
              "documentDescribes": ["SPDXRef-app"],
              "packages": [
                {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0"},
                {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": "1",
                 "supplier": "Organization: ACME", "licenseConcluded": "NONE", "licenseDeclared": "NOASSERTION",
                 "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                   "referenceLocator": "not-a-purl"}]},
                {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "2", "supplier": "ACME: Widgets Ltd"}
              ],
              "relationships": [
                {"spdxElementId": "SPDXRef-a", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-b"},
                {"spdxElementId": "SPDXRef-b", "relationshipType": "DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-a"}
              ]
            }
            """;

    private static Sbom read(String json) throws Exception {
        return new SpdxJsonReader().read(new ObjectMapper().readTree(json), "abc");
    }

    private static Component named(Sbom sbom, String name) {
        return sbom.components().stream().filter(c -> c.name().equals(name)).findFirst().orElseThrow();
    }

    @Test
    void findsTheProductThroughDocumentDescribes() throws Exception {
        Sbom sbom = read(SMALL_SPDX);

        assertThat(sbom.productName()).isEqualTo("app");
        assertThat(sbom.rootRef()).isEqualTo("SPDXRef-app");
        assertThat(sbom.components()).extracting(Component::name).containsExactly("a", "b");
    }

    @Test
    void keepsAnEdgeStatedInBothDirectionsOnce() throws Exception {
        assertThat(read(SMALL_SPDX).dependencies().get("SPDXRef-a")).containsExactly("SPDXRef-b");
    }

    @Test
    void cutsOnlyRealSupplierPrefixes() throws Exception {
        Sbom sbom = read(SMALL_SPDX);

        assertThat(named(sbom, "a").supplier()).isEqualTo("ACME");
        assertThat(named(sbom, "b").supplier()).isEqualTo("ACME: Widgets Ltd");
    }

    @Test
    void treatsNoneAndNoAssertionAsNoLicence() throws Exception {
        assertThat(named(read(SMALL_SPDX), "a").licenses()).isEmpty();
    }

    @Test
    void readsTheQualifiersOfThePackageUrlItUses() throws Exception {
        Sbom sbom = read("""
                {
                  "spdxVersion": "SPDX-2.3",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "packages": [
                    {"SPDXID": "SPDXRef-a", "name": "openssl", "versionInfo": "3.0.11-1~deb12u2",
                     "externalRefs": [
                       {"referenceType": "purl", "referenceLocator": "not-a-purl?distro=debian-11"},
                       {"referenceType": "purl",
                        "referenceLocator": "pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12"}]},
                    {"SPDXID": "SPDXRef-b", "name": "b", "versionInfo": "2"}
                  ]
                }
                """);

        assertThat(named(sbom, "openssl").qualifiers()).isEqualTo(new PurlQualifiers("debian-12", null));
        assertThat(named(sbom, "b").qualifiers()).isEqualTo(PurlQualifiers.NONE);
    }

    @Test
    void leavesAnUnparseablePurlOut() throws Exception {
        assertThat(named(read(SMALL_SPDX), "a").purl()).isNull();
    }

    @Test
    void treatsEveryPackageAsAComponentWhenNothingIsDescribed() throws Exception {
        Sbom sbom = read(SMALL_SPDX.replace("\"documentDescribes\": [\"SPDXRef-app\"],", ""));

        assertThat(sbom.productName()).isNull();
        assertThat(sbom.rootRef()).isNull();
        assertThat(sbom.productPurl()).isNull();
        assertThat(sbom.components()).extracting(Component::name).containsExactly("app", "a", "b");
    }

    // An SPDXID must be unique and present, but a broken SBOM must not hide a package from the checks.
    private static final String BROKEN_IDS_SPDX = """
            {
              "spdxVersion": "SPDX-2.3",
              "SPDXID": "SPDXRef-DOCUMENT",
              "documentDescribes": ["SPDXRef-app"],
              "packages": [
                {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0"},
                {"SPDXID": "SPDXRef-lib", "name": "log4j-core", "versionInfo": "2.14.1",
                 "externalRefs": [{"referenceType": "purl",
                                   "referenceLocator": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]},
                {"SPDXID": "SPDXRef-lib", "name": "commons-text", "versionInfo": "1.10.0"},
                {"name": "no-id", "versionInfo": "3"},
                {"SPDXID": "SPDXRef-app", "name": "hidden-as-product", "versionInfo": "4"}
              ]
            }
            """;

    @Test
    void keepsEveryPackageThatSharesAnSpdxId() throws Exception {
        Sbom sbom = read(BROKEN_IDS_SPDX);

        assertThat(sbom.components()).extracting(Component::name).contains("log4j-core", "commons-text");
        assertThat(named(sbom, "log4j-core").purl()).isNotNull();
    }

    @Test
    void keepsAPackageWithoutAnSpdxId() throws Exception {
        assertThat(named(read(BROKEN_IDS_SPDX), "no-id").ref()).isNull();
    }

    @Test
    void takesTheFirstPackageWithTheDescribedIdAsTheProduct() throws Exception {
        Sbom sbom = read(BROKEN_IDS_SPDX);

        assertThat(sbom.productName()).isEqualTo("app");
        assertThat(sbom.components()).extracting(Component::name)
                .containsExactly("log4j-core", "commons-text", "no-id", "hidden-as-product");
    }

    @Test
    void theFactsListTheSamePackagesAsTheReader() throws Exception {
        Sbom sbom = read(BROKEN_IDS_SPDX);

        assertThat(sbom.facts().components()).extracting(ComponentFacts::name)
                .containsExactly("app", "log4j-core", "commons-text", "no-id", "hidden-as-product");
    }

    /**
     * Issue #19: each DESCRIBES relationship searched the list of described elements, so 150,000 of them took about
     * half a minute.
     */
    @Test
    void describedElementsAreKeptInTimeInProportionToThem() throws Exception {
        int count = 150_000;
        StringBuilder json = new StringBuilder("""
                {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "documentDescribes": ["SPDXRef-0"],
                 "packages": [{"SPDXID": "SPDXRef-149999", "name": "app"}, {"SPDXID": "SPDXRef-lib", "name": "lib"}],
                 "relationships": [""");
        for (int i = 0; i < count; i++) {
            json.append(i == 0 ? "" : ",").append("{\"spdxElementId\": \"SPDXRef-DOCUMENT\", ")
                    .append("\"relationshipType\": \"DESCRIBES\", \"relatedSpdxElement\": \"SPDXRef-")
                    .append(i).append("\"}");
        }
        JsonNode root = new ObjectMapper().readTree(json.append("]}").toString());

        Sbom read = assertTimeoutPreemptively(Duration.ofSeconds(5), () -> new SpdxJsonReader().read(root, "abc"));

        assertThat(read.rootRef()).isEqualTo("SPDXRef-149999");
        assertThat(read.productName()).isEqualTo("app");
        assertThat(read.components()).extracting(Component::name).containsExactly("lib");
    }
}
