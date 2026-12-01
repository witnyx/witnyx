package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;

import static com.witnyx.core.testing.TestSboms.HASH;
import static com.witnyx.core.testing.TestSboms.facts;
import static com.witnyx.core.testing.TestSboms.factsOf;
import static org.assertj.core.api.Assertions.assertThat;

class CycloneDxXmlFactsTest {

    @Test
    void xmlAndJsonOfTheSameSbomGiveTheSameFacts() {
        assertThat(facts("/sboms/bsi-complete-1.6.xml")).isEqualTo(facts("/sboms/bsi-complete-1.6.json"));
        assertThat(facts("/sboms/cyclonedx-1.6-minimal.xml")).isEqualTo(facts("/sboms/cyclonedx-1.6-minimal.json"));
    }

    @Test
    void readsTheXmlOnlyShapes() {
        SbomFacts facts = factsOf("""
                <?xml version="1.0" encoding="UTF-8"?>
                <bom xmlns="http://cyclonedx.org/schema/bom/1.5" serialNumber="urn:uuid:0d7c6a3e-2b1f-4c8e-9a5d-6e4f3b2a1c0d" version="1">
                  <metadata>
                    <timestamp>2026-11-10T12:00:00Z</timestamp>
                    <authors>
                      <author><name>Build Bot</name><email>build@example.org</email></author>
                    </authors>
                    <component type="application" bom-ref="shop-api">
                      <name>shop-api</name>
                      <version>1.0.0</version>
                    </component>
                    <manufacture>
                      <name>Example GmbH</name>
                      <url>https://example.com</url>
                      <contact><email>psirt@example.com</email></contact>
                    </manufacture>
                  </metadata>
                  <components>
                    <component type="library" bom-ref="vendor-sdk">
                      <author>Vendor Inc. (sdk@vendor.example)</author>
                      <name>vendor-sdk</name>
                      <version>4.2</version>
                      <hashes>
                        <hash alg="SHA-1">da39a3ee5e6b4b0d3255bfef95601890afd80709</hash>
                        <hash alg="SHA-512">cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e</hash>
                      </hashes>
                      <licenses>
                        <license><id>MIT</id></license>
                      </licenses>
                      <cpe>cpe:2.3:a:vendor:sdk:4.2:*:*:*:*:*:*:*</cpe>
                      <swid tagId="example.vendor.sdk-4.2" name="vendor-sdk"/>
                      <externalReferences>
                        <reference type="bom"><url>https://vendor.example/sbom/vendor-sdk-4.2.cdx.xml</url></reference>
                      </externalReferences>
                      <properties>
                        <property name="bsi:component:archive"></property>
                      </properties>
                    </component>
                  </components>
                  <vulnerabilities>
                    <vulnerability><id>CVE-2023-2976</id></vulnerability>
                  </vulnerabilities>
                </bom>
                """);
        ComponentFacts product = facts.components().get(0);
        ComponentFacts sdk = facts.components().get(1);

        assertThat(facts.timestamp()).isEqualTo("2026-11-10T12:00:00Z");
        assertThat(facts.creators()).isEmpty();
        assertThat(facts.creatorFallbacks()).containsExactly("build@example.org");
        assertThat(facts.serialNumber()).isEqualTo("urn:uuid:0d7c6a3e-2b1f-4c8e-9a5d-6e4f3b2a1c0d");
        assertThat(facts.containsVulnerabilities()).isTrue();
        assertThat(product.primary()).isTrue();
        assertThat(product.creatorFallbacks()).containsExactly("psirt@example.com", "https://example.com");
        assertThat(sdk.creatorFallbacks()).containsExactly("Vendor Inc. (sdk@vendor.example)");
        assertThat(sdk.componentSha512()).containsExactly(HASH);
        assertThat(sdk.unmarkedLicenses()).containsExactly("MIT");
        assertThat(sdk.otherIdentifiers()).containsExactly("cpe:2.3:a:vendor:sdk:4.2:*:*:*:*:*:*:*", "example.vendor.sdk-4.2");
        assertThat(sdk.referenced()).isTrue();
        assertThat(sdk.property("bsi:component:archive")).containsExactly(""); // an empty element is kept as ""
        assertThat(sdk.dependenciesListed()).isFalse();
        assertThat(sdk.dependencyCompleteness()).isNull();
    }

    @Test
    void readsACycloneDx14XmlSbom() {
        SbomFacts facts = facts("/sboms/cyclonedx-1.4-tools.xml");

        // No metadata.component, so there is no product; lodash is the only component.
        assertThat(facts.components()).extracting(ComponentFacts::name).containsExactly("lodash");
        assertThat(facts.components()).extracting(ComponentFacts::primary).containsExactly(false);
        assertThat(facts.components().getFirst().otherIdentifiers()).containsExactly("pkg:npm/lodash@4.17.20");
        assertThat(facts.serialNumber()).isNull();
        assertThat(facts.timestamp()).isNull();
        assertThat(facts.creators()).isEmpty();
    }

    @Test
    void visitsTheProductsNestedComponentsLikeTheJsonExtractor() {
        SbomFacts xml = factsOf("""
                <?xml version="1.0" encoding="UTF-8"?>
                <bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
                  <metadata>
                    <component type="application" bom-ref="app">
                      <name>app</name>
                      <version>1</version>
                      <components>
                        <component type="library" bom-ref="app-core">
                          <name>app-core</name>
                          <version>1</version>
                        </component>
                      </components>
                    </component>
                  </metadata>
                  <components>
                    <component type="library" bom-ref="lib">
                      <name>lib</name>
                      <version>1</version>
                    </component>
                  </components>
                </bom>
                """);
        SbomFacts json = factsOf("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"type": "application", "bom-ref": "app", "name": "app", "version": "1",
                     "components": [{"type": "library", "bom-ref": "app-core", "name": "app-core", "version": "1"}]}},
                 "components": [{"type": "library", "bom-ref": "lib", "name": "lib", "version": "1"}]}
                """);

        assertThat(xml.components()).extracting(ComponentFacts::ref).containsExactly("app", "app-core", "lib");
        assertThat(xml).isEqualTo(json);
    }
}
