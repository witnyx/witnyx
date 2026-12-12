package com.witnyx.core.sbom;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.testing.TestResources;
import com.witnyx.core.testing.TestSboms;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.xml.XMLConstants;
import javax.xml.stream.XMLInputFactory;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CycloneDxXmlReaderTest {

    private final CycloneDxXmlReader reader = new CycloneDxXmlReader();

    private Sbom read(String xml) {
        return reader.read(xml.getBytes(StandardCharsets.UTF_8), "bom.xml", "abc");
    }

    private static void assertCode(Runnable call, ErrorCode code) {
        assertThatThrownBy(call::run)
                .isInstanceOfSatisfying(WitnyxException.class, e -> assertThat(e.code()).isEqualTo(code));
    }

    @Test
    void readsTheSameModelAsTheJsonReader() {
        Sbom xml = read(TestResources.text("/sboms/cyclonedx-1.6-minimal.xml"));
        Sbom json = new CycloneDxJsonReader().read(TestResources.json("/sboms/cyclonedx-1.6-minimal.json"), "abc");

        assertThat(xml).isEqualTo(json);
        assertThat(xml.productPurl()).isEqualTo("pkg:maven/com.example/my-app@2.4.1");
    }

    @Test
    void readsTheDistroQualifierBesideThePackageUrl() {
        Sbom sbom = read("""
                <?xml version="1.0" encoding="UTF-8"?>
                <bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
                  <components>
                    <component type="library">
                      <name>openssl</name>
                      <version>3.0.11-1~deb12u2</version>
                      <purl>pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&amp;distro=debian-12</purl>
                    </component>
                  </components>
                </bom>
                """);

        assertThat(sbom.components()).singleElement().satisfies(c -> {
            assertThat(c.purl()).isEqualTo(Purl.parse("pkg:deb/debian/openssl@3.0.11-1~deb12u2"));
            assertThat(c.qualifiers()).isEqualTo(new PurlQualifiers("debian-12", null));
        });
    }

    @Test
    void readsTheCycloneDx14ToolList() {
        Sbom sbom = read(TestResources.text("/sboms/cyclonedx-1.4-tools.xml"));

        assertThat(sbom.specVersion()).isEqualTo("1.4");
        assertThat(sbom.tools()).containsExactly("syft");
        assertThat(sbom.components()).singleElement()
                .satisfies(c -> assertThat(c.purl().canonical()).isEqualTo("pkg:npm/lodash@4.17.20"));
    }

    @Test
    void listsTheProductsOwnPartsLikeTheJsonReader() {
        Sbom xml = read("""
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
                          <purl>pkg:maven/com.example/app-core@1</purl>
                        </component>
                        <component type="library" bom-ref="lib">
                          <name>lib</name>
                          <version>2</version>
                          <purl>pkg:npm/lib@2</purl>
                        </component>
                      </components>
                    </component>
                  </metadata>
                  <components>
                    <component type="library" bom-ref="lib">
                      <name>lib</name>
                      <version>2</version>
                      <purl>pkg:npm/lib@2</purl>
                    </component>
                  </components>
                </bom>
                """);
        Sbom json = TestSboms.sbom("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"type": "application", "bom-ref": "app", "name": "app", "version": "1",
                     "components": [
                         {"type": "library", "bom-ref": "app-core", "name": "app-core", "version": "1",
                          "purl": "pkg:maven/com.example/app-core@1"},
                         {"type": "library", "bom-ref": "lib", "name": "lib", "version": "2", "purl": "pkg:npm/lib@2"}]}},
                 "components": [{"type": "library", "bom-ref": "lib", "name": "lib", "version": "2",
                                 "purl": "pkg:npm/lib@2"}]}
                """);

        assertThat(xml.components()).extracting(Component::ref).containsExactly("lib", "app-core");
        assertThat(xml.components()).isEqualTo(json.components());
    }

    @Test
    void refusesExternalEntities(@TempDir Path dir) throws IOException {
        Path secret = Files.writeString(dir.resolve("secret.txt"), "TOP-SECRET-VALUE");
        String xml = """
                <?xml version="1.0"?>
                <!DOCTYPE bom [<!ENTITY xxe SYSTEM "%s">]>
                <bom xmlns="http://cyclonedx.org/schema/bom/1.6"><components><component type="library"><name>&xxe;</name></component></components></bom>
                """.formatted(secret.toUri());

        assertThatThrownBy(() -> read(xml))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_PARSE);
                    assertThat(e.getMessage()).doesNotContain("TOP-SECRET-VALUE");
                });
    }

    @Test
    void refusesEntityExpansion() {
        String xml = """
                <?xml version="1.0"?>
                <!DOCTYPE bom [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>
                <bom xmlns="http://cyclonedx.org/schema/bom/1.6"><components><component type="library"><name>&b;</name></component></components></bom>
                """;

        assertCode(() -> read(xml), ErrorCode.SBOM_PARSE);
    }

    @Test
    void rejectsXmlThatIsNotACycloneDxBom() {
        assertCode(() -> read("<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"/>"),
                ErrorCode.SBOM_UNSUPPORTED);
    }

    @Test
    void rejectsBrokenXml() {
        assertCode(() -> read("<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"><components>"), ErrorCode.SBOM_PARSE);
    }

    @Test
    void theParserMayFetchNoExternalDtdOrSchema() {
        XMLInputFactory factory = CycloneDxXmlReader.factory();

        assertThat(factory.getProperty(XMLConstants.ACCESS_EXTERNAL_DTD)).isEqualTo("");
        assertThat(factory.getProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA)).isEqualTo("");
        assertThat(factory.getProperty(XMLInputFactory.SUPPORT_DTD)).isEqualTo(false);
        assertThat(factory.getProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES)).isEqualTo(false);
        // The JDK's own limit (100 by default) sits just above ours, so ours decides and gives the message.
        assertThat(String.valueOf(factory.getProperty(CycloneDxXmlReader.JDK_DEPTH_LIMIT))).isEqualTo("257");
    }

    /** A CycloneDX BOM whose root holds {@code levels - 1} nested elements, so the deepest is {@code levels} deep. */
    private static String nested(int levels) {
        return "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\">" + "<x>".repeat(levels - 1)
                + "</x>".repeat(levels - 1) + "</bom>";
    }

    @Test
    void readsElementsNested256LevelsDeep() {
        assertThat(CycloneDxXmlReader.MAX_DEPTH).isEqualTo(256);
        assertThat(read(nested(256)).components()).isEmpty();
    }

    @Test
    void refusesElementsNestedDeeperThan256Levels() {
        for (int levels : new int[] {257, 100_000}) {
            assertThatThrownBy(() -> read(nested(levels)))
                    .isInstanceOfSatisfying(WitnyxException.class, e -> {
                        assertThat(e.code()).isEqualTo(ErrorCode.SBOM_PARSE);
                        assertThat(e.getMessage()).isEqualTo("bom.xml is nested deeper than 256 levels.");
                    });
        }
    }

    private static Sbom read(CycloneDxXmlReader limited, String xml) {
        return limited.read(xml.getBytes(StandardCharsets.UTF_8), "bom.xml", "abc");
    }

    private static final String COMPONENT = """
            <bom xmlns="http://cyclonedx.org/schema/bom/1.6"><components>\
            <component type="%s"><name>%s</name></component></components></bom>""";

    /** Issue #19: 4 elements, the namespace declaration, the type attribute and the name's text are 7 values. */
    @Test
    void refusesMoreValuesThanTheLimit() {
        String xml = COMPONENT.formatted("library", "a");

        assertThat(read(new CycloneDxXmlReader(7, 100), xml).components()).hasSize(1);
        assertThatThrownBy(() -> read(new CycloneDxXmlReader(6, 100), xml))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.SBOM_PARSE);
                    assertThat(e.getMessage()).isEqualTo("bom.xml holds more than 6 elements, attributes and pieces "
                            + "of text, so it was not read.");
                    assertThat(e.hint()).isEqualTo("A real SBOM holds far fewer; check the tool that wrote the file.");
                });
    }

    /** Issue #19: an attribute value, or an element's text summed over its pieces, is at most the limit long. */
    @Test
    void refusesAnAttributeOrATextLongerThanTheLimit() {
        CycloneDxXmlReader limited = new CycloneDxXmlReader(100, 10);
        String tenInTwoPieces = "aaaaa<!-- a comment splits the text -->aaaaa";

        assertThat(read(limited, COMPONENT.formatted("l".repeat(10), tenInTwoPieces)).components())
                .extracting(Component::name).containsExactly("a".repeat(10));
        for (String xml : List.of(COMPONENT.formatted("l".repeat(11), "a"), COMPONENT.formatted("library",
                "a".repeat(11)), COMPONENT.formatted("library", tenInTwoPieces + "a"))) {
            assertThatThrownBy(() -> read(limited, xml)).isInstanceOfSatisfying(WitnyxException.class, e -> {
                assertThat(e.code()).isEqualTo(ErrorCode.SBOM_PARSE);
                assertThat(e.getMessage()).isEqualTo("bom.xml holds a value longer than 10 characters, so it was "
                        + "not read.");
                assertThat(e.hint())
                        .isEqualTo("A real SBOM's values are far shorter; check the tool that wrote the file.");
            });
        }
    }
}
