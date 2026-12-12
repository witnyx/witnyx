package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class XmlNodeTest {

    @Test
    void theAttributesAreACopyThatCannotChange() {
        Map<String, String> attributes = new LinkedHashMap<>(Map.of("bom-ref", " a "));
        XmlNode node = new XmlNode("component", null, attributes, null, List.of());
        attributes.put("bom-ref", "b");

        assertThat(node.attribute("bom-ref")).isEqualTo("a");
        assertThat(node.attribute("type")).isNull();
        assertThatThrownBy(() -> node.attributes().put("type", "library"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    /**
     * Issue #19: an immutable map probes slot after slot for names that share a hash code, so 131,072 attributes
     * took about half a minute to keep and look up. A hash map keeps them in a tree.
     */
    @Test
    void attributesWhoseNamesShareAHashCodeAreKeptAndLookedUpInTimeInProportionToThem() {
        List<String> names = CollidingStrings.of(17);
        Map<String, String> attributes = new LinkedHashMap<>();
        names.forEach(name -> attributes.put(name, name));

        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> {
            XmlNode node = new XmlNode("component", null, attributes, null, List.of());
            assertThat(names).allMatch(name -> name.equals(node.attribute(name)));
        });
    }
}
