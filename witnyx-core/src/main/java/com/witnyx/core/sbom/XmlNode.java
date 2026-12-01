package com.witnyx.core.sbom;

import java.util.List;
import java.util.Map;

/**
 * A small read-only XML element: local name, namespace URI, attributes, trimmed text (null when blank) and child
 * elements. Built by {@link CycloneDxXmlReader}; missing children are {@link #MISSING}, never null.
 */
record XmlNode(String name, String namespace, Map<String, String> attributes, String text, List<XmlNode> children) {

    static final XmlNode MISSING = new XmlNode("", null, Map.of(), null, List.of());

    XmlNode {
        attributes = Map.copyOf(attributes);
        children = List.copyOf(children);
    }

    /** The first child element with this local name, or {@link #MISSING}. */
    XmlNode child(String localName) {
        return children.stream().filter(c -> c.name.equals(localName)).findFirst().orElse(MISSING);
    }

    /** Every child element with this local name, in document order. */
    List<XmlNode> children(String localName) {
        return children.stream().filter(c -> c.name.equals(localName)).toList();
    }

    /** The trimmed text of the first child with this local name; null when it is missing or blank. */
    String childText(String localName) {
        return child(localName).text();
    }

    /** A trimmed attribute value; null when it is missing or blank. */
    String attribute(String localName) {
        String value = attributes.get(localName);
        return value == null || value.isBlank() ? null : value.trim();
    }
}
