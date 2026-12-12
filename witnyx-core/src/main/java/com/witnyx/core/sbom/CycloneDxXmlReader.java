package com.witnyx.core.sbom;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;

import javax.xml.XMLConstants;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import java.io.ByteArrayInputStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads CycloneDX 1.4–1.6 XML into the same model as {@link CycloneDxJsonReader}. DTDs and entity references are
 * refused, so a hostile SBOM can neither read local files nor expand entities.
 */
public final class CycloneDxXmlReader {

    private static final String NAMESPACE_PREFIX = "http://cyclonedx.org/schema/bom/";

    private final long maxValues;
    private final int maxValueLength;

    /** Reads at most {@link SbomLoader#MAX_VALUES} values of at most {@link SbomLoader#MAX_VALUE_LENGTH} characters. */
    public CycloneDxXmlReader() {
        this(SbomLoader.MAX_VALUES, SbomLoader.MAX_VALUE_LENGTH);
    }

    /** With other limits on the SBOM's values (issue #19). */
    CycloneDxXmlReader(long maxValues, int maxValueLength) {
        this.maxValues = maxValues;
        this.maxValueLength = maxValueLength;
    }

    public Sbom read(byte[] bytes, String sourceName, String sha256) {
        XmlNode root = parse(bytes, sourceName);
        if (!"bom".equals(root.name()) || root.namespace() == null || !root.namespace().startsWith(NAMESPACE_PREFIX)) {
            throw new WitnyxException(ErrorCode.SBOM_UNSUPPORTED,
                    sourceName + " is XML but not a CycloneDX BOM.",
                    "Supported formats: CycloneDX 1.4–1.6 (JSON or XML) and SPDX 2.2/2.3 JSON.", false);
        }
        XmlNode metadata = root.child("metadata");
        XmlNode product = metadata.child("component");
        List<Component> components = new ArrayList<>();
        collect(root.child("components"), components);
        List<Component> parts = new ArrayList<>();
        collect(product.child("components"), parts);
        Map<String, List<String>> dependencies = new LinkedHashMap<>();
        for (XmlNode dependency : root.child("dependencies").children("dependency")) {
            String ref = dependency.attribute("ref");
            if (ref == null) {
                continue;
            }
            List<String> on = new ArrayList<>();
            for (XmlNode target : dependency.children("dependency")) {
                String targetRef = target.attribute("ref");
                if (targetRef != null) {
                    on.add(targetRef);
                }
            }
            dependencies.put(ref, on);
        }
        return new Sbom(
                SbomFormat.CYCLONEDX,
                root.namespace().substring(NAMESPACE_PREFIX.length()),
                sha256,
                product.childText("name"),
                product.childText("version"),
                product.attribute("bom-ref"),
                ProductParts.join(components, parts),
                dependencies,
                tools(metadata.child("tools")),
                CycloneDxXmlFacts.extract(root, dependencies),
                Sbom.purlOrNull(product.childText("purl")));
    }

    private static void collect(XmlNode container, List<Component> out) {
        for (XmlNode node : container.children("component")) {
            out.add(component(node));
            collect(node.child("components"), out);
        }
    }

    private static Component component(XmlNode node) {
        String supplier = node.child("supplier").childText("name");
        if (supplier == null) {
            supplier = node.childText("publisher");
        }
        List<String> licenses = new ArrayList<>();
        for (XmlNode choice : node.child("licenses").children()) {
            if (choice.name().equals("expression") && choice.text() != null) {
                licenses.add(choice.text());
            } else if (choice.name().equals("license")) {
                String id = choice.childText("id");
                String name = choice.childText("name");
                if (id != null) {
                    licenses.add(id);
                } else if (name != null) {
                    licenses.add(name);
                }
            }
        }
        Map<String, String> hashes = new LinkedHashMap<>();
        for (XmlNode hash : node.child("hashes").children("hash")) {
            String algorithm = hash.attribute("alg");
            if (algorithm != null && hash.text() != null) {
                hashes.put(HashAlgorithms.normalize(algorithm), hash.text());
            }
        }
        String purl = node.childText("purl");
        Purl parsed = Purl.tryParse(purl).orElse(null);
        return new Component(
                node.attribute("bom-ref"),
                node.childText("name"),
                node.childText("version"),
                parsed,
                supplier,
                licenses,
                hashes,
                parsed == null ? PurlQualifiers.NONE : PurlQualifiers.parse(purl));
    }

    /** CycloneDX 1.4 lists {@code <tool>} elements; 1.5+ uses {@code <components>} and {@code <services>}. */
    private static List<String> tools(XmlNode tools) {
        List<String> names = new ArrayList<>();
        tools.children("tool").forEach(t -> addName(t, names));
        tools.child("components").children("component").forEach(t -> addName(t, names));
        tools.child("services").children("service").forEach(t -> addName(t, names));
        return names;
    }

    private static void addName(XmlNode tool, List<String> names) {
        String name = tool.childText("name");
        if (name != null) {
            names.add(name);
        }
    }

    /** The deepest element nesting read (Plan 4A ruling 10); a CycloneDX SBOM needs far fewer levels. */
    static final int MAX_DEPTH = 256;
    /** The JDK's own nesting limit: 100 in JDK 25's conf/jaxp.properties, and a system property can change it. */
    static final String JDK_DEPTH_LIMIT = "jdk.xml.maxElementDepth";

    /**
     * A StAX factory with no DTD, no external entity, and no external DTD or schema to fetch (Plan 4A ruling 10).
     * The JDK's own depth limit is set one level above {@link #MAX_DEPTH}: the limit is then the same on every JDK and
     * whatever the system properties say, and {@link #parse} reports it in its own words. Package-private for tests.
     */
    static XMLInputFactory factory() {
        XMLInputFactory factory = XMLInputFactory.newDefaultFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        factory.setProperty(XMLInputFactory.IS_NAMESPACE_AWARE, true);
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        factory.setProperty(JDK_DEPTH_LIMIT, MAX_DEPTH + 1);
        return factory;
    }

    /**
     * Builds the document's tree as it reads it, counting its elements, attributes, namespace declarations and pieces
     * of text, and the characters of each attribute value and of each element's text: past a limit it stops, so the
     * tree never holds more (issue #19).
     */
    private XmlNode parse(byte[] bytes, String sourceName) {
        XMLStreamReader reader = null;
        try {
            reader = factory().createXMLStreamReader(new ByteArrayInputStream(bytes));
            Deque<Builder> open = new ArrayDeque<>();
            XmlNode root = null;
            long values = 0;
            while (reader.hasNext()) {
                switch (reader.next()) {
                    case XMLStreamConstants.DTD -> throw new XMLStreamException("DOCTYPE declarations are not allowed");
                    case XMLStreamConstants.ENTITY_REFERENCE ->
                            throw new XMLStreamException("Entity references are not allowed");
                    case XMLStreamConstants.START_ELEMENT -> {
                        if (open.size() == MAX_DEPTH) {
                            throw new WitnyxException(ErrorCode.SBOM_PARSE,
                                    sourceName + " is nested deeper than " + MAX_DEPTH + " levels.",
                                    "A CycloneDX SBOM needs far fewer levels; check the tool that wrote the file.",
                                    false);
                        }
                        values += 1 + reader.getAttributeCount() + reader.getNamespaceCount();
                        if (values > maxValues) {
                            throw tooManyValues(sourceName);
                        }
                        Map<String, String> attributes = new LinkedHashMap<>();
                        for (int i = 0; i < reader.getAttributeCount(); i++) {
                            String value = reader.getAttributeValue(i);
                            if (value.length() > maxValueLength) {
                                throw SbomLoader.valueTooLong(sourceName, maxValueLength);
                            }
                            attributes.put(reader.getAttributeLocalName(i), value);
                        }
                        open.push(new Builder(reader.getLocalName(), reader.getNamespaceURI(), attributes));
                    }
                    case XMLStreamConstants.CHARACTERS, XMLStreamConstants.CDATA -> {
                        if (!open.isEmpty()) {
                            if (++values > maxValues) {
                                throw tooManyValues(sourceName);
                            }
                            StringBuilder text = open.peek().text;
                            if ((long) text.length() + reader.getTextLength() > maxValueLength) {
                                throw SbomLoader.valueTooLong(sourceName, maxValueLength);
                            }
                            text.append(reader.getTextCharacters(), reader.getTextStart(), reader.getTextLength());
                        }
                    }
                    case XMLStreamConstants.END_ELEMENT -> {
                        XmlNode node = open.pop().build();
                        if (open.isEmpty()) {
                            root = node;
                        } else {
                            open.peek().children.add(node);
                        }
                    }
                    default -> {
                        // comments, processing instructions and whitespace outside elements are ignored
                    }
                }
            }
            if (root == null) {
                throw new XMLStreamException("The document has no root element");
            }
            return root;
        } catch (XMLStreamException e) {
            throw new WitnyxException(ErrorCode.SBOM_PARSE, sourceName + " is not valid XML: " + e.getMessage(),
                    "Check that the file is a complete CycloneDX XML document.", false, e);
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (XMLStreamException ignored) {
                    // nothing to release beyond the in-memory stream
                }
            }
        }
    }

    private WitnyxException tooManyValues(String sourceName) {
        return SbomLoader.tooManyValues(sourceName + " holds more than " + SbomLoader.count(maxValues)
                + " elements, attributes and pieces of text, so it was not read.");
    }

    private static final class Builder {

        final String name;
        final String namespace;
        final Map<String, String> attributes;
        final StringBuilder text = new StringBuilder();
        final List<XmlNode> children = new ArrayList<>();

        Builder(String name, String namespace, Map<String, String> attributes) {
            this.name = name;
            this.namespace = namespace == null || namespace.isEmpty() ? null : namespace;
            this.attributes = attributes;
        }

        XmlNode build() {
            String trimmed = text.toString().trim();
            return new XmlNode(name, namespace, attributes, trimmed.isEmpty() ? null : trimmed, children);
        }
    }
}
