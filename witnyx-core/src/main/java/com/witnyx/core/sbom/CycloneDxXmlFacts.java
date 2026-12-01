package com.witnyx.core.sbom;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Fills {@link SbomFacts} from CycloneDX 1.4–1.6 XML, at the locations in R1's CycloneDX XML column. Elements are
 * matched by local name, so every namespace version reads the same way.
 */
final class CycloneDxXmlFacts {

    private CycloneDxXmlFacts() {
    }

    /** @param dependencies the reader's dependency map (ref → dependsOn); its keys are the refs with an entry */
    static SbomFacts extract(XmlNode root, Map<String, List<String>> dependencies) {
        XmlNode metadata = root.child("metadata");
        List<String> creators = new ArrayList<>();
        addContacts(metadata.child("manufacturer"), creators);
        List<String> creatorFallbacks = new ArrayList<>();
        for (XmlNode author : metadata.child("authors").children("author")) {
            ComponentFacts.Builder.add(creatorFallbacks, author.childText("email"));
        }

        CycloneDxGraph graph = new CycloneDxGraph(dependencies.keySet());
        boolean vulnerabilities = !root.child("vulnerabilities").children("vulnerability").isEmpty();
        for (XmlNode composition : root.child("compositions").children("composition")) {
            if (!composition.child("vulnerabilities").children("vulnerability").isEmpty()) {
                vulnerabilities = true;
            }
            String aggregate = composition.childText("aggregate");
            if (aggregate == null) {
                continue;
            }
            for (XmlNode dependency : composition.child("dependencies").children("dependency")) {
                graph.dependency(dependency.attribute("ref"), aggregate);
            }
            for (XmlNode assembly : composition.child("assemblies").children("assembly")) {
                graph.assembly(assembly.attribute("ref"), aggregate);
            }
        }

        List<ComponentFacts> components = new ArrayList<>();
        XmlNode product = metadata.child("component");
        if (!product.name().isEmpty()) {
            ComponentFacts.Builder builder = component(product, true, graph);
            addContacts(metadata.child("manufacture"), builder.creatorFallbacks);
            components.add(builder.build());
            collect(product.child("components"), components, graph); // the product's own parts
        }
        collect(root.child("components"), components, graph);

        return new SbomFacts(metadata.childText("timestamp"), creators, creatorFallbacks,
                root.attribute("serialNumber"), vulnerabilities, components, tools(metadata.child("tools")));
    }

    private static void collect(XmlNode container, List<ComponentFacts> out, CycloneDxGraph graph) {
        for (XmlNode node : container.children("component")) {
            out.add(component(node, false, graph).build());
            collect(node.child("components"), out, graph);
        }
    }

    private static ComponentFacts.Builder component(XmlNode node, boolean primary, CycloneDxGraph graph) {
        ComponentFacts.Builder b = new ComponentFacts.Builder();
        b.ref = node.attribute("bom-ref");
        b.primary = primary;
        b.name = node.childText("name");
        b.version = node.childText("version");
        addContacts(node.child("manufacturer"), b.creators);
        for (XmlNode author : node.child("authors").children("author")) {
            ComponentFacts.Builder.add(b.creatorFallbacks, author.childText("email"));
        }
        // The deprecated free-text <author> is a direct child; <authors>/<author> elements are grandchildren.
        ComponentFacts.Builder.add(b.creatorFallbacks, node.childText("author"));

        for (XmlNode property : node.child("properties").children("property")) {
            String name = property.attribute("name");
            if (name != null && name.startsWith("bsi:")) {
                b.property(name, property.text() == null ? "" : property.text());
            }
        }

        b.dependenciesListed = graph.listed(b.ref);
        b.dependencyCompleteness = graph.completeness(b.ref,
                !node.child("components").children("component").isEmpty());

        for (XmlNode choice : node.child("licenses").children()) {
            if (choice.name().equals("expression") && choice.text() != null) {
                b.license(choice.text(), choice.attribute("acknowledgement"));
            } else if (choice.name().equals("license")) {
                String id = choice.childText("id");
                if (id != null) {
                    b.license(id, choice.attribute("acknowledgement"));
                }
            }
        }

        b.componentSha512.addAll(sha512(node.child("hashes")));
        for (XmlNode reference : node.child("externalReferences").children("reference")) {
            b.externalReference(reference.attribute("type"), reference.childText("url"),
                    sha512(reference.child("hashes")));
        }

        b.purl(node.childText("purl"));
        b.cpe(node.childText("cpe"));
        b.swidTagId(node.child("swid").attribute("tagId"));
        return b;
    }

    /** The same tools as the JSON extractor: {@code <tool>} elements (1.4), then {@code <components>} (1.5 on). */
    private static List<SbomFacts.Tool> tools(XmlNode tools) {
        List<XmlNode> entries = new ArrayList<>(tools.children("tool"));
        entries.addAll(tools.child("components").children("component"));
        List<SbomFacts.Tool> out = new ArrayList<>();
        for (XmlNode tool : entries) {
            String name = tool.childText("name");
            if (name != null) {
                out.add(new SbomFacts.Tool(tool.childText("vendor"), tool.childText("group"), name,
                        tool.childText("version")));
            }
        }
        return out;
    }

    /** Contact emails of an organizational entity, then its urls, in the same order as the JSON extractor. */
    private static void addContacts(XmlNode entity, List<String> out) {
        for (XmlNode contact : entity.children("contact")) {
            ComponentFacts.Builder.add(out, contact.childText("email"));
        }
        for (XmlNode url : entity.children("url")) {
            ComponentFacts.Builder.add(out, url.text());
        }
    }

    private static List<String> sha512(XmlNode hashes) {
        List<String> out = new ArrayList<>();
        for (XmlNode hash : hashes.children("hash")) {
            if ("SHA-512".equals(hash.attribute("alg"))) {
                ComponentFacts.Builder.add(out, hash.text());
            }
        }
        return out;
    }
}
