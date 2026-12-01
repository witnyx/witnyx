package com.witnyx.core.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.witnyx.core.json.JsonFields;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Fills {@link SbomFacts} from CycloneDX 1.4–1.6 JSON, at the locations in R1's CycloneDX JSON column. */
final class CycloneDxJsonFacts {

    private CycloneDxJsonFacts() {
    }

    /** @param dependencies the reader's dependency map (ref → dependsOn); its keys are the refs with an entry */
    static SbomFacts extract(JsonNode root, Map<String, List<String>> dependencies) {
        JsonNode metadata = root.path("metadata");
        List<String> creators = new ArrayList<>();
        addContacts(metadata.path("manufacturer"), creators);
        List<String> creatorFallbacks = new ArrayList<>();
        for (JsonNode author : metadata.path("authors")) {
            ComponentFacts.Builder.add(creatorFallbacks, JsonFields.textOrNull(author, "email"));
        }

        CycloneDxGraph graph = new CycloneDxGraph(dependencies.keySet());
        boolean vulnerabilities = root.path("vulnerabilities").size() > 0;
        for (JsonNode composition : root.path("compositions")) {
            if (composition.path("vulnerabilities").size() > 0) {
                vulnerabilities = true;
            }
            String aggregate = JsonFields.textOrNull(composition, "aggregate");
            if (aggregate == null) {
                continue;
            }
            JsonFields.texts(composition.path("dependencies")).forEach(ref -> graph.dependency(ref, aggregate));
            JsonFields.texts(composition.path("assemblies")).forEach(ref -> graph.assembly(ref, aggregate));
        }

        List<ComponentFacts> components = new ArrayList<>();
        JsonNode product = metadata.path("component");
        if (product.isObject()) {
            ComponentFacts.Builder builder = component(product, true, graph);
            addContacts(metadata.path("manufacture"), builder.creatorFallbacks);
            components.add(builder.build());
            collect(product.path("components"), components, graph); // the product's own parts
        }
        collect(root.path("components"), components, graph);

        return new SbomFacts(JsonFields.textOrNull(metadata, "timestamp"), creators, creatorFallbacks,
                JsonFields.textOrNull(root, "serialNumber"), vulnerabilities, components,
                tools(metadata.path("tools")));
    }

    private static void collect(JsonNode array, List<ComponentFacts> out, CycloneDxGraph graph) {
        for (JsonNode node : array) {
            out.add(component(node, false, graph).build());
            collect(node.path("components"), out, graph);
        }
    }

    private static ComponentFacts.Builder component(JsonNode node, boolean primary, CycloneDxGraph graph) {
        ComponentFacts.Builder b = new ComponentFacts.Builder();
        b.ref = JsonFields.textOrNull(node, "bom-ref");
        b.primary = primary;
        b.name = JsonFields.textOrNull(node, "name");
        b.version = JsonFields.textOrNull(node, "version");
        addContacts(node.path("manufacturer"), b.creators);
        for (JsonNode author : node.path("authors")) {
            ComponentFacts.Builder.add(b.creatorFallbacks, JsonFields.textOrNull(author, "email"));
        }
        ComponentFacts.Builder.add(b.creatorFallbacks, JsonFields.textOrNull(node, "author"));

        for (JsonNode property : node.path("properties")) {
            String name = JsonFields.textOrNull(property, "name");
            if (name != null && name.startsWith("bsi:")) {
                JsonNode value = property.get("value");
                b.property(name, value != null && value.isTextual() ? value.asText().trim() : "");
            }
        }

        b.dependenciesListed = graph.listed(b.ref);
        b.dependencyCompleteness = graph.completeness(b.ref, node.path("components").size() > 0);

        for (JsonNode choice : node.path("licenses")) {
            String expression = JsonFields.textOrNull(choice, "expression");
            if (expression != null) {
                b.license(expression, JsonFields.textOrNull(choice, "acknowledgement"));
                continue;
            }
            JsonNode license = choice.path("license");
            String id = JsonFields.textOrNull(license, "id");
            if (id != null) {
                b.license(id, JsonFields.textOrNull(license, "acknowledgement"));
            }
        }

        b.componentSha512.addAll(sha512(node.path("hashes")));
        for (JsonNode reference : node.path("externalReferences")) {
            b.externalReference(JsonFields.textOrNull(reference, "type"), JsonFields.textOrNull(reference, "url"),
                    sha512(reference.path("hashes")));
        }

        b.purl(JsonFields.textOrNull(node, "purl"));
        b.cpe(JsonFields.textOrNull(node, "cpe"));
        b.swidTagId(JsonFields.textOrNull(node.path("swid"), "tagId"));
        return b;
    }

    /**
     * The tools that made the SBOM, in document order: the CycloneDX 1.4 metadata.tools array, or
     * metadata.tools.components from 1.5 on. Services are not generators, and an entry without a name is skipped.
     */
    private static List<SbomFacts.Tool> tools(JsonNode tools) {
        List<SbomFacts.Tool> out = new ArrayList<>();
        for (JsonNode tool : tools.isArray() ? tools : tools.path("components")) {
            String name = JsonFields.textOrNull(tool, "name");
            if (name != null) {
                out.add(new SbomFacts.Tool(JsonFields.textOrNull(tool, "vendor"),
                        JsonFields.textOrNull(tool, "group"), name, JsonFields.textOrNull(tool, "version")));
            }
        }
        return out;
    }

    /** Contact emails of an organizational entity, then its urls (CycloneDX 1.6 manufacturer shape). */
    private static void addContacts(JsonNode entity, List<String> out) {
        for (JsonNode contact : entity.path("contact")) {
            ComponentFacts.Builder.add(out, JsonFields.textOrNull(contact, "email"));
        }
        out.addAll(JsonFields.texts(entity.path("url")));
    }

    /** Hash contents whose algorithm is exactly "SHA-512" (R1: algorithm strings are exact). */
    private static List<String> sha512(JsonNode hashes) {
        List<String> out = new ArrayList<>();
        for (JsonNode hash : hashes) {
            if ("SHA-512".equals(JsonFields.textOrNull(hash, "alg"))) {
                ComponentFacts.Builder.add(out, JsonFields.textOrNull(hash, "content"));
            }
        }
        return out;
    }
}
