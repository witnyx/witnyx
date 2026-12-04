package com.witnyx.core.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.witnyx.core.json.JsonFields;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads CycloneDX 1.4–1.6 JSON documents. Nested components are flattened in document order. The product's own
 * parts (metadata.component.components) follow the components, each once (Plan 3B ruling 12).
 */
public final class CycloneDxJsonReader {

    public Sbom read(JsonNode root, String sha256) {
        JsonNode metadata = root.path("metadata");
        JsonNode product = metadata.path("component");

        List<Component> components = new ArrayList<>();
        collect(root.path("components"), components);
        List<Component> parts = new ArrayList<>();
        collect(product.path("components"), parts);

        Map<String, List<String>> dependencies = new LinkedHashMap<>();
        for (JsonNode dependency : root.path("dependencies")) {
            String ref = JsonFields.textOrNull(dependency, "ref");
            if (ref != null) {
                dependencies.put(ref, JsonFields.texts(dependency.path("dependsOn")));
            }
        }

        return new Sbom(
                SbomFormat.CYCLONEDX,
                JsonFields.textOrNull(root, "specVersion"),
                sha256,
                JsonFields.textOrNull(product, "name"),
                JsonFields.textOrNull(product, "version"),
                JsonFields.textOrNull(product, "bom-ref"),
                ProductParts.join(components, parts),
                dependencies,
                tools(metadata.path("tools")),
                CycloneDxJsonFacts.extract(root, dependencies),
                Sbom.purlOrNull(JsonFields.textOrNull(product, "purl")));
    }

    private static void collect(JsonNode array, List<Component> out) {
        for (JsonNode node : array) {
            out.add(component(node));
            collect(node.path("components"), out);
        }
    }

    private static Component component(JsonNode node) {
        String supplier = JsonFields.textOrNull(node.path("supplier"), "name");
        if (supplier == null) {
            supplier = JsonFields.textOrNull(node, "publisher");
        }

        List<String> licenses = new ArrayList<>();
        for (JsonNode choice : node.path("licenses")) {
            String expression = JsonFields.textOrNull(choice, "expression");
            if (expression != null) {
                licenses.add(expression);
                continue;
            }
            JsonNode license = choice.path("license");
            String id = JsonFields.textOrNull(license, "id");
            String name = JsonFields.textOrNull(license, "name");
            if (id != null) {
                licenses.add(id);
            } else if (name != null) {
                licenses.add(name);
            }
        }

        Map<String, String> hashes = new LinkedHashMap<>();
        for (JsonNode hash : node.path("hashes")) {
            String algorithm = JsonFields.textOrNull(hash, "alg");
            String content = JsonFields.textOrNull(hash, "content");
            if (algorithm != null && content != null) {
                hashes.put(HashAlgorithms.normalize(algorithm), content);
            }
        }

        String purl = JsonFields.textOrNull(node, "purl");
        Purl parsed = Purl.tryParse(purl).orElse(null);
        return new Component(
                JsonFields.textOrNull(node, "bom-ref"),
                JsonFields.textOrNull(node, "name"),
                JsonFields.textOrNull(node, "version"),
                parsed,
                supplier,
                licenses,
                hashes,
                parsed == null ? PurlQualifiers.NONE : PurlQualifiers.parse(purl));
    }

    /** CycloneDX 1.4 uses an array of tools; 1.5+ uses {"components": [...], "services": [...]}. */
    private static List<String> tools(JsonNode tools) {
        List<String> names = new ArrayList<>();
        if (tools.isArray()) {
            addNames(tools, names);
        } else if (tools.isObject()) {
            addNames(tools.path("components"), names);
            addNames(tools.path("services"), names);
        }
        return names;
    }

    private static void addNames(JsonNode tools, List<String> names) {
        for (JsonNode tool : tools) {
            String name = JsonFields.textOrNull(tool, "name");
            if (name != null) {
                names.add(name);
            }
        }
    }
}
