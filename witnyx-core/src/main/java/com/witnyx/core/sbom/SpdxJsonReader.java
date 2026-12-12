package com.witnyx.core.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.witnyx.core.json.JsonFields;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Reads SPDX 2.x JSON documents. The described package is the product, not a component. */
public final class SpdxJsonReader {

    public Sbom read(JsonNode root, String sha256) {
        String spdxVersion = JsonFields.textOrNull(root, "spdxVersion");
        String specVersion = spdxVersion != null && spdxVersion.startsWith("SPDX-") ? spdxVersion.substring(5) : spdxVersion;

        List<String> tools = new ArrayList<>();
        for (String creator : JsonFields.texts(root.path("creationInfo").path("creators"))) {
            if (creator.startsWith("Tool:")) {
                tools.add(creator.substring("Tool:".length()).trim());
            }
        }

        // Every package is kept, even one whose SPDXID is missing or used twice: a broken SBOM must not hide a
        // package from the checks.
        List<JsonNode> packages = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        for (JsonNode p : root.path("packages")) {
            packages.add(p);
            String id = JsonFields.textOrNull(p, "SPDXID");
            if (id != null) {
                ids.add(id);
            }
        }

        // A set in document order: a list searched for each DESCRIBES relationship took time in proportion to the
        // square of their number (issue #19). The first described package is the product either way.
        Set<String> described = new LinkedHashSet<>(JsonFields.texts(root.path("documentDescribes")));
        Map<String, Set<String>> edges = new LinkedHashMap<>();
        for (JsonNode r : root.path("relationships")) {
            String from = JsonFields.textOrNull(r, "spdxElementId");
            String type = JsonFields.textOrNull(r, "relationshipType");
            String to = JsonFields.textOrNull(r, "relatedSpdxElement");
            if (from == null || type == null || to == null) {
                continue;
            }
            switch (type) {
                case "DESCRIBES" -> {
                    if ("SPDXRef-DOCUMENT".equals(from)) {
                        described.add(to);
                    }
                }
                case "DEPENDS_ON", "CONTAINS", "STATIC_LINK", "DYNAMIC_LINK" ->
                        edges.computeIfAbsent(from, k -> new LinkedHashSet<>()).add(to);
                case "DEPENDENCY_OF", "CONTAINED_BY", "RUNTIME_DEPENDENCY_OF" ->
                        edges.computeIfAbsent(to, k -> new LinkedHashSet<>()).add(from);
                default -> {
                    // other relationship types are not needed
                }
            }
        }
        Map<String, List<String>> dependencies = new LinkedHashMap<>();
        edges.forEach((ref, on) -> dependencies.put(ref, List.copyOf(on)));

        String rootRef = described.stream().filter(ids::contains).findFirst().orElse(null);

        // The product is the first package with the described SPDXID, as in SpdxJsonFacts; any later package with
        // that SPDXID is a component.
        JsonNode rootPackage = null;
        List<Component> components = new ArrayList<>();
        for (JsonNode p : packages) {
            if (rootPackage == null && rootRef != null && rootRef.equals(JsonFields.textOrNull(p, "SPDXID"))) {
                rootPackage = p;
            } else {
                components.add(component(p));
            }
        }

        return new Sbom(
                SbomFormat.SPDX,
                specVersion,
                sha256,
                rootPackage == null ? null : JsonFields.textOrNull(rootPackage, "name"),
                rootPackage == null ? null : JsonFields.textOrNull(rootPackage, "versionInfo"),
                rootRef,
                components,
                dependencies,
                tools,
                SpdxJsonFacts.extract(root, rootRef, edges),
                rootPackage == null ? null : productPurl(rootPackage));
    }

    /** The first purl external reference of the product package that is a package URL, as written. */
    private static String productPurl(JsonNode p) {
        for (JsonNode ref : p.path("externalRefs")) {
            if ("purl".equals(JsonFields.textOrNull(ref, "referenceType"))) {
                String purl = Sbom.purlOrNull(JsonFields.textOrNull(ref, "referenceLocator"));
                if (purl != null) {
                    return purl;
                }
            }
        }
        return null;
    }

    private static Component component(JsonNode p) {
        Purl purl = null;
        PurlQualifiers qualifiers = PurlQualifiers.NONE;
        for (JsonNode ref : p.path("externalRefs")) {
            if ("purl".equals(JsonFields.textOrNull(ref, "referenceType"))) {
                String locator = JsonFields.textOrNull(ref, "referenceLocator");
                purl = Purl.tryParse(locator).orElse(null);
                if (purl != null) {
                    qualifiers = PurlQualifiers.parse(locator);
                    break;
                }
            }
        }

        Map<String, String> hashes = new LinkedHashMap<>();
        for (JsonNode checksum : p.path("checksums")) {
            String algorithm = JsonFields.textOrNull(checksum, "algorithm");
            String value = JsonFields.textOrNull(checksum, "checksumValue");
            if (algorithm != null && value != null) {
                hashes.put(HashAlgorithms.normalize(algorithm), value);
            }
        }

        List<String> licenses = new ArrayList<>();
        String license = meaningful(JsonFields.textOrNull(p, "licenseConcluded"));
        if (license == null) {
            license = meaningful(JsonFields.textOrNull(p, "licenseDeclared"));
        }
        if (license != null) {
            licenses.add(license);
        }

        return new Component(
                JsonFields.textOrNull(p, "SPDXID"),
                JsonFields.textOrNull(p, "name"),
                JsonFields.textOrNull(p, "versionInfo"),
                purl,
                supplier(JsonFields.textOrNull(p, "supplier")),
                licenses,
                hashes,
                qualifiers);
    }

    private static String meaningful(String value) {
        return value == null || value.equals("NOASSERTION") || value.equals("NONE") ? null : value;
    }

    /** SPDX writes suppliers as "Organization: Name", "Person: Name" or "Tool: Name"; anything else is kept whole. */
    private static String supplier(String raw) {
        String value = meaningful(raw);
        if (value == null) {
            return null;
        }
        for (String prefix : List.of("Organization:", "Person:", "Tool:")) {
            if (value.startsWith(prefix)) {
                return value.substring(prefix.length()).trim();
            }
        }
        return value;
    }
}
