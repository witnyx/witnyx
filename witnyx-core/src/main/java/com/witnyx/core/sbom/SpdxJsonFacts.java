package com.witnyx.core.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.witnyx.core.json.JsonFields;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Fills {@link SbomFacts} from SPDX 2.3 JSON, at the locations in R1's SPDX 2.3 column. The TR maps SPDX 3.0.1 only,
 * so every location here is our proposal (R1 basis PROP). Files are not components (R1 Q8).
 */
final class SpdxJsonFacts {

    /** Agent strings longer than this are not parsed: SBOMs are untrusted input. */
    private static final int MAX_AGENT_LENGTH = 4096;
    private static final String FILENAME = "bsi:component:filename";
    private static final List<String> VCS_PREFIXES = List.of("git+", "hg+", "svn+", "bzr+");

    private SpdxJsonFacts() {
    }

    /**
     * @param rootRef the described package, as found by {@link SpdxJsonReader}; null when there is none
     * @param edges   the reader's edge map: package → the elements it depends on or contains (NONE and NOASSERTION
     *                included); its keys are the packages with at least one outgoing edge (R1 Q6)
     */
    static SbomFacts extract(JsonNode root, String rootRef, Map<String, Set<String>> edges) {
        JsonNode creationInfo = root.path("creationInfo");
        List<String> creators = new ArrayList<>();
        List<SbomFacts.Tool> tools = new ArrayList<>();
        for (String creator : JsonFields.texts(creationInfo.path("creators"))) {
            ComponentFacts.Builder.add(creators, contact(creator));
            SbomFacts.Tool tool = tool(creator);
            if (tool != null) {
                tools.add(tool);
            }
        }

        Set<String> withOutgoingEdge = edges.keySet();

        JsonNode product = null;
        List<JsonNode> others = new ArrayList<>();
        for (JsonNode p : root.path("packages")) {
            // Like the reader, keep a package whose SPDXID is missing or used twice.
            String id = JsonFields.textOrNull(p, "SPDXID");
            if (product == null && rootRef != null && rootRef.equals(id)) {
                product = p;
            } else {
                others.add(p);
            }
        }
        List<ComponentFacts> components = new ArrayList<>();
        if (product != null) {
            components.add(component(product, true, withOutgoingEdge));
        }
        for (JsonNode p : others) {
            components.add(component(p, false, withOutgoingEdge));
        }

        return new SbomFacts(JsonFields.textOrNull(creationInfo, "created"), creators, List.of(),
                JsonFields.textOrNull(root, "documentNamespace"), false, components, tools);
    }

    /** The contact in "Person: Name (contact)" or "Organization: Name (contact)"; null for tools and anything else. */
    static String contact(String agent) {
        if (agent == null || agent.length() > MAX_AGENT_LENGTH) {
            return null;
        }
        int start;
        if (agent.startsWith("Person:")) {
            start = "Person:".length();
        } else if (agent.startsWith("Organization:")) {
            start = "Organization:".length();
        } else {
            return null;
        }
        // Linear hand parse of "^(Person|Organization):\s*(.*?)\s*\(([^()]*)\)\s*$" (no backtracking).
        int end = agent.length();
        while (end > start && isRegexWhitespace(agent.charAt(end - 1))) {
            end--;
        }
        if (end <= start || agent.charAt(end - 1) != ')') {
            return null;
        }
        int open = agent.lastIndexOf('(', end - 1);
        if (open < start) {
            return null;
        }
        String contact = agent.substring(open + 1, end - 1);
        if (contact.indexOf(')') >= 0) {
            return null;
        }
        for (int i = start; i < open; i++) {
            char c = agent.charAt(i);
            if (c == '\n' || c == '\r' || c == '\u0085' || c == '\u2028' || c == '\u2029') {
                return null; // "." in the original pattern did not match line terminators
            }
        }
        contact = contact.trim();
        return contact.isEmpty() ? null : contact;
    }

    /**
     * A "Tool: name-version" creator (SPDX 2.3 clause 6.8) as a tool; null for any other creator. The version is the
     * part after the last "-" when that part starts with a digit; otherwise the whole value is the name.
     */
    static SbomFacts.Tool tool(String agent) {
        if (agent == null || agent.length() > MAX_AGENT_LENGTH || !agent.startsWith("Tool:")) {
            return null;
        }
        String value = agent.substring("Tool:".length()).trim();
        if (value.isEmpty()) {
            return null;
        }
        int dash = value.lastIndexOf('-');
        boolean versioned = dash > 0 && dash < value.length() - 1
                && value.charAt(dash + 1) >= '0' && value.charAt(dash + 1) <= '9';
        return versioned
                ? new SbomFacts.Tool(null, null, value.substring(0, dash), value.substring(dash + 1))
                : new SbomFacts.Tool(null, null, value, null);
    }

    private static boolean isRegexWhitespace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == 0x0B || c == '\f' || c == '\r';
    }

    private static ComponentFacts component(JsonNode p, boolean primary, Set<String> withOutgoingEdge) {
        ComponentFacts.Builder b = new ComponentFacts.Builder();
        b.ref = JsonFields.textOrNull(p, "SPDXID");
        b.primary = primary;
        b.name = JsonFields.textOrNull(p, "name");
        b.version = JsonFields.textOrNull(p, "versionInfo");
        // R1: only an email address counts in originator; a URL counts only as the homepage. A value without "://"
        // can never pass isUrl, so Task 6's isEmail alone decides whether a kept originator contact counts.
        String originator = contact(JsonFields.textOrNull(p, "originator"));
        if (originator != null && !originator.contains("://")) {
            b.creators.add(originator);
        }
        String homepage = JsonFields.textOrNull(p, "homepage");
        if (!noAssertion(homepage)) {
            b.creators.add(homepage);
        }

        String fileName = JsonFields.textOrNull(p, "packageFileName");
        if (fileName != null) {
            b.property(FILENAME, fileName);
        }
        for (JsonNode annotation : p.path("annotations")) {
            String comment = JsonFields.textOrNull(annotation, "comment");
            if (!"OTHER".equals(JsonFields.textOrNull(annotation, "annotationType")) || comment == null) {
                continue;
            }
            int eq = comment.indexOf('=');
            if (comment.startsWith("bsi:") && eq > 0) {
                String property = comment.substring(0, eq).trim();
                // packageFileName is the SPDX field for the file name; an annotation only fills its gap, so the
                // filename field never sees two values for one package.
                if (fileName == null || !property.equals(FILENAME)) {
                    b.property(property, comment.substring(eq + 1).trim());
                }
            }
        }

        b.dependenciesListed = b.ref != null && withOutgoingEdge.contains(b.ref);
        b.dependencyCompleteness = ComponentFacts.NOT_EXPRESSIBLE;

        ComponentFacts.Builder.add(b.concludedLicenses, JsonFields.textOrNull(p, "licenseConcluded"));
        ComponentFacts.Builder.add(b.declaredLicenses, JsonFields.textOrNull(p, "licenseDeclared"));
        for (JsonNode checksum : p.path("checksums")) {
            if ("SHA512".equals(JsonFields.textOrNull(checksum, "algorithm"))) {
                ComponentFacts.Builder.add(b.distributionSha512, JsonFields.textOrNull(checksum, "checksumValue"));
            }
        }

        String download = JsonFields.textOrNull(p, "downloadLocation");
        if (!noAssertion(download)) {
            boolean vcs = VCS_PREFIXES.stream().anyMatch(download::startsWith);
            boolean sourcePackage = "SOURCE".equals(JsonFields.textOrNull(p, "primaryPackagePurpose"));
            // A source package's download is its source code, not a deployable form.
            if (vcs || sourcePackage) {
                b.sourceUris.add(download);
            } else {
                b.deployableUris.add(download);
            }
        }

        for (JsonNode ref : p.path("externalRefs")) {
            String type = JsonFields.textOrNull(ref, "referenceType");
            String locator = JsonFields.textOrNull(ref, "referenceLocator");
            switch (type == null ? "" : type) {
                case "purl" -> b.purl(locator);
                case "cpe22Type", "cpe23Type" -> b.cpe(locator);
                case "swid" -> b.swidTagId(locator);
                default -> {
                    // other reference types are not identifiers
                }
            }
        }
        return b.build();
    }

    private static boolean noAssertion(String value) {
        return value == null || value.equals("NONE") || value.equals("NOASSERTION");
    }
}
