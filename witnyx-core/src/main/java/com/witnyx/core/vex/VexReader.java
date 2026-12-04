package com.witnyx.core.vex;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonFields;
import com.witnyx.core.sbom.Purl;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads a supplier's VEX document: OpenVEX (v0.2.0, and the older form whose vulnerability and products are plain
 * texts), or a CycloneDX BOM in JSON with a {@code vulnerabilities} list (Plan X3, decisions 11 and 13; the formats
 * as checked on 2026-12-04). It only reads: {@link VexImport} decides what becomes an entry.
 * <ul>
 *   <li>OpenVEX: one claim for each product, or for each subcomponent when the product lists any. A product or
 *       subcomponent is named by a package URL in {@code @id}, or else in {@code identifiers.purl}.</li>
 *   <li>CycloneDX: one claim for each {@code affects} item. Its {@code ref} names a component of the same BOM that
 *       has a package URL, is a package URL itself, or is a BOM-Link whose bom-ref part is either. An item with
 *       {@code versions} is not resolved: evaluating version ranges is out of scope.</li>
 * </ul>
 * A document that cannot be read is WX-CONFIG: the operator names the file, so it is an argument that is wrong.
 */
public final class VexReader {

    static final String NO_PURL = "names no package URL for the component";
    static final String NO_VULNERABILITY = "names no vulnerability";
    static final String NO_PRODUCT = "names no product";
    static final String NO_AFFECTS = "names no affected component";
    static final String VERSIONS = "lists versions or version ranges, which are not imported";

    private static final String OPENVEX_CONTEXT = "https://openvex.dev/ns";
    private static final String HINT = "Pass an OpenVEX document, or a CycloneDX BOM in JSON with a vulnerabilities "
            + "list.";
    private static final String BOM_LINK = "urn:cdx:";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private VexReader() {
    }

    /**
     * The document in {@code bytes}; {@code sourceName} names it in messages.
     *
     * @throws WitnyxException WX-CONFIG when it is empty, XML, not JSON, or neither format
     */
    public static VexDocument read(byte[] bytes, String sourceName) {
        String text = new String(bytes, StandardCharsets.UTF_8);
        if (!text.isEmpty() && text.charAt(0) == 0xFEFF) {
            text = text.substring(1);
        }
        if (text.isBlank()) {
            throw error(sourceName + " is empty.");
        }
        if (text.stripLeading().startsWith("<")) {
            throw error(sourceName + " is XML; only JSON VEX documents are read.");
        }
        JsonNode root;
        try {
            root = MAPPER.readTree(text);
        } catch (IOException e) {
            throw new WitnyxException(ErrorCode.CONFIG, sourceName + " is not valid JSON: "
                    + firstLine(e.getMessage()), HINT, false, e);
        }
        if (root == null || !root.isObject()) {
            throw error(sourceName + " is not a JSON object.");
        }
        String context = JsonFields.textOrNull(root, "@context");
        if (context != null && context.startsWith(OPENVEX_CONTEXT)) {
            return openVex(root);
        }
        if ("CycloneDX".equals(JsonFields.textOrNull(root, "bomFormat"))) {
            return cycloneDx(root);
        }
        throw error(sourceName + " is neither an OpenVEX document (an @context under " + OPENVEX_CONTEXT
                + ") nor a CycloneDX BOM.");
    }

    private static VexDocument openVex(JsonNode root) {
        Instant documentTime = instant(JsonFields.textOrNull(root, "timestamp"));
        List<VexClaim> claims = new ArrayList<>();
        int index = 0;
        for (JsonNode statement : root.path("statements")) {
            JsonNode vulnerability = statement.path("vulnerability");
            String name = vulnerability.isTextual() ? blankToNull(vulnerability.asText())
                    : JsonFields.textOrNull(vulnerability, "name");
            String status = JsonFields.textOrNull(statement, "status");
            String justification = JsonFields.textOrNull(statement, "justification");
            String detail = JsonFields.textOrNull(statement, "impact_statement");
            Instant time = first(instant(JsonFields.textOrNull(statement, "last_updated")),
                    instant(JsonFields.textOrNull(statement, "timestamp")), documentTime);
            List<VexClaim> made = new ArrayList<>();
            for (JsonNode product : statement.path("products")) {
                String productPurl = purlOf(product);
                String productName = productPurl != null ? productPurl : label(product);
                JsonNode subcomponents = product.path("subcomponents");
                if (subcomponents.isArray() && !subcomponents.isEmpty()) {
                    for (JsonNode subcomponent : subcomponents) {
                        String purl = purlOf(subcomponent);
                        made.add(new VexClaim(index, name, status, justification, detail, time, purl, productName,
                                purl != null ? purl : label(subcomponent), purl != null ? null : NO_PURL));
                    }
                } else {
                    made.add(new VexClaim(index, name, status, justification, detail, time, productPurl, null,
                            productName, productPurl != null ? null : NO_PURL));
                }
            }
            if (made.isEmpty()) {
                made.add(new VexClaim(index, name, status, justification, detail, time, null, null, null,
                        NO_PRODUCT));
            }
            for (VexClaim claim : made) {
                claims.add(name == null && claim.problem() == null ? withProblem(claim, NO_VULNERABILITY) : claim);
            }
            index++;
        }
        return new VexDocument(VexDocument.Format.OPENVEX, JsonFields.textOrNull(root, "@id"),
                JsonFields.textOrNull(root, "author"), claims);
    }

    /** A product or subcomponent's package URL: a plain text, {@code @id}, or {@code identifiers.purl}. */
    private static String purlOf(JsonNode component) {
        if (component.isTextual()) {
            return purlOrNull(component.asText());
        }
        String id = purlOrNull(JsonFields.textOrNull(component, "@id"));
        return id != null ? id : purlOrNull(JsonFields.textOrNull(component.path("identifiers"), "purl"));
    }

    /** How a product or subcomponent without a package URL is named: its ID, a CPE, or a fixed phrase. */
    private static String label(JsonNode component) {
        if (component.isTextual()) {
            return blankToNull(component.asText());
        }
        JsonNode identifiers = component.path("identifiers");
        for (String text : new String[] {JsonFields.textOrNull(component, "@id"),
                JsonFields.textOrNull(identifiers, "cpe23"), JsonFields.textOrNull(identifiers, "cpe22")}) {
            if (text != null) {
                return text;
            }
        }
        return "a component named by hashes only";
    }

    private static VexDocument cycloneDx(JsonNode root) {
        JsonNode metadata = root.path("metadata");
        Instant documentTime = instant(JsonFields.textOrNull(metadata, "timestamp"));
        Map<String, String> purls = new HashMap<>();
        collect(metadata.path("component"), purls);
        for (JsonNode component : root.path("components")) {
            collect(component, purls);
        }
        List<VexClaim> claims = new ArrayList<>();
        int index = 0;
        for (JsonNode vulnerability : root.path("vulnerabilities")) {
            String id = JsonFields.textOrNull(vulnerability, "id");
            JsonNode analysis = vulnerability.path("analysis");
            String state = JsonFields.textOrNull(analysis, "state");
            String justification = JsonFields.textOrNull(analysis, "justification");
            String detail = JsonFields.textOrNull(analysis, "detail");
            Instant time = first(instant(JsonFields.textOrNull(analysis, "lastUpdated")),
                    instant(JsonFields.textOrNull(analysis, "firstIssued")),
                    instant(JsonFields.textOrNull(vulnerability, "updated")),
                    instant(JsonFields.textOrNull(vulnerability, "published")), documentTime);
            List<VexClaim> made = new ArrayList<>();
            for (JsonNode affects : vulnerability.path("affects")) {
                String ref = JsonFields.textOrNull(affects, "ref");
                String purl = ref == null ? null : resolve(ref, purls);
                String subject = purl != null ? purl : ref;
                JsonNode versions = affects.path("versions");
                String problem = versions.isArray() && !versions.isEmpty() ? VERSIONS : purl == null ? NO_PURL : null;
                made.add(new VexClaim(index, id, state, justification, detail, time,
                        problem == null ? purl : null, null, subject, problem));
            }
            if (made.isEmpty()) {
                made.add(new VexClaim(index, id, state, justification, detail, time, null, null, null, NO_AFFECTS));
            }
            for (VexClaim claim : made) {
                claims.add(id == null && claim.problem() == null ? withProblem(claim, NO_VULNERABILITY) : claim);
            }
            index++;
        }
        return new VexDocument(VexDocument.Format.CYCLONEDX, JsonFields.textOrNull(root, "serialNumber"),
                cycloneDxAuthor(metadata), claims);
    }

    /** bom-ref → package URL for a component and every component nested in it. */
    private static void collect(JsonNode component, Map<String, String> purls) {
        String ref = JsonFields.textOrNull(component, "bom-ref");
        String purl = purlOrNull(JsonFields.textOrNull(component, "purl"));
        if (ref != null && purl != null) {
            purls.putIfAbsent(ref, purl);
        }
        for (JsonNode nested : component.path("components")) {
            collect(nested, purls);
        }
    }

    /**
     * The package URL an {@code affects} reference names: a component of this BOM, the reference itself, or the
     * bom-ref part of a BOM-Link ({@code urn:cdx:serial/version#bom-ref}, percent-encoded); null when none is.
     */
    private static String resolve(String ref, Map<String, String> purls) {
        String purl = purls.containsKey(ref) ? purls.get(ref) : purlOrNull(ref);
        if (purl != null || !ref.startsWith(BOM_LINK) || ref.indexOf('#') < 0) {
            return purl;
        }
        String part;
        try {
            part = URLDecoder.decode(ref.substring(ref.indexOf('#') + 1).replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
        return purls.containsKey(part) ? purls.get(part) : purlOrNull(part);
    }

    /** The manufacturer, supplier or first author named in CycloneDX metadata, or the product's own; else null. */
    private static String cycloneDxAuthor(JsonNode metadata) {
        JsonNode product = metadata.path("component");
        JsonNode authors = metadata.path("authors");
        for (String name : new String[] {JsonFields.textOrNull(metadata.path("manufacturer"), "name"),
                JsonFields.textOrNull(metadata.path("supplier"), "name"),
                authors.isArray() && !authors.isEmpty() ? JsonFields.textOrNull(authors.get(0), "name") : null,
                JsonFields.textOrNull(product.path("manufacturer"), "name"),
                JsonFields.textOrNull(product.path("supplier"), "name")}) {
            if (name != null) {
                return name;
            }
        }
        return null;
    }

    private static VexClaim withProblem(VexClaim claim, String problem) {
        return new VexClaim(claim.index(), claim.vulnerability(), claim.status(), claim.justification(),
                claim.detail(), claim.timestamp(), claim.purl(), claim.product(), claim.subject(), problem);
    }

    /** {@code text} without surrounding spaces when it is a package URL; null otherwise. */
    private static String purlOrNull(String text) {
        if (text == null) {
            return null;
        }
        String stripped = text.strip();
        return Purl.tryParse(stripped).isPresent() ? stripped : null;
    }

    /**
     * An ISO 8601 date and time, with an offset or in UTC, or a date at the start of its day in UTC; null for
     * anything else, a date that does not exist included.
     */
    static Instant instant(String text) {
        if (text == null) {
            return null;
        }
        try {
            return OffsetDateTime.parse(text).toInstant();
        } catch (DateTimeParseException e) {
            // try the shorter forms
        }
        try {
            return LocalDateTime.parse(text).toInstant(ZoneOffset.UTC);
        } catch (DateTimeParseException e) {
            // try a date alone
        }
        try {
            return LocalDate.parse(text).atStartOfDay(ZoneOffset.UTC).toInstant();
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static Instant first(Instant... instants) {
        for (Instant instant : instants) {
            if (instant != null) {
                return instant;
            }
        }
        return null;
    }

    private static String blankToNull(String text) {
        return text == null || text.isBlank() ? null : text.strip();
    }

    private static String firstLine(String message) {
        if (message == null) {
            return "unreadable";
        }
        int newline = message.indexOf('\n');
        return newline < 0 ? message : message.substring(0, newline);
    }

    private static WitnyxException error(String message) {
        return new WitnyxException(ErrorCode.CONFIG, message, HINT, false);
    }
}
