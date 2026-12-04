package com.witnyx.core.vex;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonOutput;
import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.Sbom;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Builds the OpenVEX document of {@code witnyx vex export} from the "not affected" entries of .witnyx.yml and the
 * SBOM of the release (Plan X3, decisions 2 to 7).
 * <ul>
 *   <li>An entry is exported only when it makes its findings "not affected" in the report: approved, approved on or
 *       before today, and not expired (the expiry day still counts), as in {@code NotAffectedPolicy}.</li>
 *   <li>It is exported only for the SBOM components it matches: the same package, and the same version when the
 *       entry names one. A component that an earlier entry with the same ID already matches belongs to that entry,
 *       because the first matching entry decides in the report too.</li>
 *   <li>Each statement names the product, with the matched components as subcomponents, never a component alone:
 *       that would say the component is not affected anywhere.</li>
 *   <li>Who assessed or approved an entry is never written: the document is published, and those fields hold
 *       people's names and email addresses. The note becomes the impact statement.</li>
 * </ul>
 * Nothing here reads the network or the clock: the caller passes the time of the run.
 */
public final class OpenVexExport {

    /** The JSON-LD context of OpenVEX v0.2.0, the current version on 2026-12-04. */
    public static final String CONTEXT = "https://openvex.dev/ns/v0.2.0";

    /** Why a pending entry is left out; the summary names it to suggest a review. */
    public static final String PENDING = "pending human review: approvedBy is empty";
    static final String NOT_IN_SBOM = "the component is not in the SBOM";
    static final String EARLIER = "an earlier entry decides for the same vulnerability and component";

    /**
     * The export: the document, or null when no entry applies (an OpenVEX document needs at least one statement);
     * what was exported; and every entry left out, with the reason.
     */
    public record Result(OpenVexDocument document, List<Exported> exported, List<LeftOut> leftOut) {

        public Result {
            exported = List.copyOf(exported);
            leftOut = List.copyOf(leftOut);
        }
    }

    /** One exported statement, for the summary: the ID, the components' package URLs, the justification and note. */
    public record Exported(String id, List<String> components, String justification, String note) {

        public Exported {
            components = List.copyOf(components);
        }
    }

    /** An entry that was not exported: its ID, its component's package URL and why. */
    public record LeftOut(String id, String component, String reason) {
    }

    private OpenVexExport() {
    }

    /**
     * The product's IRI: {@code given} when it is a package URL or an absolute IRI, else the SBOM's own package URL.
     *
     * @throws WitnyxException WX-CONFIG when {@code given} is neither, or nothing is given and the SBOM names no
     *                         package URL for the product
     */
    public static String product(String given, Sbom sbom) {
        if (given != null && !given.isBlank()) {
            String text = given.strip();
            if (isIri(text)) {
                return text;
            }
            throw new WitnyxException(ErrorCode.CONFIG,
                    "--product '" + text + "' is neither a package URL nor an absolute IRI.",
                    "Name the product with its package URL, for example pkg:maven/com.example/my-app@2.4.1, or "
                            + "another absolute IRI such as an https URL.", false);
        }
        if (sbom.productPurl() != null) {
            return sbom.productPurl();
        }
        throw new WitnyxException(ErrorCode.CONFIG, "The SBOM names no package URL for the product itself.",
                "Name the product with --product, for example --product pkg:maven/com.example/my-app@2.4.1.", false);
    }

    private static boolean isIri(String text) {
        if (Purl.tryParse(text).isPresent()) {
            return true;
        }
        if (text.chars().anyMatch(c -> c <= 0x20 || c == 0x7F)) {
            return false;
        }
        try {
            URI uri = new URI(text);
            return uri.isAbsolute() && (uri.isOpaque() || uri.getRawAuthority() != null || uri.getRawPath() != null);
        } catch (URISyntaxException e) {
            return false;
        }
    }

    /**
     * The export of {@code entries}, in their order, for the components of {@code sbom}.
     *
     * @param product the product's IRI, from {@link #product}
     * @param now     the time of the run; its date in UTC is "today"
     * @param tooling the document's {@code tooling}, for example {@code witnyx 0.3.0}
     */
    public static Result of(List<NotAffectedEntry> entries, Sbom sbom, String author, String product, Instant now,
                            String tooling) {
        Objects.requireNonNull(author, "author");
        Objects.requireNonNull(product, "product");
        LocalDate today = LocalDate.ofInstant(now, ZoneOffset.UTC);
        Set<String> claimed = new HashSet<>();
        List<OpenVexDocument.Statement> statements = new ArrayList<>();
        List<Exported> exported = new ArrayList<>();
        List<LeftOut> leftOut = new ArrayList<>();
        for (NotAffectedEntry entry : entries) {
            String component = entry.component().canonical();
            List<String> matched = new ArrayList<>();
            for (String purl : matching(entry, sbom)) {
                if (claimed.add(entry.id().toLowerCase(Locale.ROOT) + " " + purl)) {
                    matched.add(purl);
                }
            }
            String reason = reason(entry, today);
            if (reason == null && matched.isEmpty()) {
                reason = matching(entry, sbom).isEmpty() ? NOT_IN_SBOM : EARLIER;
            }
            if (reason != null) {
                leftOut.add(new LeftOut(entry.id(), component, reason));
                continue;
            }
            statements.add(new OpenVexDocument.Statement(new OpenVexDocument.Vulnerability(entry.id()),
                    entry.approvedOn() + "T00:00:00Z",
                    List.of(new OpenVexDocument.Product(product,
                            matched.stream().map(OpenVexDocument.Subcomponent::new).toList())),
                    "not_affected", entry.justification(), entry.note()));
            exported.add(new Exported(entry.id(), matched, entry.justification(), entry.note()));
        }
        if (statements.isEmpty()) {
            return new Result(null, exported, leftOut);
        }
        String id = "urn:uuid:" + UUID.nameUUIDFromBytes(
                JsonOutput.write(List.of(author, product, statements), true).getBytes(StandardCharsets.UTF_8));
        String timestamp = now.truncatedTo(ChronoUnit.SECONDS).toString();
        return new Result(new OpenVexDocument(CONTEXT, id, author, timestamp, 1, tooling, statements), exported,
                leftOut);
    }

    /** Why the entry does not make a finding "not affected" today; null when it does. */
    private static String reason(NotAffectedEntry entry, LocalDate today) {
        if (!entry.approved() || entry.approvedOn() == null) {
            return PENDING;
        }
        if (entry.approvedOn().isAfter(today)) {
            return "approvedOn " + entry.approvedOn() + " is in the future";
        }
        if (today.isAfter(entry.expires())) {
            return "expired on " + entry.expires();
        }
        return null;
    }

    /** The package URLs of the SBOM components the entry matches, as NotAffectedPolicy matches them, each once. */
    static List<String> matching(NotAffectedEntry entry, Sbom sbom) {
        Set<String> purls = new LinkedHashSet<>();
        for (Component component : sbom.components()) {
            if (component.purl() != null && sameComponent(entry.component(), component.purl())) {
                purls.add(component.purl().canonical());
            }
        }
        return List.copyOf(purls);
    }

    /** Whether {@code purl} is the package {@code wanted} names: any version when it names none. */
    static boolean sameComponent(Purl wanted, Purl purl) {
        return wanted.version() == null
                ? purl.withoutVersion().canonical().equals(wanted.withoutVersion().canonical())
                : purl.canonical().equals(wanted.canonical());
    }
}
