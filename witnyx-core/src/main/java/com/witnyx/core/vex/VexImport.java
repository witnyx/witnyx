package com.witnyx.core.vex;

import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.Sbom;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Decides which statements of a supplier's VEX document become pending "not affected" entries in .witnyx.yml
 * (Plan X3, decisions 8 and 11 to 15). It never approves: every entry has {@code approvedBy} and
 * {@code approvedOn} empty, for a person to fill in.
 * <ul>
 *   <li>A claim is about the components of the SBOM it matches, as {@code NotAffectedPolicy} matches them, and an
 *       entry names the version the SBOM ships: a claim without a version is about each version in the SBOM
 *       (decision 14). An approved entry without a version would also cover a later version that is affected.</li>
 *   <li>Claims about the same vulnerability (in any letter case) and shipped component are one group, and the
 *       latest claim decides: by timestamp, then by place in the document. The others are skipped.</li>
 *   <li>Only {@code not_affected} is imported, with a justification an entry can hold: OpenVEX's own, or the
 *       closest OpenVEX justification to CycloneDX's ({@link #CYCLONEDX_JUSTIFICATIONS}; no official mapping
 *       exists, so the note keeps the original label). A statement with only a reason in words is skipped: import
 *       never chooses a justification.</li>
 *   <li>Only components in the SBOM are imported, and never one that an entry of .witnyx.yml for the same
 *       vulnerability already covers.</li>
 *   <li>{@code assessedBy} names the supplier and the format; the note says where the statement came from and
 *       keeps the supplier's reason, at most {@link #NOTE_LIMIT} characters in all.</li>
 * </ul>
 */
public final class VexImport {

    /** The longest note an imported entry gets. */
    public static final int NOTE_LIMIT = 500;
    private static final int AUTHOR_LIMIT = 100;

    static final String SUPERSEDED = "a later statement about the same vulnerability and component replaces it";
    static final String NO_JUSTIFICATION = "it gives no justification, only a reason in words; add the entry by hand "
            + "if a person agrees";
    static final String NOT_IN_SBOM = "the component is not in the SBOM";

    /** The closest OpenVEX justification to each CycloneDX one (Plan X3, decision 12). */
    public static final Map<String, String> CYCLONEDX_JUSTIFICATIONS = cycloneDxJustifications();

    /** The pending entries to add, in document order, and every claim that was skipped, with the reason. */
    public record Plan(List<NotAffectedEntry> entries, List<Skipped> skipped) {

        public Plan {
            entries = List.copyOf(entries);
            skipped = List.copyOf(skipped);
        }
    }

    /**
     * A claim that does not become an entry: its vulnerability, how the document names the component, and why. The
     * first two are outside text and may be null.
     */
    public record Skipped(String id, String component, String reason) {
    }

    private VexImport() {
    }

    private static Map<String, String> cycloneDxJustifications() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("code_not_present", "vulnerable_code_not_present");
        map.put("code_not_reachable", "vulnerable_code_not_in_execute_path");
        map.put("requires_dependency", "component_not_present");
        map.put("requires_configuration", "vulnerable_code_cannot_be_controlled_by_adversary");
        map.put("requires_environment", "vulnerable_code_cannot_be_controlled_by_adversary");
        map.put("protected_by_compiler", "inline_mitigations_already_exist");
        map.put("protected_at_runtime", "inline_mitigations_already_exist");
        map.put("protected_at_perimeter", "inline_mitigations_already_exist");
        map.put("protected_by_mitigating_control", "inline_mitigations_already_exist");
        return Map.copyOf(map);
    }

    /**
     * The plan for {@code document}.
     *
     * @param fileName the VEX file's name, as the note names it
     * @param existing the entries .witnyx.yml has now
     * @param expires  the expiry of every new entry
     */
    public static Plan plan(VexDocument document, String fileName, Sbom sbom, List<NotAffectedEntry> existing,
                            LocalDate expires) {
        List<Skipped> skipped = new ArrayList<>();
        Map<String, List<VexClaim>> groups = new LinkedHashMap<>();
        for (VexClaim claim : document.claims()) {
            if (claim.problem() != null) {
                skipped.add(new Skipped(claim.vulnerability(), claim.subject(), claim.problem()));
            } else {
                Purl purl = Purl.parse(claim.purl());
                List<String> shipped = shipped(purl, sbom);
                if (shipped.isEmpty()) {
                    group(groups, claim, purl.canonical());
                }
                for (String component : shipped) {
                    group(groups, pinned(claim, component), component);
                }
            }
        }
        List<NotAffectedEntry> entries = new ArrayList<>();
        for (List<VexClaim> group : groups.values()) {
            List<VexClaim> ordered = new ArrayList<>(group);
            ordered.sort(Comparator.comparing(VexClaim::timestamp, Comparator.nullsFirst(Comparator.naturalOrder()))
                    .thenComparingInt(VexClaim::index));
            VexClaim latest = ordered.getLast();
            for (VexClaim earlier : ordered.subList(0, ordered.size() - 1)) {
                skipped.add(new Skipped(earlier.vulnerability(), earlier.subject(), SUPERSEDED));
            }
            String reason = reason(latest, document.format(), sbom, existing);
            if (reason != null) {
                skipped.add(new Skipped(latest.vulnerability(), latest.subject(), reason));
            } else {
                entries.add(entry(latest, document, fileName, expires));
            }
        }
        return new Plan(entries, skipped);
    }

    /**
     * Adds {@code claim} to the group of its vulnerability and {@code component}. One statement that names a component
     * twice, such as by package URLs that differ only in their qualifiers or once with and once without a version,
     * says one thing about it: the first naming stands for all, and none is skipped.
     */
    private static void group(Map<String, List<VexClaim>> groups, VexClaim claim, String component) {
        String key = claim.vulnerability().toLowerCase(Locale.ROOT) + " " + component;
        List<VexClaim> group = groups.computeIfAbsent(key, k -> new ArrayList<>());
        if (group.stream().noneMatch(c -> c.index() == claim.index())) {
            group.add(claim);
        }
    }

    /** The package URLs of the SBOM components that {@code purl} names, canonical, in SBOM order, each once. */
    private static List<String> shipped(Purl purl, Sbom sbom) {
        Set<String> found = new LinkedHashSet<>();
        for (Component component : sbom.components()) {
            if (component.purl() != null && OpenVexExport.sameComponent(purl, component.purl())) {
                found.add(component.purl().canonical());
            }
        }
        return List.copyOf(found);
    }

    /** {@code claim} about the component the SBOM ships, which the entry and the messages then name. */
    private static VexClaim pinned(VexClaim claim, String component) {
        return new VexClaim(claim.index(), claim.vulnerability(), claim.status(), claim.justification(),
                claim.detail(), claim.timestamp(), component, claim.product(), component, claim.problem());
    }

    /** Why the claim does not become an entry; null when it does. */
    private static String reason(VexClaim claim, VexDocument.Format format, Sbom sbom,
                                 List<NotAffectedEntry> existing) {
        if (!"not_affected".equals(claim.status())) {
            return (claim.status() == null ? "it has no status" : "its status is " + claim.status())
                    + "; only not_affected statements are imported";
        }
        if (claim.justification() == null) {
            return NO_JUSTIFICATION;
        }
        if (justification(claim, format) == null) {
            return "unknown justification " + claim.justification();
        }
        Purl purl = Purl.parse(claim.purl());
        if (!inSbom(purl, sbom)) {
            return NOT_IN_SBOM;
        }
        for (NotAffectedEntry entry : existing) {
            if (entry.id().equalsIgnoreCase(claim.vulnerability())
                    && OpenVexExport.sameComponent(entry.component(), purl)) {
                return "already in " + ConfigLoader.DEFAULT_FILE;
            }
        }
        return null;
    }

    /** The OpenVEX justification the entry gets; null when there is none for the claim's label. */
    private static String justification(VexClaim claim, VexDocument.Format format) {
        if (format == VexDocument.Format.CYCLONEDX) {
            return CYCLONEDX_JUSTIFICATIONS.get(claim.justification());
        }
        return ConfigLoader.JUSTIFICATIONS.contains(claim.justification()) ? claim.justification() : null;
    }

    private static boolean inSbom(Purl purl, Sbom sbom) {
        for (Component component : sbom.components()) {
            if (component.purl() != null && OpenVexExport.sameComponent(purl, component.purl())) {
                return true;
            }
        }
        return false;
    }

    private static NotAffectedEntry entry(VexClaim claim, VexDocument document, String fileName, LocalDate expires) {
        String author = oneLine(document.author());
        if (author == null) {
            author = "unknown supplier";
        } else {
            author = cut(author, AUTHOR_LIMIT);
        }
        return new NotAffectedEntry(claim.vulnerability().strip(), Purl.parse(claim.purl()),
                justification(claim, document.format()), note(claim, document, fileName),
                author + " (" + document.format().label() + ")", null, null, expires);
    }

    /**
     * "From FILE (ID), statement of DATE, as part of PRODUCT, CycloneDX justification LABEL: REASON", with each part
     * only when there is something to say, on one line and at most {@link #NOTE_LIMIT} characters.
     */
    private static String note(VexClaim claim, VexDocument document, String fileName) {
        StringBuilder note = new StringBuilder("From ").append(oneLine(fileName));
        String id = oneLine(document.id());
        if (id != null) {
            note.append(" (").append(id).append(')');
        }
        Instant time = claim.timestamp();
        if (time != null) {
            note.append(", statement of ").append(LocalDate.ofInstant(time, ZoneOffset.UTC));
        }
        String product = oneLine(claim.product());
        if (product != null) {
            note.append(", as part of ").append(product);
        }
        if (document.format() == VexDocument.Format.CYCLONEDX) {
            note.append(", CycloneDX justification ").append(claim.justification());
        }
        String detail = oneLine(claim.detail());
        if (detail != null) {
            note.append(": ").append(detail);
        }
        return cut(note.toString(), NOTE_LIMIT);
    }

    /** {@code text}, or its start and "..." in at most {@code limit} characters, never half a surrogate pair. */
    private static String cut(String text, int limit) {
        if (text.length() <= limit) {
            return text;
        }
        int end = limit - 3;
        if (Character.isHighSurrogate(text.charAt(end - 1))) {
            end--;
        }
        return text.substring(0, end) + "...";
    }

    /** {@code text} with each run of white space as one space, stripped; null when nothing is left. */
    private static String oneLine(String text) {
        if (text == null) {
            return null;
        }
        String line = text.replaceAll("\\s+", " ").strip();
        return line.isEmpty() ? null : line;
    }
}
