package com.witnyx.core.checks.quality;

import com.witnyx.core.checks.quality.BsiProfile.FieldRule;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.ComponentFacts;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.SbomFacts;
import com.witnyx.core.sbom.SbomFormat;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * SBOM quality (spec §7.3): the EU legal minimum (ruling 4) and the completeness score against BSI TR-03183-2 2.1.0
 * (ruling 5). Every "filled when" predicate comes from the R1 check, docs/spikes/2026-11-14-r1-bsi-tr-03183-2.md,
 * with its open questions decided as ruling 3 says.
 */
public final class QualityAssessor {

    /**
     * The field IDs the two predicate switches handle. The profile must list exactly these, and the constructor
     * evaluates each one once, so this set cannot drift from the switches unnoticed (ruling 2).
     */
    private static final Set<String> FIELD_IDS = Set.of(
            "sbom-creator", "timestamp", "sbom-uri",
            "component-creator", "component-name", "component-version", "filename", "dependencies",
            "distribution-licences", "deployable-hash", "executable", "archive", "structured",
            "source-code-uri", "deployable-uri", "other-identifiers", "original-licences",
            "effective-licence", "source-code-hash", "security-txt-url");

    /** CycloneDX aggregate values that state how complete a dependency list is (R1 Q5); not_specified is not one. */
    static final Set<String> COMPLETENESS_STATED = Set.of("complete", "incomplete", "unknown",
            "incomplete_first_party_only", "incomplete_first_party_proprietary_only",
            "incomplete_first_party_opensource_only", "incomplete_third_party_only",
            "incomplete_third_party_proprietary_only", "incomplete_third_party_opensource_only");

    static final String NO_PRODUCT = "Cannot confirm top-level dependencies: the SBOM does not name its product "
            + "(CycloneDX metadata.component, SPDX described package).";
    static final String NO_PRODUCT_REF = "Cannot confirm top-level dependencies: the product has no bom-ref, so no "
            + "dependency entry can point to it.";
    static final String NO_DIRECT_DEPENDENCIES = "Cannot confirm top-level dependencies: the product lists no direct "
            + "dependency on a component in the SBOM.";

    private static final String NOTE_SBOM_CREATOR = "The SBOM creator was found only in metadata.authors; "
            + "BSI TR-03183-2 maps it to metadata.manufacturer.";
    /** The product's fallbacks also hold metadata.manufacture, so its note names all three places (Plan 3A Task 1). */
    static final String NOTE_PRODUCT_CREATOR = "The product's creator was found only in authors, author or "
            + "metadata.manufacture; BSI TR-03183-2 maps it to metadata.component.manufacturer.";
    /** R1 Q6, Q7 and Q8 in one note for every SPDX 2.3 SBOM (ruling 3). */
    static final String NOTE_SPDX = "Dependency completeness and the executable, archive and structured properties "
            + "cannot be expressed in SPDX 2.3, so dependencies count when a package has an outgoing relationship and "
            + "the three properties are shown but not scored. SPDX files[] are not scored.";

    private static final Set<String> NOT_SCORED_IN_SPDX = Set.of("executable", "archive", "structured");
    private static final Set<String> EXECUTABLE = Set.of("executable", "non-executable");
    private static final Set<String> ARCHIVE = Set.of("archive", "no archive");
    private static final Set<String> STRUCTURED = Set.of("structured", "unstructured");
    /** An email address is at most 254 characters long (RFC 5321). */
    static final int MAX_EMAIL_LENGTH = 254;
    private static final Pattern SHA512 = Pattern.compile("^[0-9a-fA-F]{128}$");
    private static final Pattern UUID_URN = Pattern.compile("^urn:uuid:[0-9a-f-]{36}$");
    private static final Pattern SPEC_VERSION = Pattern.compile("^(\\d{1,4})\\.(\\d{1,4})");
    /**
     * Where a free-text fallback value splits into words: whitespace and the characters around an address. Square
     * brackets are not word breaks, because an IPv6 URL such as http://[2001:db8::1]/ holds them; see
     * {@link #isContactWord}.
     */
    private static final Pattern WORD_BREAK = Pattern.compile("[\\s<>(),;\"']+");
    /** Where a word splits when neither it nor its text inside outer brackets is an email or URL. */
    private static final Pattern BRACKETS = Pattern.compile("[\\[\\]]+");

    private final BsiProfile profile;
    private final SpdxLicenses licenses;
    /** Generator-specific fix hints (Plan 3B ruling 21); the bundled file is shared, like the profile. */
    private final GeneratorHints generatorHints = GeneratorHints.bundled();

    public QualityAssessor() {
        this(BsiProfile.bundled(), SpdxLicenses.bundled());
    }

    QualityAssessor(BsiProfile profile, SpdxLicenses licenses) {
        this.profile = profile;
        this.licenses = licenses;
        requireSameFieldIds();
    }

    /**
     * Ruling 2: the rule file and this class know the same field IDs. The profile must list exactly
     * {@link #FIELD_IDS}, and each of its IDs is evaluated once on empty facts: an ID without a switch case throws
     * here, when the assessor is built, instead of in the middle of a run.
     */
    private void requireSameFieldIds() {
        Set<String> listed = new HashSet<>();
        profile.fields().forEach(f -> listed.add(f.id()));
        if (!listed.equals(FIELD_IDS)) {
            Set<String> missing = new TreeSet<>(FIELD_IDS);
            missing.removeAll(listed);
            Set<String> unknown = new TreeSet<>(listed);
            unknown.removeAll(FIELD_IDS);
            throw new IllegalStateException("SBOM profile " + profile.profile() + " does not match QualityAssessor: "
                    + "missing " + missing + ", unknown " + unknown);
        }
        SbomFacts noSbomFacts = new SbomFacts(null, null, null, null, false, null, null);
        ComponentFacts noComponentFacts = new ComponentFacts(null, false, null, null, null, null, null, false, null,
                null, null, null, null, null, null, null, null, null, null, false);
        for (FieldRule rule : profile.fields()) {
            if (rule.scope().equals("sbom")) {
                sbomField(rule.id(), noSbomFacts, false);
            } else {
                componentField(rule.id(), noComponentFacts, false);
            }
        }
    }

    /** The quality of one SBOM; null when its reader extracted no facts. */
    public QualityResult assess(Sbom sbom) {
        SbomFacts facts = sbom.facts();
        if (facts == null) {
            return null;
        }
        boolean spdx = sbom.format() == SbomFormat.SPDX;
        List<FieldCoverage> fields = new ArrayList<>();
        Map<String, Integer> missing = new LinkedHashMap<>();
        int filled = 0;
        int expected = 0;
        for (FieldRule rule : profile.fields()) {
            int ruleFilled = 0;
            int ruleExpected = 0;
            if (rule.scope().equals("sbom")) {
                ruleExpected = 1;
                ruleFilled = sbomField(rule.id(), facts, spdx) ? 1 : 0;
            } else {
                for (ComponentFacts component : facts.components()) {
                    if (rule.appliesTo().contains(componentClass(component))) {
                        ruleExpected++;
                        ruleFilled += componentField(rule.id(), component, spdx) ? 1 : 0;
                    }
                }
            }
            fields.add(new FieldCoverage(rule.id(), rule.label(), rule.level(), ruleFilled, ruleExpected));
            boolean scored = rule.level().equals("required") && !(spdx && NOT_SCORED_IN_SPDX.contains(rule.id()));
            if (scored) {
                filled += ruleFilled;
                expected += ruleExpected;
                if (rule.scope().equals("component") && ruleFilled < ruleExpected) {
                    missing.put(rule.id(), ruleExpected - ruleFilled);
                }
            }
        }
        int score = expected == 0 ? 100 : (int) (100L * filled / expected);
        // A stable sort keeps rule-file order between fields with the same number of missing instances.
        List<String> biggestGaps = missing.entrySet().stream()
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
                .limit(3)
                .map(Map.Entry::getKey)
                .toList();
        String euMinimumFailure = euMinimumFailure(sbom);
        return new QualityResult(euMinimumFailure == null, euMinimumFailure, profile.profile(), score, filled,
                expected, fields, biggestGaps, belowBaseline(sbom), facts.containsVulnerabilities(),
                notes(facts, spdx), generatorHints.detect(facts.tools()));
    }

    /** R1 Q4: a component that points to another BOM is "referenced"; every other one is fully described. */
    private static String componentClass(ComponentFacts component) {
        return component.referenced() ? "referenced" : "described";
    }

    private static boolean sbomField(String id, SbomFacts facts, boolean spdx) {
        return switch (id) {
            case "sbom-creator" -> hasContact(facts.creators()) || hasContactIn(facts.creatorFallbacks());
            case "timestamp" -> isDateTime(facts.timestamp());
            case "sbom-uri" -> spdx
                    ? isUri(facts.serialNumber())
                    : facts.serialNumber() != null && UUID_URN.matcher(facts.serialNumber()).matches();
            default -> throw new IllegalStateException("No predicate for SBOM field " + id);
        };
    }

    private boolean componentField(String id, ComponentFacts c, boolean spdx) {
        return switch (id) {
            case "component-creator" -> hasContact(c.creators()) || hasContactIn(c.creatorFallbacks());
            case "component-name" -> nonBlank(c.name());
            case "component-version" -> nonBlank(c.version()) && !(spdx && noAssertion(c.version()));
            case "filename" -> isFilename(c.property("bsi:component:filename"));
            case "dependencies" -> dependencies(c);
            case "distribution-licences" -> c.concludedLicenses().stream().anyMatch(licenses::isValidExpression);
            case "deployable-hash" -> c.distributionSha512().stream().anyMatch(QualityAssessor::isSha512);
            case "executable" -> isExactlyOne(c.property("bsi:component:executable"), EXECUTABLE);
            case "archive" -> isExactlyOne(c.property("bsi:component:archive"), ARCHIVE);
            case "structured" -> isExactlyOne(c.property("bsi:component:structured"), STRUCTURED);
            case "source-code-uri" -> c.sourceUris().stream().anyMatch(QualityAssessor::isUri);
            case "deployable-uri" -> c.deployableUris().stream().anyMatch(QualityAssessor::isUri);
            // The extractors keep only identifiers with the prefix of their kind (Task 4), so any value counts.
            case "other-identifiers" -> c.otherIdentifiers().stream().anyMatch(QualityAssessor::nonBlank);
            case "original-licences" -> c.declaredLicenses().stream().anyMatch(licenses::isValidExpression);
            case "effective-licence" -> {
                // R1 Q9: the TR spells it effectiveLicense, the BSI taxonomy effectiveLicence; accept both.
                List<String> values = Stream.concat(c.property("bsi:component:effectiveLicense").stream(),
                        c.property("bsi:component:effectiveLicence").stream()).toList();
                yield values.size() == 1 && licenses.isValidExpression(values.getFirst());
            }
            case "source-code-hash" -> c.sourceSha512().stream().anyMatch(QualityAssessor::isSha512);
            case "security-txt-url" -> c.securityTxtUrls().stream().anyMatch(QualityAssessor::isUrl);
            default -> throw new IllegalStateException("No predicate for component field " + id);
        };
    }

    /** CycloneDX needs a bom-ref, a dependencies entry and a completeness marker; SPDX 2.3 only an edge (Q6). */
    private static boolean dependencies(ComponentFacts c) {
        if (ComponentFacts.NOT_EXPRESSIBLE.equals(c.dependencyCompleteness())) {
            return c.dependenciesListed();
        }
        // Set.of(...).contains(null) throws, and the completeness is null when no composition lists the ref.
        return nonBlank(c.ref()) && c.dependenciesListed() && c.dependencyCompleteness() != null
                && COMPLETENESS_STATED.contains(c.dependencyCompleteness());
    }

    static String euMinimumFailure(Sbom sbom) {
        if (sbom.rootRef() == null) {
            return sbom.productName() != null ? NO_PRODUCT_REF : NO_PRODUCT;
        }
        Set<String> refs = new HashSet<>();
        for (Component component : sbom.components()) {
            if (component.ref() != null) {
                refs.add(component.ref());
            }
        }
        boolean listsOne = sbom.dependencies().getOrDefault(sbom.rootRef(), List.of()).stream().anyMatch(refs::contains);
        return listsOne ? null : NO_DIRECT_DEPENDENCIES;
    }

    /** CycloneDX below 1.6, or any SPDX 2.x (the baseline is SPDX 3.0.1, which we do not read). */
    static boolean belowBaseline(Sbom sbom) {
        if (sbom.format() == SbomFormat.SPDX || sbom.specVersion() == null) {
            return true;
        }
        Matcher m = SPEC_VERSION.matcher(sbom.specVersion());
        if (!m.find()) {
            return true;
        }
        int major = Integer.parseInt(m.group(1));
        int minor = Integer.parseInt(m.group(2));
        return major < 1 || (major == 1 && minor < 6);
    }

    private List<String> notes(SbomFacts facts, boolean spdx) {
        List<String> notes = new ArrayList<>();
        if (!hasContact(facts.creators()) && hasContactIn(facts.creatorFallbacks())) {
            notes.add(NOTE_SBOM_CREATOR);
        }
        boolean productCreatorFallback = false;
        int creatorFallback = 0;
        int hashElsewhere = 0;
        int unmarked = 0;
        for (ComponentFacts c : facts.components()) {
            if (!hasContact(c.creators()) && hasContactIn(c.creatorFallbacks())) {
                if (c.primary()) {
                    productCreatorFallback = true;
                } else {
                    creatorFallback++;
                }
            }
            if (c.referenced()) {
                continue;
            }
            if (c.distributionSha512().stream().noneMatch(QualityAssessor::isSha512)
                    && c.componentSha512().stream().anyMatch(QualityAssessor::isSha512)) {
                hashElsewhere++;
            }
            if (c.concludedLicenses().stream().noneMatch(licenses::isValidExpression)
                    && !c.unmarkedLicenses().isEmpty()) {
                unmarked++;
            }
        }
        if (productCreatorFallback) {
            notes.add(NOTE_PRODUCT_CREATOR);
        }
        if (creatorFallback > 0) {
            notes.add("The component creator was found only in authors or author for " + count(creatorFallback)
                    + "; BSI TR-03183-2 maps it to manufacturer.");
        }
        if (hashElsewhere > 0) {
            notes.add("SHA-512 is on component.hashes for " + count(hashElsewhere) + "; BSI TR-03183-2 expects it on "
                    + "the distribution external reference (externalReferences[type=distribution].hashes).");
        }
        if (unmarked > 0) {
            notes.add(count(unmarked) + (unmarked == 1 ? " has" : " have") + " licences without acknowledgement; "
                    + "BSI TR-03183-2 counts only licences marked \"concluded\" (distribution licences) or "
                    + "\"declared\" (original licences).");
        }
        if (spdx) {
            notes.add(NOTE_SPDX);
        }
        return notes;
    }

    private static String count(int n) {
        return n + (n == 1 ? " component" : " components");
    }

    // ---- R1 predicates ------------------------------------------------------------------------------------------

    static boolean nonBlank(String s) {
        return s != null && !s.isBlank();
    }

    private static boolean noAssertion(String s) {
        return "NOASSERTION".equals(s) || "NONE".equals(s);
    }

    /**
     * R1's email shape: no whitespace and none of ( ) &lt; &gt;, exactly one "@" with something before it, and a "."
     * after it that is neither the first nor the last character of the domain. The values come from untrusted SBOMs,
     * so this is one linear pass instead of a regex: a pattern whose domain part overlaps on "." backtracks in
     * quadratic time on a long run of dots.
     */
    static boolean isEmail(String s) {
        if (s == null || s.length() > MAX_EMAIL_LENGTH) {
            return false;
        }
        int at = -1;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '@') {
                if (at >= 0) {
                    return false;
                }
                at = i;
            } else if (isForbiddenInEmail(ch)) {
                return false;
            }
        }
        if (at < 1) {
            return false;
        }
        // The domain starts at at + 1, and its "." must not be its first character.
        int dot = s.indexOf('.', at + 2);
        return dot >= 0 && dot < s.length() - 1;
    }

    private static boolean isForbiddenInEmail(char ch) {
        return switch (ch) {
            // What regex \s matches (space, tab, line feed, vertical tab, form feed, carriage return), and brackets.
            case ' ', '\t', '\n', 0x0B, '\f', '\r', '(', ')', '<', '>' -> true;
            default -> false;
        };
    }

    /** Absolute http(s) URI with a non-empty, ASCII-only host (R1 isUrl, Q13). */
    static boolean isUrl(String s) {
        if (!isAsciiWithoutSpaces(s)) {
            return false;
        }
        try {
            URI uri = new URI(s);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            return (scheme.equals("http") || scheme.equals("https")) && uri.getHost() != null
                    && !uri.getHost().isBlank();
        } catch (URISyntaxException e) {
            return false;
        }
    }

    /** Absolute URI of any scheme, ASCII only (R1 isUri). */
    static boolean isUri(String s) {
        if (!isAsciiWithoutSpaces(s)) {
            return false;
        }
        try {
            return new URI(s).isAbsolute();
        } catch (URISyntaxException e) {
            return false;
        }
    }

    static boolean isSha512(String s) {
        return s != null && SHA512.matcher(s).matches();
    }

    /** RFC 3339 date-time, or an xs:dateTime without a zone. */
    static boolean isDateTime(String s) {
        if (s == null) {
            return false;
        }
        try {
            OffsetDateTime.parse(s);
            return true;
        } catch (DateTimeParseException e) {
            try {
                LocalDateTime.parse(s);
                return true;
            } catch (DateTimeParseException ignored) {
                return false;
            }
        }
    }

    /** Exactly one non-blank file name without a path (R1 "Filename"). */
    static boolean isFilename(List<String> values) {
        if (values.size() != 1) {
            return false;
        }
        String v = values.getFirst();
        return nonBlank(v) && !v.contains("/") && !v.contains("\\") && !noAssertion(v);
    }

    /** Exactly one value, equal (case-sensitive) to one of the allowed values (BSI taxonomy). */
    static boolean isExactlyOne(List<String> values, Set<String> allowed) {
        return values.size() == 1 && allowed.contains(values.getFirst());
    }

    /** A value at the TR location must be an email or URL as a whole. */
    static boolean hasContact(List<String> values) {
        return values.stream().anyMatch(v -> isEmail(v) || isUrl(v));
    }

    /**
     * A fallback value may be free text: it counts when it, or one of its words, is an email or URL. Words split at
     * whitespace and at {@code <>(),;"'}, so "Jane<jane@example.com>" yields jane@example.com. One character class
     * with "+" keeps the split linear on hostile input.
     */
    static boolean hasContactIn(List<String> values) {
        return values.stream().anyMatch(v -> isContact(v)
                || WORD_BREAK.splitAsStream(v).anyMatch(QualityAssessor::isContactWord));
    }

    /**
     * A word counts when it is an email or URL as a whole, so "http://[2001:db8::1]/" stays whole; else when its
     * text inside outer brackets is one, as in "[https://[2001:db8::1]/]"; else when a piece between
     * brackets is one, as in "Docs[https://example.com]". Every step is linear.
     */
    private static boolean isContactWord(String word) {
        return isContact(word) || isContact(withoutOuterBrackets(word))
                || BRACKETS.splitAsStream(word).anyMatch(QualityAssessor::isContact);
    }

    private static boolean isContact(String s) {
        return !s.isEmpty() && (isEmail(s) || isUrl(s));
    }

    /** The word without the '[' at its start and the ']' at its end, each run removed whole. */
    private static String withoutOuterBrackets(String word) {
        int start = 0;
        int end = word.length();
        while (start < end && word.charAt(start) == '[') {
            start++;
        }
        while (end > start && word.charAt(end - 1) == ']') {
            end--;
        }
        return word.substring(start, end);
    }

    private static boolean isAsciiWithoutSpaces(String s) {
        return s != null && !s.isEmpty() && s.chars().allMatch(ch -> ch > 0x20 && ch < 0x7f);
    }
}
