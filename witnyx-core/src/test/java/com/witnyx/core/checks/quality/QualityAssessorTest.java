package com.witnyx.core.checks.quality;

import com.witnyx.core.policy.QualityVerdict;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.sbom.SbomFormat;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.witnyx.core.testing.TestSboms.HASH;
import static com.witnyx.core.testing.TestSboms.sbom;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class QualityAssessorTest {

    private static final String LICENCE_NOTE_TAIL = " licences without acknowledgement; BSI TR-03183-2 counts only "
            + "licences marked \"concluded\" (distribution licences) or \"declared\" (original licences).";

    private final QualityAssessor assessor = new QualityAssessor();

    private QualityResult assess(String resource) {
        return assessor.assess(sbom(TestResources.text(resource)));
    }

    private QualityResult assessInline(String document) {
        return assessor.assess(sbom(document));
    }

    /** "id filled/expected" for every field, in rule-file order. */
    private static List<String> coverage(QualityResult result) {
        return result.fields().stream().map(f -> f.id() + " " + f.filled() + "/" + f.expected()).toList();
    }

    @Test
    void aCompleteSbomScoresOneHundred() {
        QualityResult result = assess("/sboms/bsi-complete-1.6.json");

        // 4 fully described components (my-device, core-lib, core-lib-shaded, left-pad):
        // expected = 2 SBOM-level fields + 4 × 10 required component fields = 42, and all 42 are filled.
        assertThat(result.score()).isEqualTo(100);
        assertThat(result.filled()).isEqualTo(42);
        assertThat(result.expected()).isEqualTo(42);
        assertThat(result.profile()).isEqualTo("bsi-tr-03183-2@2.1.0");
        assertThat(result.euMinimumPass()).isTrue();
        assertThat(result.euMinimumReason()).isNull();
        assertThat(result.biggestGaps()).isEmpty();
        assertThat(result.notes()).isEmpty();
        assertThat(result.formatBelowBaseline()).isFalse();
        assertThat(result.containsVulnerabilityData()).isFalse();
        assertThat(coverage(result)).containsExactly(
                "sbom-creator 1/1", "timestamp 1/1", "component-creator 4/4", "component-name 4/4",
                "component-version 4/4", "filename 4/4", "dependencies 4/4", "distribution-licences 4/4",
                "deployable-hash 4/4", "executable 4/4", "archive 4/4", "structured 4/4",
                "sbom-uri 1/1", "source-code-uri 2/4", "deployable-uri 4/4", "other-identifiers 4/4",
                "original-licences 1/4", "effective-licence 1/4", "source-code-hash 1/4", "security-txt-url 1/4");
    }

    @Test
    void theXmlFormOfTheCompleteSbomScoresTheSame() {
        assertThat(assess("/sboms/bsi-complete-1.6.xml")).isEqualTo(assess("/sboms/bsi-complete-1.6.json"));
    }

    @Test
    void scoresTypicalGeneratorOutput() {
        QualityResult result = assess("/sboms/bsi-gaps-1.5.json");

        // Components: shop-api (product), jackson-databind, guava, libfoo are fully described (10 fields each);
        // vendor-sdk has a "bom" external reference, so it is referenced (creator, name, version only).
        // expected = 2 + 4 × 10 + 1 × 3 = 45
        // filled   = sbom-creator 1 (metadata.authors fallback) + timestamp 1
        //          + component-creator 1 (jackson-databind's free-text author holds an email)
        //          + component-name 5 + component-version 4 (libfoo has none) + 0 for every other field = 12
        // score    = floor(100 × 12 / 45) = floor(26.67) = 26
        assertThat(result.score()).isEqualTo(26);
        assertThat(result.filled()).isEqualTo(12);
        assertThat(result.expected()).isEqualTo(45);
        assertThat(coverage(result)).containsExactly(
                "sbom-creator 1/1", "timestamp 1/1", "component-creator 1/5", "component-name 5/5",
                "component-version 4/5", "filename 0/4", "dependencies 0/4", "distribution-licences 0/4",
                "deployable-hash 0/4", "executable 0/4", "archive 0/4", "structured 0/4",
                "sbom-uri 1/1", "source-code-uri 1/4", "deployable-uri 0/4", "other-identifiers 3/4",
                "original-licences 0/4", "effective-licence 0/4", "source-code-hash 0/4", "security-txt-url 0/4");
        // Missing per component field: creator 4, filename 4, dependencies 4, licences 4, hash 4, the three
        // properties 4 each, version 1. Ties keep rule-file order, so the first three with 4 missing win.
        assertThat(result.biggestGaps()).containsExactly("component-creator", "filename", "dependencies");
        assertThat(result.formatBelowBaseline()).isTrue();
        assertThat(result.containsVulnerabilityData()).isTrue();
        assertThat(result.euMinimumPass()).isTrue(); // shop-api depends on jackson-databind and guava
        assertThat(result.notes()).containsExactly(
                "The SBOM creator was found only in metadata.authors; BSI TR-03183-2 maps it to metadata.manufacturer.",
                "The component creator was found only in authors or author for 1 component; "
                        + "BSI TR-03183-2 maps it to manufacturer.",
                "SHA-512 is on component.hashes for 3 components; BSI TR-03183-2 expects it on the distribution "
                        + "external reference (externalReferences[type=distribution].hashes).",
                "3 components have" + LICENCE_NOTE_TAIL);
    }

    @Test
    void scoresAnSpdxSbomWithoutThePropertiesItCannotExpress() {
        QualityResult result = assess("/sboms/spdx-2.3-bsi.json");

        // 3 fully described packages; executable, archive and structured are not scored in SPDX 2.3 (ruling 3, Q7),
        // so each package has 7 scored fields: expected = 2 + 3 × 7 = 23.
        // filled = 2 (SBOM level) + creator 2 + name 3 + version 2 (mbedtls is NOASSERTION) + filename 2
        //        + dependencies 2 (mbedtls has no outgoing edge) + licences 2 (mbedtls is NOASSERTION) + hash 2 = 17
        // score  = floor(100 × 17 / 23) = floor(73.9) = 73
        assertThat(result.score()).isEqualTo(73);
        assertThat(result.filled()).isEqualTo(17);
        assertThat(result.expected()).isEqualTo(23);
        assertThat(coverage(result)).containsExactly(
                "sbom-creator 1/1", "timestamp 1/1", "component-creator 2/3", "component-name 3/3",
                "component-version 2/3", "filename 2/3", "dependencies 2/3", "distribution-licences 2/3",
                "deployable-hash 2/3", "executable 1/3", "archive 1/3", "structured 1/3",
                "sbom-uri 1/1", "source-code-uri 1/3", "deployable-uri 1/3", "other-identifiers 3/3",
                "original-licences 3/3", "effective-licence 0/3", "source-code-hash 0/3", "security-txt-url 0/3");
        // Every scored component field misses exactly one package except the name; ties keep rule-file order.
        assertThat(result.biggestGaps()).containsExactly("component-creator", "component-version", "filename");
        assertThat(result.formatBelowBaseline()).isTrue();
        assertThat(result.euMinimumPass()).isTrue();
        assertThat(result.notes()).containsExactly(QualityAssessor.NOTE_SPDX);
        assertThat(QualityAssessor.NOTE_SPDX).isEqualTo("Dependency completeness and the executable, archive and "
                + "structured properties cannot be expressed in SPDX 2.3, so dependencies count when a package has "
                + "an outgoing relationship and the three properties are shown but not scored. SPDX files[] are not "
                + "scored.");
    }

    @Test
    void scoresTheMinimalFixture() {
        QualityResult result = assess("/sboms/cyclonedx-1.6-minimal.json");

        // 4 fully described components (my-app, log4j-core, nested-lib, core): expected = 2 + 4 × 10 = 42.
        // filled = timestamp 1 + names 4 + versions 4 = 9 (no creator anywhere: a supplier does not count;
        // log4j-core's "abc123" is not a SHA-512 and sits on component.hashes; licences are unmarked)
        // score  = floor(100 × 9 / 42) = floor(21.4) = 21
        assertThat(result.score()).isEqualTo(21);
        assertThat(result.filled()).isEqualTo(9);
        assertThat(result.expected()).isEqualTo(42);
        assertThat(coverage(result)).startsWith("sbom-creator 0/1", "timestamp 1/1", "component-creator 0/4",
                "component-name 4/4", "component-version 4/4", "filename 0/4", "dependencies 0/4");
        assertThat(coverage(result)).contains("other-identifiers 3/4"); // nested-lib has no purl
        assertThat(result.biggestGaps()).containsExactly("component-creator", "filename", "dependencies");
        assertThat(result.notes()).containsExactly("2 components have" + LICENCE_NOTE_TAIL);
        assertThat(result.formatBelowBaseline()).isFalse();
        assertThat(result.euMinimumPass()).isTrue();
    }

    @Test
    void euLegalMinimumNeedsTheProductAndOneDirectDependencyInTheSbom() {
        String lib = "\"components\": [{\"bom-ref\": \"lib\", \"name\": \"lib\", \"version\": \"1\"}]";
        String header = "{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", ";

        assertThat(assessInline(header + lib + "}").euMinimumReason()).isEqualTo(QualityAssessor.NO_PRODUCT);
        assertThat(assessInline(header + "\"metadata\": {\"component\": {\"name\": \"app\"}}, " + lib + "}")
                .euMinimumReason()).isEqualTo(QualityAssessor.NO_PRODUCT_REF);
        assertThat(assessInline(header + "\"metadata\": {\"component\": {\"bom-ref\": \"app\", \"name\": \"app\"}}, "
                + lib + "}").euMinimumReason()).isEqualTo(QualityAssessor.NO_DIRECT_DEPENDENCIES);
        assertThat(assessInline(header + "\"metadata\": {\"component\": {\"bom-ref\": \"app\", \"name\": \"app\"}}, "
                + lib + ", \"dependencies\": [{\"ref\": \"app\", \"dependsOn\": [\"elsewhere\"]}]}").euMinimumReason())
                .isEqualTo(QualityAssessor.NO_DIRECT_DEPENDENCIES);

        QualityResult pass = assessInline(header + "\"metadata\": {\"component\": {\"bom-ref\": \"app\", "
                + "\"name\": \"app\"}}, " + lib + ", \"dependencies\": [{\"ref\": \"app\", \"dependsOn\": [\"lib\"]}]}");
        assertThat(pass.euMinimumPass()).isTrue();
        assertThat(pass.euMinimumReason()).isNull();
        assertThat(pass.verdict()).isEqualTo(new QualityVerdict(true, pass.score()));
    }

    @Test
    void countsOnlyAggregatesThatStateCompleteness() {
        assertThat(dependencies("complete")).isEqualTo(2);
        assertThat(dependencies("unknown")).isEqualTo(2);
        assertThat(dependencies("incomplete_first_party_only")).isEqualTo(2); // R1 Q5
        assertThat(dependencies("not_specified")).isZero();
    }

    private int dependencies(String aggregate) {
        QualityResult result = assessInline("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1"}},
                 "components": [{"bom-ref": "lib", "name": "lib", "version": "1"}],
                 "dependencies": [{"ref": "app", "dependsOn": ["lib"]}, {"ref": "lib", "dependsOn": []}],
                 "compositions": [{"aggregate": "%s", "dependencies": ["app", "lib"]}]}
                """.formatted(aggregate));
        return result.field("dependencies").orElseThrow().filled();
    }

    @Test
    void checksContactsTheWayR1Says() {
        assertThat(QualityAssessor.isEmail("psirt@example.com")).isTrue();
        assertThat(QualityAssessor.isEmail("psirt@localhost")).isFalse();
        assertThat(QualityAssessor.isEmail("Jane <jane@example.com>")).isFalse();
        assertThat(QualityAssessor.isUrl("https://example.com/security")).isTrue();
        assertThat(QualityAssessor.isUrl("ftp://example.com")).isFalse();
        assertThat(QualityAssessor.isUrl("https://bücher.example")).isFalse(); // Q13: a host must be Punycode
        assertThat(QualityAssessor.isUrl("https://xn--bcher-kva.example")).isTrue();
        assertThat(QualityAssessor.isUri("urn:uuid:5b0f3c2e-8d4a-4f6b-9c1e-2a7d3e4f5a6b")).isTrue();
        assertThat(QualityAssessor.isUri("git+https://github.com/madler/zlib.git@v1.3.1")).isTrue();
        assertThat(QualityAssessor.isUri("not a uri")).isFalse();
        assertThat(QualityAssessor.hasContactIn(List.of("FasterXML <info@fasterxml.com>"))).isTrue();
        assertThat(QualityAssessor.hasContactIn(List.of("Vendor Inc."))).isFalse();
        // No space before "<": the word still splits there (Plan 2B follow-up).
        assertThat(QualityAssessor.hasContactIn(List.of("Jane<jane@example.com>"))).isTrue();
        assertThat(QualityAssessor.hasContactIn(List.of("Docs:(https://example.com/security)"))).isTrue();
        assertThat(QualityAssessor.hasContactIn(List.of("<<<>>>"))).isFalse();
        assertThat(QualityAssessor.hasContact(List.of("FasterXML <info@fasterxml.com>"))).isFalse(); // TR values are whole
    }

    @Test
    void keepsAnIpv6UrlInFreeTextWhole() {
        // Square brackets no longer split a word, so an IPv6 host stays inside its URL (Plan 3A follow-up).
        assertThat(QualityAssessor.hasContactIn(List.of("Report to http://[2001:db8::1]/security"))).isTrue();
        assertThat(QualityAssessor.hasContactIn(List.of("PSIRT (https://[2001:db8::1]:8443/psirt)"))).isTrue();
        assertThat(QualityAssessor.hasContactIn(List.of("PSIRT [https://[2001:db8::1]/psirt]"))).isTrue();
        // Brackets around or next to an address still give it up.
        assertThat(QualityAssessor.hasContactIn(List.of("Docs [https://example.com/security]"))).isTrue();
        assertThat(QualityAssessor.hasContactIn(List.of("Docs[https://example.com/security]"))).isTrue();
        assertThat(QualityAssessor.hasContactIn(List.of("[2001:db8::1]"))).isFalse();
        assertThat(QualityAssessor.hasContactIn(List.of("[[]]"))).isFalse();
    }

    @Test
    void splitsAHostileFallbackValueQuickly() {
        String hostile = "<(".repeat(50_000) + "jane@example";
        assertTimeoutPreemptively(Duration.ofSeconds(5),
                () -> assertThat(QualityAssessor.hasContactIn(List.of(hostile))).isFalse());
    }

    @Test
    void namesWhereTheProductsCreatorWasFound() {
        QualityResult result = assessInline("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1"},
                              "manufacture": {"name": "Example GmbH", "contact": [{"email": "psirt@example.com"}]}},
                 "components": [{"bom-ref": "lib", "name": "lib", "version": "1",
                                 "manufacturer": {"contact": [{"email": "lib@example.com"}]}}],
                 "dependencies": [{"ref": "app", "dependsOn": ["lib"]}]}
                """);

        // The product's fallback includes metadata.manufacture, so its note names all three places.
        assertThat(result.notes()).contains(QualityAssessor.NOTE_PRODUCT_CREATOR)
                .noneMatch(note -> note.startsWith("The component creator was found only in authors or author"));
        assertThat(result.field("component-creator").orElseThrow().filled()).isEqualTo(2);
    }

    @Test
    void keepsTheComponentCreatorNoteForComponentsOtherThanTheProduct() {
        QualityResult result = assessInline("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "metadata": {"component": {"bom-ref": "app", "name": "app", "version": "1",
                                            "author": "App Team <app@example.com>"}},
                 "components": [{"bom-ref": "lib", "name": "lib", "version": "1", "author": "Lib <lib@example.com>"},
                                {"bom-ref": "util", "name": "util", "version": "1",
                                 "authors": [{"email": "util@example.com"}]}],
                 "dependencies": [{"ref": "app", "dependsOn": ["lib"]}]}
                """);

        // The product gets its own note; the other two components keep the old one, and the product is not counted.
        assertThat(result.notes()).contains(QualityAssessor.NOTE_PRODUCT_CREATOR,
                "The component creator was found only in authors or author for 2 components; "
                        + "BSI TR-03183-2 maps it to manufacturer.");
    }

    @Test
    void checksEmailAddressesTheWayTheOldPatternDid() {
        assertThat(QualityAssessor.isEmail("a@b.c")).isTrue();
        assertThat(QualityAssessor.isEmail("a@b..c")).isTrue();
        assertThat(QualityAssessor.isEmail("a@.b")).isFalse();
        assertThat(QualityAssessor.isEmail("a@b.")).isFalse();
        assertThat(QualityAssessor.isEmail("a@b")).isFalse();
        assertThat(QualityAssessor.isEmail("@b.c")).isFalse();
        assertThat(QualityAssessor.isEmail("a@@b.c")).isFalse();
        assertThat(QualityAssessor.isEmail("a b@c.d")).isFalse();
        assertThat(QualityAssessor.isEmail("a@b.c(")).isFalse();
        assertThat(QualityAssessor.isEmail(null)).isFalse();
        // Every character that regex \s matches: space, tab, line feed, vertical tab, form feed, carriage return.
        for (char whitespace : new char[] {' ', '\t', '\n', 0x0B, '\f', '\r'}) {
            assertThat(QualityAssessor.isEmail("a" + whitespace + "b@c.d")).as("char %d", (int) whitespace).isFalse();
        }
        for (char bracket : new char[] {'(', ')', '<', '>'}) {
            assertThat(QualityAssessor.isEmail("a" + bracket + "b@c.d")).as("char %s", bracket).isFalse();
        }
    }

    @Test
    void acceptsAnEmailAddressOfAtMost254Characters() {
        String domain = "@example.com";
        assertThat(QualityAssessor.isEmail("a".repeat(254 - domain.length()) + domain)).isTrue();
        assertThat(QualityAssessor.isEmail("a".repeat(255 - domain.length()) + domain)).isFalse();
    }

    @Test
    void checksEmailAddressesInLinearTime() {
        String dots = ".".repeat(100_000);
        // The old pattern's domain part overlapped on ".", so a long run of dots followed by a character that cannot
        // match ("(" or a second "@") backtracked in quadratic time. "!" can match, but the value is too long.
        for (String hostile : List.of("a@" + dots + "!", "a@" + dots + "(", "a@" + dots + "@")) {
            assertThat(assertTimeoutPreemptively(Duration.ofSeconds(5), () -> QualityAssessor.isEmail(hostile)))
                    .isFalse();
        }
        // Free text is checked word by word, so the same value inside an author string must be fast too.
        assertThat(assertTimeoutPreemptively(Duration.ofSeconds(5),
                () -> QualityAssessor.hasContactIn(List.of("Contact: a@" + dots + "@")))).isFalse();
    }

    @Test
    void checksHashesTimestampsFilenamesAndPropertyValues() {
        assertThat(QualityAssessor.isSha512(HASH)).isTrue();
        assertThat(QualityAssessor.isSha512(HASH.toUpperCase())).isTrue();
        assertThat(QualityAssessor.isSha512("abc123")).isFalse();
        assertThat(QualityAssessor.isDateTime("2026-11-14T08:00:00Z")).isTrue();
        assertThat(QualityAssessor.isDateTime("2026-11-14T08:00:00+01:00")).isTrue();
        assertThat(QualityAssessor.isDateTime("2026-11-14T08:00:00")).isTrue(); // xs:dateTime without a zone
        assertThat(QualityAssessor.isDateTime("14.11.2026")).isFalse();
        assertThat(QualityAssessor.isFilename(List.of("core-lib-2.0.0.jar"))).isTrue();
        assertThat(QualityAssessor.isFilename(List.of("lib/core-lib-2.0.0.jar"))).isFalse();
        assertThat(QualityAssessor.isFilename(List.of("lib\\core-lib-2.0.0.jar"))).isFalse();
        assertThat(QualityAssessor.isFilename(List.of("a.jar", "b.jar"))).isFalse();
        assertThat(QualityAssessor.isFilename(List.of("NOASSERTION"))).isFalse();
        assertThat(QualityAssessor.isFilename(List.of(""))).isFalse();
        Set<String> archive = Set.of("archive", "no archive");
        assertThat(QualityAssessor.isExactlyOne(List.of("no archive"), archive)).isTrue();
        assertThat(QualityAssessor.isExactlyOne(List.of("No archive"), archive)).isFalse(); // case-sensitive
        assertThat(QualityAssessor.isExactlyOne(List.of("archive", "archive"), archive)).isFalse();
        assertThat(QualityAssessor.isExactlyOne(List.of(), archive)).isFalse();
    }

    @Test
    void knowsTheSameFieldsAsTheRuleFile() {
        // Ruling 2: the constructor checks that the rule file and the predicates know the same field IDs.
        BsiProfile bundled = BsiProfile.bundled();
        assertThat(new QualityAssessor(bundled, SpdxLicenses.bundled())).isNotNull();

        BsiProfile withoutTheLastField = new BsiProfile(bundled.profile(), bundled.source(),
                bundled.fields().subList(0, bundled.fields().size() - 1));
        assertThatThrownBy(() -> new QualityAssessor(withoutTheLastField, SpdxLicenses.bundled()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("missing [security-txt-url]");
    }

    @Test
    void assessesNothingWithoutFacts() {
        Sbom withoutFacts = new Sbom(SbomFormat.CYCLONEDX, "1.6", "x", null, null, null, List.of(), Map.of(),
                List.of(), null, null);

        assertThat(assessor.assess(withoutFacts)).isNull();
    }
}
