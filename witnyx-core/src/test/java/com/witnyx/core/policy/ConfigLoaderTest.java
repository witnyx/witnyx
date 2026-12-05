package com.witnyx.core.policy;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDate;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class ConfigLoaderTest {

    private static final String FILE = ".witnyx.yml";
    private static final String HINT = "See https://docs.witnyx.dev/config for every field of .witnyx.yml.";
    /** The fields every entry needs besides id and component, indented to sit inside a list item. */
    private static final String VALID = "    justification: component_not_present\n    expires: 2027-05-20\n";

    private final ConfigLoader loader = new ConfigLoader();

    private WitnyxConfig parse(String yaml) {
        return loader.parse(yaml, FILE);
    }

    private void assertConfigError(String yaml, String message) {
        assertThatThrownBy(() -> parse(yaml))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo(message);
                    assertThat(e.hint()).isEqualTo(HINT);
                });
    }

    /** A file with one notAffected entry for CVE-2025-12345 in pkg:maven/org.example/lib, plus {@code fields}. */
    private static String entry(String fields) {
        return "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n" + fields;
    }

    @Test
    void readsTheExampleFromTheSpec() {
        WitnyxConfig config = parse("""
                version: 1
                failOn: [exploited]
                product:
                  name: my-app
                securityTxtUrl: https://example.com/.well-known/security.txt
                notAffected:
                  - id: CVE-2025-12345
                    component: pkg:maven/org.example/lib
                    justification: vulnerable_code_not_in_execute_path
                    note: We never call the affected parser.
                    assessedBy: claude-code (agent)
                    approvedBy: Jane Doe <jane@example.com>
                    approvedOn: 2026-11-20
                    expires: 2027-05-20
                """);

        assertThat(config.failOn()).containsExactly("exploited");
        assertThat(config.failOnRules()).containsExactly(FailOnRule.EXPLOITED);
        assertThat(config.product()).isEqualTo(new ProductOverride("my-app", null));
        assertThat(config.securityTxtUrl()).isEqualTo(URI.create("https://example.com/.well-known/security.txt"));
        assertThat(config.notAffected()).singleElement().satisfies(e -> {
            assertThat(e.id()).isEqualTo("CVE-2025-12345");
            assertThat(e.component().canonical()).isEqualTo("pkg:maven/org.example/lib");
            assertThat(e.component().version()).isNull();
            assertThat(e.justification()).isEqualTo("vulnerable_code_not_in_execute_path");
            assertThat(e.note()).isEqualTo("We never call the affected parser.");
            assertThat(e.assessedBy()).isEqualTo("claude-code (agent)");
            assertThat(e.approvedBy()).isEqualTo("Jane Doe <jane@example.com>");
            assertThat(e.approvedOn()).isEqualTo(LocalDate.parse("2026-11-20"));
            assertThat(e.expires()).isEqualTo(LocalDate.parse("2027-05-20"));
            assertThat(e.approved()).isTrue();
        });
    }

    @Test
    void aMinimalFileIsJustTheVersion() {
        WitnyxConfig config = parse("version: 1\n");

        assertThat(config.failOn()).isNull();
        assertThat(config.failOnRules()).isNull();
        assertThat(config.product()).isNull();
        assertThat(config.securityTxtUrl()).isNull();
        assertThat(config.notAffected()).isEmpty();
    }

    @Test
    void theEmptyConfigHasNothingSet() {
        assertThat(WitnyxConfig.EMPTY.failOnRules()).isNull();
        assertThat(WitnyxConfig.EMPTY.notAffected()).isEmpty();
    }

    @Test
    void theVersionIsRequired() {
        assertConfigError("failOn: [exploited]\n", ".witnyx.yml: version: 1 is required.");
        assertConfigError("# nothing yet\n---\n", ".witnyx.yml: version: 1 is required.");
        assertConfigError("", ".witnyx.yml: version: 1 is required.");
        assertConfigError("~\n", ".witnyx.yml: version: 1 is required.");
    }

    @Test
    void onlyVersionOneIsKnown() {
        assertConfigError("version: 2\n", ".witnyx.yml: version must be 1, found 2.");
    }

    @Test
    void anUnknownFieldNamesItsLine() {
        assertConfigError("version: 1\nfailon: [none]\n", ".witnyx.yml:2: failon: unknown field.");
    }

    @Test
    void anUnknownFieldInAnEntryNamesItsPath() {
        assertThatThrownBy(() -> parse(entry(VALID + "    approvedby: Jane Doe <jane@example.com>\n")))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage())
                            .startsWith(".witnyx.yml:")
                            .endsWith(": notAffected[0].approvedby: unknown field.");
                });
    }

    @Test
    void aWrongTypeNamesTheFieldAndLine() {
        assertConfigError("version: one\n", ".witnyx.yml:1: version: expected a whole number.");
        assertConfigError("version: 1\nproduct: shop\n", ".witnyx.yml:2: product: expected a mapping of fields.");
        assertConfigError("- version\n- 1\n", ".witnyx.yml:1: (top level): expected a mapping of fields.");
        // A fraction is not read as a whole number any more (ACCEPT_FLOAT_AS_INT is off).
        assertConfigError("version: 1.5\n", ".witnyx.yml:1: version: expected a whole number.");
        assertConfigError("version: 1.0\n", ".witnyx.yml:1: version: expected a whole number.");
        // Too large for its field is a type error with the path, not broken YAML.
        assertConfigError("version: 99999999999\n",
                ".witnyx.yml:1: version: expected a whole number (the value is out of range).");
    }

    @Test
    void brokenYamlIsAConfigErrorWithALine() {
        assertThatThrownBy(() -> parse("version: 1\nfailOn: [exploited\n"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).matches("\\.witnyx\\.yml:\\d+: not valid YAML \\(.*\\)\\.");
                });
    }

    @Test
    void aSecondYamlDocumentIsAnError() {
        assertConfigError("version: 1\n---\nversion: 2\n",
                ".witnyx.yml:3: a second YAML document starts here; keep one document in the file.");
        assertConfigError("version: 1\n---\nfailOn: [none]\n",
                ".witnyx.yml:3: a second YAML document starts here; keep one document in the file.");
        // An opening "---" and a closing "..." mark one document; they still load.
        assertThat(parse("---\nversion: 1\n").failOn()).isNull();
        assertThat(parse("version: 1\n...\n").failOn()).isNull();
    }

    @Test
    void aBrokenSecondYamlDocumentIsAnErrorToo() {
        // The second document starts before the broken part, so the message names where it starts.
        assertConfigError("version: 1\n---\nfailOn: [exploited\n",
                ".witnyx.yml:3: a second YAML document starts here; keep one document in the file.");
        // Broken where the second document begins: still an error, as broken YAML.
        assertThatThrownBy(() -> parse("version: 1\n---\n\"unclosed\n"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).matches("\\.witnyx\\.yml:\\d+: not valid YAML \\(.*\\)\\.");
                });
    }

    @Test
    void remembersWhichFileTheConfigCameFrom(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("ci-witnyx.yml");
        Files.writeString(file, "version: 1\n");
        Files.writeString(dir.resolve(".witnyx.yml"), "version: 1\n");

        assertThat(loader.load(file).source()).isEqualTo(file.toString());
        assertThat(loader.loadFromRepository(dir).source()).isEqualTo(".witnyx.yml");
        assertThat(parse("version: 1\n").source()).isEqualTo(FILE);
        assertThat(WitnyxConfig.EMPTY.source()).isNull();
        assertThat(new WitnyxConfig(null, null, null, List.of()).source()).isNull();
    }

    @Test
    void withProductReplacesOnlyTheProduct() {
        WitnyxConfig config = parse("""
                version: 1
                failOn: [none]
                product:
                  name: from-file
                securityTxtUrl: https://example.com/.well-known/security.txt
                """);

        WitnyxConfig copy = config.withProduct(new ProductOverride("from-flag", "9.9"));

        assertThat(copy.product()).isEqualTo(new ProductOverride("from-flag", "9.9"));
        assertThat(copy.failOn()).isEqualTo(config.failOn());
        assertThat(copy.securityTxtUrl()).isEqualTo(config.securityTxtUrl());
        assertThat(copy.notAffected()).isEqualTo(config.notAffected());
        assertThat(copy.source()).isEqualTo(FILE);
        assertThat(config.product()).isEqualTo(new ProductOverride("from-file", null)); // unchanged
    }

    @Test
    void withSourceReplacesOnlyTheSource() {
        WitnyxConfig config = parse(entry(VALID + "failOn: [none]\nproduct:\n  name: from-file\n"));

        WitnyxConfig copy = config.withSource("ci/witnyx.yml");

        assertThat(copy).isEqualTo(new WitnyxConfig(config.failOn(), config.product(), config.securityTxtUrl(),
                config.notAffected(), "ci/witnyx.yml"));
        assertThat(config.source()).isEqualTo(FILE); // unchanged
    }

    @Test
    void aRepeatedFieldIsAnError() {
        assertThatThrownBy(() -> parse("version: 1\nversion: 1\n"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).startsWith(".witnyx.yml:").contains("version");
                });
    }

    @Test
    void failOnTakesAListOrASingleValue() {
        assertThat(parse("version: 1\nfailOn: [eol, exploited]\n").failOnRules())
                .containsExactly(FailOnRule.EXPLOITED, FailOnRule.EOL);
        assertThat(parse("version: 1\nfailOn: none\n").failOnRules()).containsExactly(FailOnRule.NONE);
        assertThat(parse("version: 1\nfailOn: [\"quality:80\"]\n").failOnRules())
                .containsExactly(FailOnRule.quality(80));
    }

    @Test
    void anUnknownFailOnValueNamesTheFile() {
        assertThatThrownBy(() -> parse("version: 1\nfailOn: [medium]\n"))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("Unknown value 'medium' in failOn in .witnyx.yml.");
                });
    }

    @Test
    void productFieldsAreOptionalAndBlankMeansUnset() {
        assertThat(parse("version: 1\nproduct:\n  name: shop\n  version: \"2.0\"\n").product())
                .isEqualTo(new ProductOverride("shop", "2.0"));
        assertThat(parse("version: 1\nproduct:\n  name: \" \"\n").product())
                .isEqualTo(new ProductOverride(null, null));
    }

    @Test
    void theSupportPeriodEndsInAMonthOrOnADay() {
        assertThat(parse("version: 1\nproduct:\n  supportUntil: 2031-12\n").product())
                .isEqualTo(new ProductOverride(null, null, new SupportUntil("2031-12", LocalDate.of(2031, 12, 31))));
        assertThat(parse("version: 1\nproduct:\n  name: shop\n  supportUntil: \" 2031-06-15 \"\n").product())
                .isEqualTo(new ProductOverride("shop", null,
                        new SupportUntil("2031-06-15", LocalDate.of(2031, 6, 15))));
        assertThat(parse("version: 1\nproduct:\n  supportUntil: 2031-06-15\n").product().supportUntil())
                .isEqualTo(new SupportUntil("2031-06-15", LocalDate.of(2031, 6, 15)));
        assertThat(parse("version: 1\nproduct:\n  supportUntil: 2032-02\n").product().supportUntil().lastDay())
                .isEqualTo(LocalDate.of(2032, 2, 29));
        assertThat(parse("version: 1\nproduct:\n  supportUntil:\n").product().supportUntil()).isNull();
        assertThat(parse("version: 1\nproduct:\n  supportUntil: \" \"\n").product().supportUntil()).isNull();
        assertThat(parse("version: 1\nproduct:\n  name: shop\n").product().supportUntil()).isNull();
    }

    @Test
    void theSupportPeriodMustBeAMonthOrADayThatExists() {
        for (String value : List.of("2031-13", "2031-00", "2031-02-30", "31-12", "2031/12", "December 2031",
                "203112", "+2031-12", "2031-12-31T00:00")) {
            assertConfigError("version: 1\nproduct:\n  supportUntil: \"" + value + "\"\n",
                    ".witnyx.yml: product.supportUntil: '" + value
                            + "' is not a month or a day (use YYYY-MM or YYYY-MM-DD).");
        }
        // A bare number is read as text, as product.version is, and refused the same way.
        assertConfigError("version: 1\nproduct:\n  supportUntil: 2031\n",
                ".witnyx.yml: product.supportUntil: '2031' is not a month or a day (use YYYY-MM or YYYY-MM-DD).");
    }

    @Test
    void aMisspeltSupportPeriodFieldIsAnUnknownField() {
        assertConfigError("version: 1\nproduct:\n  supportuntil: 2031-12\n",
                ".witnyx.yml:3: product.supportuntil: unknown field.");
    }

    @Test
    void theSecurityTxtUrlMustBeHttpsOrPlainHttpOnThisMachine() {
        // Ruling 10: RFC 9116 requires HTTPS; plain http is allowed only for a loopback host (tests, local previews).
        assertThat(parse("version: 1\nsecurityTxtUrl: http://localhost:8080/.well-known/security.txt\n").securityTxtUrl())
                .isEqualTo(URI.create("http://localhost:8080/.well-known/security.txt"));
        String message = ".witnyx.yml: securityTxtUrl: must be an absolute https URL "
                + "(plain http only for localhost, 127.0.0.1 or [::1]).";
        assertConfigError("version: 1\nsecurityTxtUrl: /.well-known/security.txt\n", message);
        assertConfigError("version: 1\nsecurityTxtUrl: ftp://example.com/security.txt\n", message);
        assertConfigError("version: 1\nsecurityTxtUrl: \"https://exa mple.com/\"\n", message);
        assertConfigError("version: 1\nsecurityTxtUrl: http://example.com/.well-known/security.txt\n", message);
    }

    @Test
    void decidesWhichSecurityTxtUrlsMayBeFetched() {
        assertThat(ConfigLoader.isAllowedSecurityTxtUrl(URI.create("https://example.com/.well-known/security.txt")))
                .isTrue();
        assertThat(ConfigLoader.isAllowedSecurityTxtUrl(URI.create("HTTPS://example.com/.well-known/security.txt")))
                .isTrue();
        assertThat(ConfigLoader.isAllowedSecurityTxtUrl(URI.create("http://127.0.0.1:8080/.well-known/security.txt")))
                .isTrue();
        assertThat(ConfigLoader.isAllowedSecurityTxtUrl(URI.create("http://LOCALHOST/.well-known/security.txt")))
                .isTrue();
        assertThat(ConfigLoader.isAllowedSecurityTxtUrl(URI.create("http://[::1]:8080/.well-known/security.txt")))
                .isTrue();
        assertThat(ConfigLoader.isAllowedSecurityTxtUrl(URI.create("http://example.com/.well-known/security.txt")))
                .isFalse();
        assertThat(ConfigLoader.isAllowedSecurityTxtUrl(URI.create("security.txt"))).isFalse();
        assertThat(ConfigLoader.isAllowedSecurityTxtUrl(URI.create("file:///etc/passwd"))).isFalse();
        assertThat(ConfigLoader.isAllowedSecurityTxtUrl(null)).isFalse();
        // An @ in the path is not user info.
        assertThat(ConfigLoader.isAllowedSecurityTxtUrl(URI.create("https://example.com/@team/SECURITY.md"))).isTrue();
    }

    /** The report names the URL as given, so nothing in it but the address may be a secret. */
    @ParameterizedTest
    @ValueSource(strings = {
            "https://user:s3cr3t@example.com/.well-known/security.txt",
            "https://s3cr3t@example.com/.well-known/security.txt",
            "https://@example.com/.well-known/security.txt",
            "https://example.com/.well-known/security.txt?token=s3cr3t",
            "https://example.com/.well-known/security.txt?",
            "https://example.com?token=s3cr3t",
            "https://example.com/.well-known/security.txt#s3cr3t",
            "https://example.com/.well-known/security.txt#",
            "http://user:s3cr3t@localhost:8080/.well-known/security.txt",
            "http://127.0.0.1:8080/.well-known/security.txt?token=s3cr3t"})
    void aUrlWithUserInfoAQueryOrAFragmentIsNeverAllowed(String url) {
        assertThat(ConfigLoader.usesAllowedSchemeAndHost(URI.create(url))).isTrue();
        assertThat(ConfigLoader.isAllowedSecurityTxtUrl(URI.create(url))).isFalse();
        assertConfigError("version: 1\nsecurityTxtUrl: \"" + url + "\"\n",
                ".witnyx.yml: securityTxtUrl: must not contain a user name, password, query or fragment "
                        + "(the URL is written into every report).");
    }

    @Test
    void aSchemeThatIsNotAllowedIsReportedBeforeUserInfo() {
        assertConfigError("version: 1\nsecurityTxtUrl: http://user:s3cr3t@example.com/.well-known/security.txt\n",
                ".witnyx.yml: securityTxtUrl: must be an absolute https URL "
                        + "(plain http only for localhost, 127.0.0.1 or [::1]).");
    }

    @Test
    void anEntryWithoutApprovalIsPendingReview() {
        NotAffectedEntry e = parse(entry(VALID + "    assessedBy: claude-code (agent)\n")).notAffected().getFirst();

        assertThat(e.approved()).isFalse();
        assertThat(e.approvedBy()).isNull();
        assertThat(e.approvedOn()).isNull();
        assertThat(e.note()).isNull();
        assertThat(e.assessedBy()).isEqualTo("claude-code (agent)");
    }

    @Test
    void anEntryNeedsAnIdAComponentAJustificationAndAnExpiryDate() {
        assertConfigError("version: 1\nnotAffected:\n  - component: pkg:maven/org.example/lib\n" + VALID,
                ".witnyx.yml: notAffected[0].id: is required.");
        assertConfigError("version: 1\nnotAffected:\n  - id: CVE-2025-12345\n" + VALID,
                ".witnyx.yml: notAffected[0].component: is required.");
        assertConfigError(entry("    expires: 2027-05-20\n"),
                ".witnyx.yml: notAffected[0].justification: is required.");
        assertConfigError(entry("    justification: component_not_present\n"),
                ".witnyx.yml: notAffected[0].expires: is required.");
    }

    @Test
    void checksTheFormatOfEachField() {
        assertConfigError("version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: org.example:lib\n" + VALID,
                ".witnyx.yml: notAffected[0].component: 'org.example:lib' is not a package URL "
                        + "(pkg:type/namespace/name).");
        assertConfigError(entry("    justification: not_used\n    expires: 2027-05-20\n"),
                ".witnyx.yml: notAffected[0].justification: 'not_used' is not one of component_not_present, "
                        + "vulnerable_code_not_present, vulnerable_code_not_in_execute_path, "
                        + "vulnerable_code_cannot_be_controlled_by_adversary, inline_mitigations_already_exist.");
        assertConfigError(entry("    justification: component_not_present\n    expires: 2027-02-30\n"),
                ".witnyx.yml: notAffected[0].expires: '2027-02-30' is not a date (use YYYY-MM-DD).");
    }

    @Test
    void anApprovalNeedsAPersonsEmailAndADate() {
        assertConfigError(entry(VALID + "    approvedBy: claude-code\n    approvedOn: 2026-11-20\n"),
                ".witnyx.yml: notAffected[0].approvedBy: must contain the approver's email address, "
                        + "for example Jane Doe <jane@example.com>.");
        // A pinned package is not an email address: the domain needs an alphabetic top-level domain.
        assertConfigError(entry(VALID + "    approvedBy: build lodash@4.17.21\n    approvedOn: 2026-11-20\n"),
                ".witnyx.yml: notAffected[0].approvedBy: must contain the approver's email address, "
                        + "for example Jane Doe <jane@example.com>.");
        assertConfigError(entry(VALID + "    approvedBy: Jane Doe <jane@example.com>\n"),
                ".witnyx.yml: notAffected[0].approvedOn: is required when approvedBy is set.");
        assertConfigError(entry(VALID + "    approvedOn: 2026-11-20\n"),
                ".witnyx.yml: notAffected[0].approvedOn: is set but approvedBy is empty; "
                        + "leave both empty until a person approves.");
    }

    @Test
    void anApprovalLastsAtMostTwelveMonths() {
        String approved = "    justification: component_not_present\n    approvedBy: Jane Doe <jane@example.com>\n"
                + "    approvedOn: 2026-11-20\n";

        assertThat(parse(entry(approved + "    expires: 2027-11-20\n")).notAffected().getFirst().expires())
                .isEqualTo(LocalDate.parse("2027-11-20"));
        assertConfigError(entry(approved + "    expires: 2027-11-21\n"),
                ".witnyx.yml: notAffected[0].expires: must be at most 12 months after approvedOn "
                        + "(2027-11-20 at the latest).");
        assertConfigError(entry(approved + "    expires: 2026-11-20\n"),
                ".witnyx.yml: notAffected[0].expires: must be after approvedOn (2026-11-20).");
    }

    @Test
    void anEntryCannotRepeatAnother() {
        String one = "  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n" + VALID;
        String two = "  - id: cve-2025-12345\n    component: pkg:maven/org.example/lib\n" + VALID;

        assertConfigError("version: 1\nnotAffected:\n" + one + two,
                ".witnyx.yml: notAffected[1] repeats notAffected[0] (same id and component).");
    }

    @Test
    void anEmptyEntryIsAnError() {
        assertConfigError("version: 1\nnotAffected:\n  -\n", ".witnyx.yml: notAffected[0]: is empty.");
    }

    @Test
    void loadsAFileWithAByteOrderMarkAndNamesItInErrors(@TempDir Path dir) throws IOException {
        Path file = dir.resolve(".witnyx.yml");
        Files.writeString(file, (char) 0xFEFF + "version: 1\nfailOn: [none]\n");
        assertThat(loader.load(file).failOnRules()).containsExactly(FailOnRule.NONE);

        Files.writeString(file, "version: 1\nfailon: [none]\n");
        assertThatThrownBy(() -> loader.load(file)).hasMessage(file + ":2: failon: unknown field.");
    }

    @Test
    void aMissingFileIsAConfigError(@TempDir Path dir) {
        Path file = dir.resolve("missing.yml");

        assertThatThrownBy(() -> loader.load(file))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("Config file not found: " + file + ".");
                    assertThat(e.hint()).isEqualTo("Check the path given to --config.");
                });
    }

    @Test
    void refusesAFileLargerThan256KiB(@TempDir Path dir) throws IOException {
        Path file = dir.resolve(".witnyx.yml");
        Files.writeString(file, "version: 1\n" + "#".repeat(256 * 1024));

        assertThatThrownBy(() -> loader.load(file))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo(file + " is larger than 256 KiB.");
                });
    }

    @Test
    void anEmptyFailOnValueIsAnError() {
        assertConfigError("version: 1\nfailOn: [exploited, ~]\n", ".witnyx.yml: failOn[1]: is empty.");
        assertConfigError("version: 1\nfailOn:\n  - exploited\n  -\n", ".witnyx.yml: failOn[1]: is empty.");
        assertConfigError("version: 1\nfailOn: [\" \"]\n", ".witnyx.yml: failOn[0]: is empty.");
    }

    @Test
    void aHugeApprovedByIsRejectedQuickly() {
        String yaml = entry(VALID + "    approvedBy: " + "a".repeat(200_000) + "\n    approvedOn: 2026-11-20\n");

        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> assertConfigError(yaml,
                ".witnyx.yml: notAffected[0].approvedBy: must contain the approver's email address, "
                        + "for example Jane Doe <jane@example.com>."));
    }

    @Test
    void aDateNeedsAFourDigitYear() {
        String approved = "    justification: component_not_present\n    approvedBy: Jane Doe <jane@example.com>\n";

        // LocalDate.parse accepts a signed year of up to nine digits; adding 12 months to it would overflow.
        assertConfigError(entry(approved + "    approvedOn: \"+999999999-01-15\"\n    expires: \"+999999999-06-01\"\n"),
                ".witnyx.yml: notAffected[0].expires: '+999999999-06-01' is not a date (use YYYY-MM-DD).");
        assertConfigError(entry(approved + "    approvedOn: \"+999999999-01-15\"\n    expires: 2027-05-20\n"),
                ".witnyx.yml: notAffected[0].approvedOn: '+999999999-01-15' is not a date (use YYYY-MM-DD).");
        assertConfigError(entry("    justification: component_not_present\n    expires: \"+10000-01-01\"\n"),
                ".witnyx.yml: notAffected[0].expires: '+10000-01-01' is not a date (use YYYY-MM-DD).");
        assertConfigError(entry("    justification: component_not_present\n    expires: 27-05-20\n"),
                ".witnyx.yml: notAffected[0].expires: '27-05-20' is not a date (use YYYY-MM-DD).");
        assertThat(parse(entry(approved + "    approvedOn: 9999-01-15\n    expires: 9999-06-01\n")).notAffected()
                .getFirst().expires()).isEqualTo(LocalDate.of(9999, 6, 1));
    }

    private static final String REPOSITORY_HINT =
            "Commit .witnyx.yml as a regular file in the repository, or name a config file with --config.";

    /** Creates a symbolic link, or skips the test where the file system cannot. */
    private static void link(Path link, Path target) {
        try {
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException e) {
            Assumptions.abort("symbolic links are not supported here: " + e);
        }
    }

    private void assertRepositoryConfigError(Path repo, String message) {
        assertThatThrownBy(() -> loader.loadFromRepository(repo))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo(message);
                    assertThat(e.hint()).isEqualTo(REPOSITORY_HINT);
                });
    }

    @Test
    void aRepositoryWithoutAConfigFileHasNoConfig(@TempDir Path repo) {
        assertThat(loader.loadFromRepository(repo)).isEqualTo(WitnyxConfig.EMPTY);
    }

    @Test
    void readsTheConfigFileAtTheRepositoryRoot(@TempDir Path repo) throws IOException {
        Files.writeString(repo.resolve(".witnyx.yml"), "version: 1\nfailOn: [none]\n");

        assertThat(loader.loadFromRepository(repo).failOnRules()).containsExactly(FailOnRule.NONE);
    }

    @Test
    void refusesARepositoryConfigThatLinksOutsideTheRepository(@TempDir Path repo, @TempDir Path outside)
            throws IOException {
        Files.writeString(outside.resolve("cfg.yml"), "version: 1\nfailOn: [none]\n");
        Path file = repo.resolve(".witnyx.yml");
        link(file, outside.resolve("cfg.yml"));

        // A pull request can commit such a link; the file would then name any file the build can read.
        assertRepositoryConfigError(repo, file + " must be a regular file inside the repository; "
                + "it is a link that leads outside the repository.");
    }

    @Test
    void aRepositoryConfigLinkThatStaysInsideStillLoads(@TempDir Path repo) throws IOException {
        Files.createDirectories(repo.resolve("config"));
        Files.writeString(repo.resolve("config").resolve("witnyx.yml"), "version: 1\nfailOn: [none]\n");
        link(repo.resolve(".witnyx.yml"), Path.of("config", "witnyx.yml"));

        assertThat(loader.loadFromRepository(repo).failOnRules()).containsExactly(FailOnRule.NONE);
    }

    @Test
    void refusesARepositoryConfigThatIsNotARegularFile(@TempDir Path repo) throws IOException {
        Path file = repo.resolve(".witnyx.yml");
        Files.createDirectory(file);

        assertRepositoryConfigError(repo, file + " must be a regular file inside the repository; "
                + "it is not a regular file.");
    }

    @Test
    void refusesARepositoryConfigLinkToAMissingFile(@TempDir Path repo) {
        Path file = repo.resolve(".witnyx.yml");
        link(file, repo.resolve("missing.yml"));

        assertRepositoryConfigError(repo, file + " must be a regular file inside the repository; "
                + "it is a link to a missing file.");
    }

    @Test
    void refusesARepositoryConfigLargerThan256KiB(@TempDir Path repo) throws IOException {
        Path file = repo.resolve(".witnyx.yml");
        Files.writeString(file, "version: 1\n" + "#".repeat(256 * 1024));

        assertThatThrownBy(() -> loader.loadFromRepository(repo))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo(file + " is larger than 256 KiB.");
                });
    }

    @Test
    void acceptsAConfigFileOfExactly256KiB(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("config.yml");
        String head = "version: 1\n";
        Files.writeString(file, head + "#".repeat(256 * 1024 - head.length()));

        assertThat(loader.load(file).failOnRules()).isNull();
    }

    @Test
    void aConfigFileNamedByTheOperatorMayLinkAnywhere(@TempDir Path dir, @TempDir Path outside) throws IOException {
        Files.writeString(outside.resolve("cfg.yml"), "version: 1\nfailOn: [none]\n");
        Path file = dir.resolve("config.yml");
        link(file, outside.resolve("cfg.yml"));

        // --config is the operator's own choice, not repository content, so links are followed.
        assertThat(loader.load(file).failOnRules()).containsExactly(FailOnRule.NONE);
    }

    @Test
    void aConfigFileNamedByTheOperatorMustBeARegularFile(@TempDir Path dir) {
        assertThatThrownBy(() -> loader.load(dir))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo("Config file is not a regular file: " + dir + ".");
                    assertThat(e.hint()).isEqualTo("Check the path given to --config.");
                });
    }

    @Test
    void aDeviceThatNeverEndsIsNotReadAsAConfigFile() {
        Path zero = Path.of("/dev/zero");
        Assumptions.assumeTrue(Files.exists(zero), "needs /dev/zero");

        // Files.size reports 0 for a device, so a size check alone would read without end.
        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> assertThatThrownBy(() -> loader.load(zero))
                .isInstanceOfSatisfying(WitnyxException.class,
                        e -> assertThat(e.getMessage()).isEqualTo("Config file is not a regular file: " + zero + ".")));
    }

    @Test
    void readsAtMost256KiBOfAFileThatReportsNoSize() {
        Path pagemap = Path.of("/proc/self/pagemap");
        Assumptions.assumeTrue(Files.isRegularFile(pagemap) && Files.isReadable(pagemap), "needs Linux /proc");

        // /proc files report size 0 but can hold far more; the read stops after 256 KiB and one byte.
        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> assertThatThrownBy(() -> loader.load(pagemap))
                .isInstanceOfSatisfying(WitnyxException.class,
                        e -> assertThat(e.code()).isEqualTo(ErrorCode.CONFIG)));
    }
}
