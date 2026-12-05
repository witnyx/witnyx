package com.witnyx.core.policy;

import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.SchemaAssert;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The config schema and ConfigLoader agree on the fields and on every value the tests above list. The documented
 * differences (the schema's description lists them; Plan 3A ruling 14) are each pinned below with their direction,
 * so the list cannot go stale.
 */
class ConfigSchemaTest {

    private static final String SCHEMA = Schemas.resource("config");
    private static final YAMLMapper YAML = new YAMLMapper();

    /** The example of spec §8.3, comments included. */
    private static final String SPEC_EXAMPLE = """
            version: 1
            failOn: [exploited]                 # same values as --fail-on; the flag wins
            product:                            # optional; defaults come from SBOM metadata
              name: my-app
            securityTxtUrl: https://example.com/.well-known/security.txt
            notAffected:
              - id: CVE-2025-12345
                component: pkg:maven/org.example/lib      # purl without version = all versions
                justification: vulnerable_code_not_in_execute_path
                note: We never call the affected parser.
                assessedBy: claude-code (agent)
                approvedBy: Jane Doe <jane@example.com>   # a person; required for the entry to count
                approvedOn: 2026-11-20
                expires: 2027-05-20                        # required; at most 12 months after approvedOn
            """;

    private final ConfigLoader loader = new ConfigLoader();

    private static List<String> problems(String yaml) throws Exception {
        return SchemaAssert.problems(SCHEMA, YAML.readTree(yaml));
    }

    @Test
    void theSpecExampleMatchesTheSchema() throws Exception {
        loader.parse(SPEC_EXAMPLE, ".witnyx.yml");

        assertThat(problems(SPEC_EXAMPLE)).isEmpty();
    }

    /** Configs that ConfigLoaderTest accepts, plus an entry whose approval fields are left empty. */
    @ParameterizedTest
    @ValueSource(strings = {
            "version: 1\n",
            "version: 1\nfailOn: [eol, exploited]\n",
            "version: 1\nfailOn: none\n",
            "version: 1\nfailOn: [\"quality:80\"]\n",
            "version: 1\nproduct:\n  name: shop\n  version: \"2.0\"\n",
            "version: 1\nproduct:\n  name: \" \"\n",
            "version: 1\nproduct:\n  supportUntil: 2031-12\n",
            "version: 1\nproduct:\n  name: shop\n  supportUntil: 2031-06-15\n",
            "version: 1\nproduct:\n  supportUntil: \" 2031-12 \"\n",
            "version: 1\nproduct:\n  supportUntil:\n",
            "version: 1\nproduct:\n  supportUntil: \"\"\n",
            "version: 1\nsecurityTxtUrl: http://localhost:8080/.well-known/security.txt\n",
            "version: 1\nsecurityTxtUrl: https://example.com/.well-known/security.txt\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 2027-05-20\n"
                    + "    assessedBy: claude-code (agent)\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 2027-05-20\n    approvedBy:\n"
                    + "    approvedOn:\n"})
    void configsTheLoaderAcceptsMatchTheSchema(String yaml) throws Exception {
        loader.parse(yaml, ".witnyx.yml");

        assertThat(problems(yaml)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "version: 1\nfailon: [none]\n",
            "version: 2\n",
            "version: 1\nfailOn: [medium]\n",
            "version: 1\nfailOn: [none, exploited]\n",
            "version: 1\nproduct:\n  name: shop\n  vendor: example\n",
            "version: 1\nproduct:\n  supportuntil: 2031-12\n",
            "version: 1\nsupportUntil: 2031-12\n",
            "version: 1\nproduct:\n  supportUntil: 2031/12\n",
            "version: 1\nproduct:\n  supportUntil: 2031\n",
            "version: 1\nproduct:\n  supportUntil: 31-12\n",
            "version: 1\nsecurityTxtUrl: http://example.com/.well-known/security.txt\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 2027-05-20\n"
                    + "    approvedby: Jane Doe <jane@example.com>\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 2027-05-20\n"
                    + "    approvedBy: Jane Doe <jane@example.com>\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 2027-05-20\n    approvedOn: 2026-11-01\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 2027-05-20\n"
                    + "    approvedBy: Jane Doe\n    approvedOn: 2026-11-01\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: lib\n"
                    + "    justification: component_not_present\n    expires: 2027-05-20\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: not_used\n    expires: 2027-05-20\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 20.05.2027\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 2027-05-20\n"
                    + "    approvedBy: Jane <jane@exa_mple.com>\n    approvedOn: 2026-11-01\n"})
    void configsTheLoaderRejectsAreRejectedByTheSchema(String yaml) throws Exception {
        assertThatThrownBy(() -> loader.parse(yaml, ".witnyx.yml")).isInstanceOf(WitnyxException.class);

        assertThat(problems(yaml)).isNotEmpty();
    }

    private static final String ENTRY = "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n"
            + "    component: pkg:maven/org.example/lib\n    justification: component_not_present\n"
            + "    expires: 2027-05-20\n";

    /** Documented differences where the loader refuses and the schema accepts. */
    @ParameterizedTest
    @ValueSource(strings = {
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 2027-05-20\n"
                    + "  - id: cve-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 2027-05-20\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 2027-02-30\n",
            "version: 1.0\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 2026-11-01\n"
                    + "    approvedBy: Jane <jane@example.com>\n    approvedOn: 2026-11-01\n",
            "version: 1\nfailOn: [\"quality:80\", \"quality:60\"]\n",
            "version: 1\nsecurityTxtUrl: https://ex_ample.com/\n",
            "version: 1\nsecurityTxtUrl: https://:443/\n",
            "version: 1\nproduct:\n  supportUntil: 2031-13\n",
            "version: 1\nproduct:\n  supportUntil: 2031-02-30\n"})
    void documentedDifferenceTheLoaderIsStricter(String yaml) throws Exception {
        assertThatThrownBy(() -> loader.parse(yaml, ".witnyx.yml")).isInstanceOf(WitnyxException.class);

        assertThat(problems(yaml)).isEmpty();
    }

    @Test
    void documentedDifferenceTheLoaderIsStricterOnExpiryTooFarOut() throws Exception {
        String yaml = ENTRY.replace("2027-05-20", "2029-05-20") + "    approvedBy: Jane <jane@example.com>\n"
                + "    approvedOn: 2026-11-01\n";

        assertThatThrownBy(() -> loader.parse(yaml, ".witnyx.yml")).isInstanceOf(WitnyxException.class);
        assertThat(problems(yaml)).isEmpty();
    }

    /** Documented differences where the loader accepts and the schema refuses. */
    @ParameterizedTest
    @ValueSource(strings = {
            "version: \"1\"\n",
            "version: 1\nfailOn: [\"EXPLOITED\"]\n",
            "version: 1\nproduct:\n  name: 123\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: 2027-05-20\n    note: 5\n"})
    void documentedDifferenceTheLoaderIsMoreLenient(String yaml) throws Exception {
        loader.parse(yaml, ".witnyx.yml");

        assertThat(problems(yaml)).isNotEmpty();
    }

    /** Where the loader strips, lowercases or coerces, the schema agrees on what it can state cheaply. */
    @ParameterizedTest
    @ValueSource(strings = {
            "version: 1\nsecurityTxtUrl: HTTPS://example.com/.well-known/security.txt\n",
            "version: 1\nsecurityTxtUrl: http://LOCALHOST:8080/security.txt\n",
            "version: 1\nfailOn: [\" exploited \"]\n",
            "version: 1\nproduct:\n  name: shop\n  version: true\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg://maven/org.example/lib\n"
                    + "    justification: component_not_present\n    expires: \" 2027-05-20 \"\n",
            "version: 1\nnotAffected:\n  - id: CVE-2025-12345\n    component: pkg:c2pa/lib\n"
                    + "    justification: component_not_present\n    expires: 2027-05-20\n"})
    void whereTheSchemaAndLoaderAgreeOnLenientInput(String yaml) throws Exception {
        loader.parse(yaml, ".witnyx.yml");

        assertThat(problems(yaml)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"quality:080", "quality:000", "quality:100%", "quality:0"})
    void qualityMinimumsAreAcceptedByBoth(String rule) throws Exception {
        String yaml = "version: 1\nfailOn: [\"" + rule + "\"]\n";
        loader.parse(yaml, ".witnyx.yml");

        assertThat(problems(yaml)).isEmpty();
    }

    @Test
    void aQualityMinimumAbove100IsRefusedByBoth() throws Exception {
        String yaml = "version: 1\nfailOn: [\"quality:101\"]\n";

        assertThatThrownBy(() -> loader.parse(yaml, ".witnyx.yml")).isInstanceOf(WitnyxException.class);
        assertThat(problems(yaml)).isNotEmpty();
    }

    /** Contacts.EMAIL lets the local part follow another @, and only Java's own whitespace separates. */
    @Test
    void anEmailWhoseLocalPartFollowsAnAtSignIsAcceptedByBoth() throws Exception {
        String yaml = ENTRY + "    approvedBy: a@b@example.com\n    approvedOn: 2026-11-01\n";
        loader.parse(yaml, ".witnyx.yml");

        assertThat(problems(yaml)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"pkg:maven/#frag", "pkg:maven/?q"})
    void aPurlWithoutANameIsRefusedByBoth(String component) throws Exception {
        String yaml = ENTRY.replace("pkg:maven/org.example/lib", "\"" + component + "\"");

        assertThatThrownBy(() -> loader.parse(yaml, ".witnyx.yml")).isInstanceOf(WitnyxException.class);
        assertThat(problems(yaml)).isNotEmpty();
    }

    @Test
    void aUrlWithASpaceInsideIsRefusedByBoth() throws Exception {
        for (String url : List.of("https://example.com/.well-known/security txt", "https://exa mple.com/")) {
            String yaml = "version: 1\nsecurityTxtUrl: \"" + url + "\"\n";

            assertThatThrownBy(() -> loader.parse(yaml, ".witnyx.yml")).isInstanceOf(WitnyxException.class);
            assertThat(problems(yaml)).as(url).isNotEmpty();
        }
    }

    /** The URL is written into every report, so both refuse anything in it but the address. */
    @ParameterizedTest
    @ValueSource(strings = {
            "https://user:s3cr3t@example.com/.well-known/security.txt",
            "https://s3cr3t@example.com/.well-known/security.txt",
            "https://@example.com/.well-known/security.txt",
            "https://example.com/.well-known/security.txt?token=s3cr3t",
            "https://example.com/.well-known/security.txt?",
            "https://example.com?token=s3cr3t",
            "https://example.com/.well-known/security.txt#s3cr3t",
            "https://example.com#s3cr3t",
            "http://user:s3cr3t@localhost:8080/.well-known/security.txt",
            "http://localhost:8080/.well-known/security.txt?token=s3cr3t",
            "http://[::1]/.well-known/security.txt#s3cr3t"})
    void aUrlWithUserInfoAQueryOrAFragmentIsRefusedByBoth(String url) throws Exception {
        String yaml = "version: 1\nsecurityTxtUrl: \"" + url + "\"\n";

        assertThatThrownBy(() -> loader.parse(yaml, ".witnyx.yml")).isInstanceOf(WitnyxException.class);
        assertThat(problems(yaml)).as(url).isNotEmpty();
    }

    @Test
    void anAtSignInThePathIsAcceptedByBoth() throws Exception {
        String yaml = "version: 1\nsecurityTxtUrl: https://example.com/@team/security.txt\n";
        loader.parse(yaml, ".witnyx.yml");

        assertThat(problems(yaml)).isEmpty();
    }

    @Test
    void aUrlWithSpacesAroundItIsAcceptedByBoth() throws Exception {
        // The loader strips them, and the schema's pattern allows them.
        String yaml = "version: 1\nsecurityTxtUrl: \" https://example.com/.well-known/security.txt \"\n";
        loader.parse(yaml, ".witnyx.yml");

        assertThat(problems(yaml)).isEmpty();
    }

    @Test
    void aComponentWithoutANameIsRefusedByBoth() throws Exception {
        String yaml = ENTRY.replace("pkg:maven/org.example/lib", "\"pkg:maven/\"");

        assertThatThrownBy(() -> loader.parse(yaml, ".witnyx.yml")).isInstanceOf(WitnyxException.class);
        assertThat(problems(yaml)).isNotEmpty();
    }
}
