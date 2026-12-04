package com.witnyx.core.vex;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

class VexReaderTest {

    private static VexDocument read(String json) {
        return VexReader.read(json.getBytes(StandardCharsets.UTF_8), "supplier.vex.json");
    }

    // The specification's own example (OPENVEX-SPEC.md, "Example"), without its trailing commas.
    private static final String SPRING = """
            {
              "@context": "https://openvex.dev/ns/v0.2.0",
              "@id": "https://openvex.dev/docs/public/vex-2e67563e",
              "author": "Spring Builds <spring-builds@users.noreply.github.com>",
              "role": "Project Release Bot",
              "timestamp": "2023-01-16T19:07:16.853479631-06:00",
              "version": 1,
              "statements": [
                {
                  "vulnerability": {"@id": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228", "name": "CVE-2021-44228",
                                    "aliases": ["GHSA-jfh8-c2jp-5v3q"]},
                  "products": [
                    {"@id": "pkg:maven/org.springframework.boot/spring-boot@2.6.0-M3",
                     "identifiers": {"purl": "pkg:maven/org.springframework.boot/spring-boot@2.6.0-M3"}}
                  ],
                  "status": "not_affected",
                  "justification": "vulnerable_code_not_in_execute_path",
                  "impact_statement": "Spring Boot users are only affected if they switched to Log4J2."
                }
              ]
            }
            """;

    @Test
    void readsAnOpenVexStatementAboutAProduct() {
        VexDocument document = read(SPRING);

        assertThat(document.format()).isEqualTo(VexDocument.Format.OPENVEX);
        assertThat(document.id()).isEqualTo("https://openvex.dev/docs/public/vex-2e67563e");
        assertThat(document.author()).isEqualTo("Spring Builds <spring-builds@users.noreply.github.com>");
        assertThat(document.claims()).singleElement().satisfies(claim -> {
            assertThat(claim.vulnerability()).isEqualTo("CVE-2021-44228");
            assertThat(claim.status()).isEqualTo("not_affected");
            assertThat(claim.justification()).isEqualTo("vulnerable_code_not_in_execute_path");
            assertThat(claim.detail()).isEqualTo("Spring Boot users are only affected if they switched to Log4J2.");
            assertThat(claim.timestamp()).isEqualTo(Instant.parse("2023-01-17T01:07:16.853479631Z"));
            assertThat(claim.purl()).isEqualTo("pkg:maven/org.springframework.boot/spring-boot@2.6.0-M3");
            assertThat(claim.product()).isNull();
            assertThat(claim.problem()).isNull();
        });
    }

    @Test
    void aStatementWithSubcomponentsIsAboutEachSubcomponentAsPartOfTheProduct() {
        VexDocument document = read("""
                {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "urn:x", "author": "Wolfi",
                 "timestamp": "2026-11-01T00:00:00Z", "version": 1,
                 "statements": [{
                   "vulnerability": {"name": "CVE-2023-1"},
                   "products": [{"@id": "pkg:apk/wolfi/product@1.23.0-r1?arch=armv7",
                                 "subcomponents": [{"@id": "pkg:maven/org.apache.logging.log4j/log4j-core@2.4"},
                                                   {"identifiers": {"purl": "pkg:npm/lodash@4.17.20"}},
                                                   {"identifiers": {"cpe23": "cpe:2.3:a:acme:thing:1:*:*:*:*:*:*:*"}}]}],
                   "status": "not_affected", "justification": "vulnerable_code_not_present",
                   "timestamp": "2026-11-15T08:00:00Z"}]}
                """);

        assertThat(document.claims()).extracting(VexClaim::purl, VexClaim::product, VexClaim::problem).containsExactly(
                tuple("pkg:maven/org.apache.logging.log4j/log4j-core@2.4", "pkg:apk/wolfi/product@1.23.0-r1?arch=armv7",
                        null),
                tuple("pkg:npm/lodash@4.17.20", "pkg:apk/wolfi/product@1.23.0-r1?arch=armv7", null),
                tuple(null, "pkg:apk/wolfi/product@1.23.0-r1?arch=armv7", VexReader.NO_PURL));
        assertThat(document.claims().getFirst().timestamp()).isEqualTo(Instant.parse("2026-11-15T08:00:00Z"));
        assertThat(document.claims().get(2).subject()).isEqualTo("cpe:2.3:a:acme:thing:1:*:*:*:*:*:*:*");
    }

    @Test
    void readsTheOlderOpenVexFormWithPlainTextsAndAProductWithoutAPackageUrl() {
        VexDocument document = read("""
                {"@context": "https://openvex.dev/ns", "@id": "urn:old", "author": "Old tool",
                 "timestamp": "2023-01-01T00:00:00Z", "version": 1,
                 "statements": [
                   {"vulnerability": "CVE-2022-1", "products": ["pkg:npm/a@1"], "status": "fixed"},
                   {"vulnerability": {"name": "CVE-2022-2"}, "products": [{"hashes": {"sha-256": "abc"}}],
                    "status": "not_affected", "justification": "component_not_present"},
                   {"products": ["pkg:npm/a@1"], "status": "not_affected"},
                   {"vulnerability": {"name": "CVE-2022-3"}, "status": "not_affected"}
                 ]}
                """);

        assertThat(document.claims()).extracting(VexClaim::vulnerability, VexClaim::purl, VexClaim::status,
                        VexClaim::problem)
                .containsExactly(
                        tuple("CVE-2022-1", "pkg:npm/a@1", "fixed", null),
                        tuple("CVE-2022-2", null, "not_affected", VexReader.NO_PURL),
                        tuple(null, "pkg:npm/a@1", "not_affected", VexReader.NO_VULNERABILITY),
                        tuple("CVE-2022-3", null, "not_affected", VexReader.NO_PRODUCT));
        assertThat(document.claims().getFirst().timestamp()).isEqualTo(Instant.parse("2023-01-01T00:00:00Z"));
    }

    // The example on cyclonedx.org/use-cases/vulnerability-exploitability/, cut down, with a library added.
    private static final String CYCLONEDX = """
            {
              "bomFormat": "CycloneDX", "specVersion": "1.7",
              "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "version": 1,
              "metadata": {
                "timestamp": "2025-01-21T12:00:00Z",
                "component": {"bom-ref": "billing-app", "manufacturer": {"name": "Acme Inc"}, "type": "application",
                              "name": "Billing App"}
              },
              "components": [
                {"bom-ref": "acme-lib", "type": "library", "name": "acme-lib", "version": "1.2.3",
                 "purl": "pkg:maven/com.acme/acme-lib@1.2.3"}
              ],
              "vulnerabilities": [
                {"id": "CVE-2021-44228",
                 "analysis": {"state": "not_affected", "justification": "protected_by_mitigating_control",
                              "detail": "Extensive input validation is performed.",
                              "firstIssued": "2021-12-11T19:00:00Z", "lastUpdated": "2022-01-07T19:00:00Z"},
                 "affects": [{"ref": "billing-app", "versions": [{"range": "vers:semver/>=2.0.0|<5.0.0",
                                                                  "status": "unaffected"}]},
                             {"ref": "billing-app"},
                             {"ref": "acme-lib"},
                             {"ref": "pkg:npm/lodash@4.17.20"},
                             {"ref": "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#acme-lib"},
                             {"ref": "urn:cdx:f08a6ccd-4dce-4759-bd84-c626675d60a7/1#pkg%3Anpm%2Fleft-pad%401.3.0"},
                             {"ref": "urn:cdx:f08a6ccd-4dce-4759-bd84-c626675d60a7/1#component-1"}]},
                {"id": "CVE-2024-9", "analysis": {"state": "in_triage"}, "affects": [{"ref": "acme-lib"}]},
                {"id": "CVE-2024-10", "analysis": {"state": "not_affected", "justification": "code_not_reachable"}}
              ]
            }
            """;

    @Test
    void readsACycloneDxVexAndResolvesEachAffectedReferenceToAPackageUrl() {
        VexDocument document = read(CYCLONEDX);

        assertThat(document.format()).isEqualTo(VexDocument.Format.CYCLONEDX);
        assertThat(document.id()).isEqualTo("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79");
        assertThat(document.author()).isEqualTo("Acme Inc");
        assertThat(document.claims()).extracting(VexClaim::vulnerability, VexClaim::subject, VexClaim::purl,
                        VexClaim::status, VexClaim::problem)
                .containsExactly(
                        tuple("CVE-2021-44228", "billing-app", null, "not_affected", VexReader.VERSIONS),
                        tuple("CVE-2021-44228", "billing-app", null, "not_affected", VexReader.NO_PURL),
                        tuple("CVE-2021-44228", "pkg:maven/com.acme/acme-lib@1.2.3",
                                "pkg:maven/com.acme/acme-lib@1.2.3", "not_affected", null),
                        tuple("CVE-2021-44228", "pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.20", "not_affected",
                                null),
                        tuple("CVE-2021-44228", "pkg:maven/com.acme/acme-lib@1.2.3",
                                "pkg:maven/com.acme/acme-lib@1.2.3", "not_affected", null),
                        tuple("CVE-2021-44228", "pkg:npm/left-pad@1.3.0", "pkg:npm/left-pad@1.3.0", "not_affected",
                                null),
                        tuple("CVE-2021-44228", "urn:cdx:f08a6ccd-4dce-4759-bd84-c626675d60a7/1#component-1", null,
                                "not_affected", VexReader.NO_PURL),
                        tuple("CVE-2024-9", "pkg:maven/com.acme/acme-lib@1.2.3",
                                "pkg:maven/com.acme/acme-lib@1.2.3", "in_triage", null),
                        tuple("CVE-2024-10", null, null, "not_affected", VexReader.NO_AFFECTS));
        VexClaim first = document.claims().get(2);
        assertThat(first.justification()).isEqualTo("protected_by_mitigating_control");
        assertThat(first.detail()).isEqualTo("Extensive input validation is performed.");
        assertThat(first.timestamp()).isEqualTo(Instant.parse("2022-01-07T19:00:00Z"));
        assertThat(document.claims().get(7).timestamp()).isEqualTo(Instant.parse("2025-01-21T12:00:00Z"));
    }

    @Test
    void theAuthorOfACycloneDxVexIsTheManufacturerSupplierOrFirstAuthor() {
        assertThat(read("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"supplier": {"name": "Supplier Ltd"},
                 "authors": [{"name": "Ann"}]}}
                """).author()).isEqualTo("Supplier Ltd");
        assertThat(read("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"authors": [{"name": "Ann"}]}}
                """).author()).isEqualTo("Ann");
        VexDocument none = read("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6"}
                """);
        assertThat(none.author()).isNull();
        assertThat(none.claims()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "  \n", "<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"/>", "{not json", "[1, 2]",
            "{\"bomFormat\": \"SPDX\"}", "{\"@context\": \"https://example.com/ns\"}",
            "{\"spdxVersion\": \"SPDX-2.3\"}"})
    void refusesWhatIsNeitherAnOpenVexDocumentNorACycloneDxBom(String text) {
        assertThatThrownBy(() -> read(text)).isInstanceOfSatisfying(WitnyxException.class, e -> {
            assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
            assertThat(e.getMessage()).startsWith("supplier.vex.json ");
            assertThat(e.hint()).isNotBlank();
        });
    }

    @Test
    void aTimestampThatIsNoDateIsTreatedAsMissing() {
        VexDocument document = read("""
                {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "urn:x", "author": "A", "timestamp": "soon",
                 "version": 1, "statements": [{"vulnerability": {"name": "CVE-1"}, "products": ["pkg:npm/a@1"],
                 "status": "not_affected", "justification": "component_not_present", "timestamp": "2026-02-30"}]}
                """);

        assertThat(document.claims().getFirst().timestamp()).isNull();
    }

    @Test
    void aParseErrorNamesTheLineAndColumnButNoTextFromTheFile() {
        assertThatThrownBy(() -> read("ghp_FAKEtoken0123456789")).isInstanceOfSatisfying(WitnyxException.class,
                e -> assertThat(e.getMessage()).isEqualTo("supplier.vex.json is not valid JSON: see line 1, column 1."));
    }
}
