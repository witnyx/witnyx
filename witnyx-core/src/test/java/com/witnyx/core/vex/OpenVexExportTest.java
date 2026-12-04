package com.witnyx.core.vex;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonOutput;
import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.testing.Golden;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.TestSboms;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

class OpenVexExportTest {

    private static final String SCHEMA = "/openvex/openvex_json_schema_0.2.0.json";
    private static final Instant NOW = Instant.parse("2026-12-04T10:15:30.123Z");
    private static final String AUTHOR = "Acme GmbH <security@acme.example>";
    private static final String PRODUCT = "pkg:maven/com.example/my-app@2.4.1";
    private static final String LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core";

    private static final Sbom SBOM = TestSboms.sbom("""
            {"bomFormat": "CycloneDX", "specVersion": "1.6",
             "metadata": {"component": {"type": "application", "name": "my-app", "version": "2.4.1",
                                        "purl": "pkg:maven/com.example/my-app@2.4.1"}},
             "components": [
               {"type": "library", "name": "log4j-core", "version": "2.14.1",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"},
               {"type": "library", "name": "log4j-core", "version": "2.17.1",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"},
               {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
               {"type": "library", "name": "no-purl", "version": "1"}
             ]}
            """);

    private static NotAffectedEntry approved(String id, String component, String note) {
        return new NotAffectedEntry(id, Purl.parse(component), "vulnerable_code_not_in_execute_path", note,
                "Sam Lee <sam@example.com>", "Jane Doe <jane@example.com>", LocalDate.parse("2026-11-01"),
                LocalDate.parse("2027-05-01"));
    }

    private static NotAffectedEntry pending(String id, String component) {
        return new NotAffectedEntry(id, Purl.parse(component), "component_not_present", null, "my-agent (agent)",
                null, null, LocalDate.parse("2027-05-01"));
    }

    private static OpenVexExport.Result export(NotAffectedEntry... entries) {
        return OpenVexExport.of(List.of(entries), SBOM, AUTHOR, PRODUCT, NOW, "witnyx 1.2.3");
    }

    @Test
    void exportsAnApprovedEntryAsANotAffectedStatementOfTheProductWithTheComponentAsSubcomponent() {
        OpenVexExport.Result result = export(approved("CVE-2021-44228", LOG4J + "@2.14.1",
                "We never log user-controlled input."));

        OpenVexDocument document = result.document();
        assertThat(document.context()).isEqualTo("https://openvex.dev/ns/v0.2.0");
        assertThat(document.id()).startsWith("urn:uuid:");
        assertThat(document.author()).isEqualTo(AUTHOR);
        assertThat(document.timestamp()).isEqualTo("2026-12-04T10:15:30Z");
        assertThat(document.version()).isEqualTo(1);
        assertThat(document.tooling()).isEqualTo("witnyx 1.2.3");
        assertThat(document.statements()).singleElement().satisfies(statement -> {
            assertThat(statement.vulnerability().name()).isEqualTo("CVE-2021-44228");
            assertThat(statement.timestamp()).isEqualTo("2026-11-01T00:00:00Z");
            assertThat(statement.products()).singleElement().satisfies(product -> {
                assertThat(product.id()).isEqualTo(PRODUCT);
                assertThat(product.subcomponents()).extracting(OpenVexDocument.Subcomponent::id)
                        .containsExactly(LOG4J + "@2.14.1");
            });
            assertThat(statement.status()).isEqualTo("not_affected");
            assertThat(statement.justification()).isEqualTo("vulnerable_code_not_in_execute_path");
            assertThat(statement.impactStatement()).isEqualTo("We never log user-controlled input.");
        });
        assertThat(result.leftOut()).isEmpty();
    }

    @Test
    void anEntryWithoutAVersionNamesEveryVersionOfTheComponentInTheSbom() {
        OpenVexExport.Result result = export(approved("CVE-2021-44228", LOG4J, null));

        assertThat(result.document().statements().getFirst().products().getFirst().subcomponents())
                .extracting(OpenVexDocument.Subcomponent::id)
                .containsExactly(LOG4J + "@2.14.1", LOG4J + "@2.17.1");
        assertThat(result.document().statements().getFirst().impactStatement()).isNull();
        assertThat(result.exported()).singleElement().satisfies(exported -> {
            assertThat(exported.id()).isEqualTo("CVE-2021-44228");
            assertThat(exported.components()).containsExactly(LOG4J + "@2.14.1", LOG4J + "@2.17.1");
        });
    }

    @Test
    void leavesOutEveryEntryThatDoesNotMakeItsFindingNotAffected() {
        NotAffectedEntry future = new NotAffectedEntry("CVE-1", Purl.parse("pkg:npm/lodash"), "component_not_present",
                null, null, "Jane Doe <jane@example.com>", LocalDate.parse("2026-12-05"), LocalDate.parse("2027-06-01"));
        NotAffectedEntry expired = new NotAffectedEntry("CVE-2", Purl.parse("pkg:npm/lodash"),
                "component_not_present", null, null, "Jane Doe <jane@example.com>", LocalDate.parse("2025-12-01"),
                LocalDate.parse("2026-12-03"));

        OpenVexExport.Result result = export(pending("CVE-3", "pkg:npm/lodash"), future, expired,
                approved("CVE-4", "pkg:npm/left-pad", null));

        assertThat(result.document()).isNull();
        assertThat(result.exported()).isEmpty();
        assertThat(result.leftOut()).extracting(OpenVexExport.LeftOut::id, OpenVexExport.LeftOut::component,
                        OpenVexExport.LeftOut::reason)
                .containsExactly(
                        tuple("CVE-3", "pkg:npm/lodash",
                                "pending human review: approvedBy is empty"),
                        tuple("CVE-1", "pkg:npm/lodash",
                                "approvedOn 2026-12-05 is in the future"),
                        tuple("CVE-2", "pkg:npm/lodash", "expired on 2026-12-03"),
                        tuple("CVE-4", "pkg:npm/left-pad", "the component is not in the SBOM"));
    }

    @Test
    void theExpiryDayAndTheApprovalDayStillCount() {
        NotAffectedEntry lastDay = new NotAffectedEntry("CVE-1", Purl.parse("pkg:npm/lodash"),
                "component_not_present", null, null, "Jane Doe <jane@example.com>", LocalDate.parse("2026-12-04"),
                LocalDate.parse("2026-12-05"));
        NotAffectedEntry expiresToday = new NotAffectedEntry("CVE-2", Purl.parse("pkg:npm/lodash"),
                "component_not_present", null, null, "Jane Doe <jane@example.com>", LocalDate.parse("2026-01-01"),
                LocalDate.parse("2026-12-04"));

        assertThat(export(lastDay, expiresToday).exported()).extracting(OpenVexExport.Exported::id)
                .containsExactly("CVE-1", "CVE-2");
    }

    @Test
    void anEarlierEntryForTheSameVulnerabilityAndComponentDecidesAsTheReportDoes() {
        // NotAffectedPolicy lets the first matching entry decide: here the finding stays pending review.
        OpenVexExport.Result result = export(pending("cve-2021-44228", LOG4J),
                approved("CVE-2021-44228", LOG4J + "@2.14.1", null));

        assertThat(result.document()).isNull();
        assertThat(result.leftOut()).extracting(OpenVexExport.LeftOut::reason).containsExactly(
                "pending human review: approvedBy is empty",
                "an earlier entry decides for the same vulnerability and component");
    }

    @Test
    void anEarlierEntryTakesOnlyTheComponentsItMatches() {
        OpenVexExport.Result result = export(approved("CVE-2021-44228", LOG4J + "@2.14.1", "first"),
                approved("CVE-2021-44228", LOG4J, "second"));

        assertThat(result.exported()).extracting(OpenVexExport.Exported::components).containsExactly(
                List.of(LOG4J + "@2.14.1"), List.of(LOG4J + "@2.17.1"));
    }

    @Test
    void theDocumentIdDependsOnTheContentNotOnTheTimeOfTheRun() {
        NotAffectedEntry entry = approved("CVE-2021-44228", LOG4J, "note");
        String id = export(entry).document().id();

        assertThat(OpenVexExport.of(List.of(entry), SBOM, AUTHOR, PRODUCT, NOW.plusSeconds(3600), "witnyx 1.2.4")
                .document().id()).isEqualTo(id);
        assertThat(export(approved("CVE-2021-44228", LOG4J, "another note")).document().id()).isNotEqualTo(id);
        assertThat(OpenVexExport.of(List.of(entry), SBOM, "Someone else", PRODUCT, NOW, "witnyx 1.2.3")
                .document().id()).isNotEqualTo(id);
        assertThat(id).matches("urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    }

    @Test
    void neverWritesWhoAssessedOrApprovedAnEntry() {
        String json = JsonOutput.write(export(approved("CVE-2021-44228", LOG4J, null)).document(), false);

        assertThat(json).doesNotContain("jane@example.com", "sam@example.com", "Jane Doe", "Sam Lee");
    }

    @Test
    void theDocumentMatchesTheOpenVexSchemaAndTheGoldenFile() {
        OpenVexExport.Result result = export(approved("CVE-2021-44228", LOG4J, "We never log user-controlled input."),
                approved("GHSA-jfh8-c2jp-5v3q", "pkg:npm/lodash@4.17.20", null));
        String json = JsonOutput.write(result.document(), false);

        SchemaAssert.assertValid(SCHEMA, json);
        Golden.assertMatches(json.replace(System.lineSeparator(), "\n"), "golden/openvex/export.json");
    }

    @Test
    void theProductIsTheOneGivenOrElseTheSbomsOwnPackageUrl() {
        assertThat(OpenVexExport.product(null, SBOM)).isEqualTo(PRODUCT);
        assertThat(OpenVexExport.product(" pkg:oci/app@sha256%3Aabc ", SBOM)).isEqualTo("pkg:oci/app@sha256%3Aabc");
        assertThat(OpenVexExport.product("https://acme.example/products/app/2.4.1", SBOM))
                .isEqualTo("https://acme.example/products/app/2.4.1");
    }

    @Test
    void refusesAProductThatIsNoIriAndAnSbomWithoutAPackageUrlForTheProduct() {
        Sbom noProduct = TestSboms.sbom("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "components": [{"type": "library", "name": "a", "version": "1", "purl": "pkg:npm/a@1"}]}
                """);

        assertThatThrownBy(() -> OpenVexExport.product("my app", SBOM))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).contains("--product");
                });
        assertThatThrownBy(() -> OpenVexExport.product(null, noProduct))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.hint()).contains("--product");
                });
    }
}
