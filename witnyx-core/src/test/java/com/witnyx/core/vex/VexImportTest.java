package com.witnyx.core.vex;

import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.testing.TestSboms;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

class VexImportTest {

    private static final LocalDate EXPIRES = LocalDate.parse("2027-12-04");

    private static final Sbom SBOM = TestSboms.sbom("""
            {"bomFormat": "CycloneDX", "specVersion": "1.6",
             "components": [
               {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
               {"type": "library", "name": "acme-lib", "version": "1.2.3", "purl": "pkg:maven/com.acme/acme-lib@1.2.3"},
               {"type": "library", "name": "log4j-core", "version": "2.14.1",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
             ]}
            """);

    private static VexDocument document(String json) {
        return VexReader.read(json.getBytes(StandardCharsets.UTF_8), "supplier.vex.json");
    }

    private static VexImport.Plan plan(String json, NotAffectedEntry... existing) {
        return VexImport.plan(document(json), "supplier.vex.json", SBOM, List.of(existing), EXPIRES);
    }

    /** An OpenVEX document from Acme with the given statements. */
    private static String openVex(String statements) {
        return """
                {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://acme.example/vex/1",
                 "author": "Acme PSIRT", "timestamp": "2026-11-01T09:00:00Z", "version": 1,
                 "statements": [%s]}
                """.formatted(statements);
    }

    @Test
    void aNotAffectedStatementAboutAnSbomComponentBecomesAPendingEntry() {
        VexImport.Plan plan = plan(openVex("""
                {"vulnerability": {"name": "CVE-2025-1"}, "products": [{"@id": "pkg:maven/com.acme/acme-lib@1.2.3"}],
                 "status": "not_affected", "justification": "vulnerable_code_not_present",
                 "impact_statement": "The parser that holds the flaw is not\\nbuilt into acme-lib.",
                 "timestamp": "2026-11-20T12:00:00Z"}
                """));

        assertThat(plan.skipped()).isEmpty();
        assertThat(plan.entries()).singleElement().satisfies(entry -> {
            assertThat(entry.id()).isEqualTo("CVE-2025-1");
            assertThat(entry.component()).isEqualTo(Purl.parse("pkg:maven/com.acme/acme-lib@1.2.3"));
            assertThat(entry.justification()).isEqualTo("vulnerable_code_not_present");
            assertThat(entry.note()).isEqualTo("From supplier.vex.json (https://acme.example/vex/1), statement of "
                    + "2026-11-20: The parser that holds the flaw is not built into acme-lib.");
            assertThat(entry.assessedBy()).isEqualTo("Acme PSIRT (OpenVEX)");
            assertThat(entry.approvedBy()).isNull();
            assertThat(entry.approvedOn()).isNull();
            assertThat(entry.approved()).isFalse();
            assertThat(entry.expires()).isEqualTo(EXPIRES);
        });
    }

    @Test
    void aSubcomponentEntrySaysWhichProductItIsPartOf() {
        VexImport.Plan plan = plan(openVex("""
                {"vulnerability": {"name": "CVE-2021-44228"},
                 "products": [{"@id": "pkg:maven/com.acme/acme-lib@1.2.3",
                               "subcomponents": [{"@id": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]}],
                 "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"}
                """));

        assertThat(plan.entries()).singleElement().satisfies(entry -> {
            assertThat(entry.component().canonical()).isEqualTo("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
            assertThat(entry.note()).isEqualTo("From supplier.vex.json (https://acme.example/vex/1), statement of "
                    + "2026-11-01, as part of pkg:maven/com.acme/acme-lib@1.2.3");
        });
    }

    @Test
    void theLatestStatementAboutAVulnerabilityAndComponentDecides() {
        String earlierNotAffected = """
                {"vulnerability": {"name": "CVE-2025-1"}, "products": ["pkg:npm/lodash@4.17.20"],
                 "status": "not_affected", "justification": "component_not_present", "timestamp": "2026-11-02T00:00:00Z"},
                {"vulnerability": {"name": "cve-2025-1"}, "products": ["pkg:npm/lodash@4.17.20"],
                 "status": "affected", "action_statement": "Update.", "timestamp": "2026-11-03T00:00:00Z"}
                """;
        String laterNotAffected = """
                {"vulnerability": {"name": "CVE-2025-1"}, "products": ["pkg:npm/lodash@4.17.20"],
                 "status": "under_investigation", "timestamp": "2026-11-02T00:00:00Z"},
                {"vulnerability": {"name": "CVE-2025-1"}, "products": ["pkg:npm/lodash@4.17.20"],
                 "status": "not_affected", "justification": "component_not_present", "timestamp": "2026-11-03T00:00:00Z"}
                """;

        VexImport.Plan affected = plan(openVex(earlierNotAffected));
        VexImport.Plan notAffected = plan(openVex(laterNotAffected));

        assertThat(affected.entries()).isEmpty();
        assertThat(affected.skipped()).extracting(VexImport.Skipped::reason).containsExactly(VexImport.SUPERSEDED,
                "its status is affected; only not_affected statements are imported");
        assertThat(notAffected.entries()).extracting(NotAffectedEntry::id).containsExactly("CVE-2025-1");
        assertThat(notAffected.skipped()).extracting(VexImport.Skipped::reason)
                .containsExactly(VexImport.SUPERSEDED);
    }

    /** Package URLs that differ only in their qualifiers name one component, as everywhere in Witnyx. */
    @Test
    void aStatementThatNamesOneComponentTwiceGivesOneEntryAndNoSkip() {
        VexImport.Plan plan = plan(openVex("""
                {"vulnerability": {"name": "CVE-2025-1"},
                 "products": [{"@id": "pkg:maven/com.acme/acme-lib@1.2.3?type=jar"},
                              {"@id": "pkg:maven/com.acme/acme-lib@1.2.3?classifier=sources"}],
                 "status": "not_affected", "justification": "vulnerable_code_not_present"}
                """));

        assertThat(plan.skipped()).isEmpty();
        assertThat(plan.entries()).singleElement()
                .satisfies(entry -> assertThat(entry.component().canonical())
                        .isEqualTo("pkg:maven/com.acme/acme-lib@1.2.3"));
    }

    @Test
    void withTheSameTimestampTheLaterStatementInTheDocumentDecides() {
        VexImport.Plan plan = plan(openVex("""
                {"vulnerability": {"name": "CVE-2025-1"}, "products": ["pkg:npm/lodash@4.17.20"],
                 "status": "not_affected", "justification": "component_not_present"},
                {"vulnerability": {"name": "CVE-2025-1"}, "products": ["pkg:npm/lodash@4.17.20"], "status": "fixed"}
                """));

        assertThat(plan.entries()).isEmpty();
        assertThat(plan.skipped()).extracting(VexImport.Skipped::reason).containsExactly(VexImport.SUPERSEDED,
                "its status is fixed; only not_affected statements are imported");
    }

    @Test
    void skipsWhatCannotBecomeAnEntryAndSaysWhy() {
        VexImport.Plan plan = plan(openVex("""
                {"vulnerability": {"name": "CVE-1"}, "products": ["pkg:npm/lodash@4.17.20"], "status": "not_affected",
                 "impact_statement": "Not reachable."},
                {"vulnerability": {"name": "CVE-2"}, "products": ["pkg:npm/lodash@4.17.20"], "status": "not_affected",
                 "justification": "it_is_fine"},
                {"vulnerability": {"name": "CVE-3"}, "products": ["pkg:npm/left-pad@1.3.0"], "status": "not_affected",
                 "justification": "component_not_present"},
                {"vulnerability": {"name": "CVE-4"}, "products": [{"hashes": {"sha-256": "abc"}}],
                 "status": "not_affected", "justification": "component_not_present"},
                {"vulnerability": {"name": "CVE-5"}, "products": ["pkg:npm/lodash@4.17.20"],
                 "status": "not_affected", "justification": "component_not_present"}
                """), new NotAffectedEntry("cve-5", Purl.parse("pkg:npm/lodash@4.17.20"), "component_not_present",
                null, null, null, null, LocalDate.parse("2027-01-01")));

        assertThat(plan.entries()).isEmpty();
        assertThat(plan.skipped()).extracting(VexImport.Skipped::id, VexImport.Skipped::component,
                        VexImport.Skipped::reason)
                .containsExactly(
                        tuple("CVE-4", "a component named by hashes only", VexReader.NO_PURL),
                        tuple("CVE-1", "pkg:npm/lodash@4.17.20", VexImport.NO_JUSTIFICATION),
                        tuple("CVE-2", "pkg:npm/lodash@4.17.20", "unknown justification it_is_fine"),
                        tuple("CVE-3", "pkg:npm/left-pad@1.3.0", VexImport.NOT_IN_SBOM),
                        tuple("CVE-5", "pkg:npm/lodash@4.17.20", "already in .witnyx.yml"));
    }

    /**
     * A statement about every version adds only the versions the SBOM ships (decision 14): an approved entry without
     * a version would also cover a later version that is affected.
     */
    @Test
    void aStatementWithoutAVersionGivesAnEntryForEachVersionTheSbomShips() {
        Sbom twoVersions = TestSboms.sbom("""
                {"bomFormat": "CycloneDX", "specVersion": "1.6",
                 "components": [
                   {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
                   {"type": "library", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21"}
                 ]}
                """);

        VexImport.Plan plan = VexImport.plan(document(openVex("""
                {"vulnerability": {"name": "CVE-2025-1"}, "products": ["pkg:npm/lodash"],
                 "status": "not_affected", "justification": "vulnerable_code_not_present"}
                """)), "supplier.vex.json", twoVersions, List.of(), EXPIRES);

        assertThat(plan.skipped()).isEmpty();
        assertThat(plan.entries()).extracting(entry -> entry.component().canonical())
                .containsExactly("pkg:npm/lodash@4.17.20", "pkg:npm/lodash@4.17.21");
    }

    /** A statement about every version and one about the shipped version are about the same component. */
    @Test
    void aLaterStatementAboutTheShippedVersionOverridesAnEarlierOneAboutEveryVersion() {
        VexImport.Plan plan = plan(openVex("""
                {"vulnerability": {"name": "CVE-2025-1"}, "products": ["pkg:npm/lodash"],
                 "status": "not_affected", "justification": "vulnerable_code_not_present",
                 "timestamp": "2026-11-02T00:00:00Z"},
                {"vulnerability": {"name": "CVE-2025-1"}, "products": ["pkg:npm/lodash@4.17.20"],
                 "status": "affected", "action_statement": "Update.", "timestamp": "2026-11-03T00:00:00Z"}
                """));

        assertThat(plan.entries()).isEmpty();
        assertThat(plan.skipped()).extracting(VexImport.Skipped::component, VexImport.Skipped::reason)
                .containsExactly(tuple("pkg:npm/lodash@4.17.20", VexImport.SUPERSEDED),
                        tuple("pkg:npm/lodash@4.17.20",
                                "its status is affected; only not_affected statements are imported"));
    }

    /** An entry without a version already rules on every version, so the shipped one is not added again. */
    @Test
    void anExistingEntryWithoutAVersionAlreadyCoversTheShippedVersion() {
        VexImport.Plan plan = plan(openVex("""
                {"vulnerability": {"name": "CVE-2025-1"}, "products": ["pkg:npm/lodash@4.17.20"],
                 "status": "not_affected", "justification": "vulnerable_code_not_present"}
                """), new NotAffectedEntry("CVE-2025-1", Purl.parse("pkg:npm/lodash"), "component_not_present",
                null, null, null, null, LocalDate.parse("2027-01-01")));

        assertThat(plan.entries()).isEmpty();
        assertThat(plan.skipped()).extracting(VexImport.Skipped::reason).containsExactly("already in .witnyx.yml");
    }

    @ParameterizedTest
    @CsvSource({
            "code_not_present, vulnerable_code_not_present",
            "code_not_reachable, vulnerable_code_not_in_execute_path",
            "requires_dependency, component_not_present",
            "requires_configuration, vulnerable_code_cannot_be_controlled_by_adversary",
            "requires_environment, vulnerable_code_cannot_be_controlled_by_adversary",
            "protected_by_compiler, inline_mitigations_already_exist",
            "protected_at_runtime, inline_mitigations_already_exist",
            "protected_at_perimeter, inline_mitigations_already_exist",
            "protected_by_mitigating_control, inline_mitigations_already_exist"})
    void aCycloneDxJustificationBecomesTheClosestOpenVexOneAndTheNoteKeepsTheOriginal(String cycloneDx,
                                                                                       String openVex) {
        VexImport.Plan plan = plan("""
                {"bomFormat": "CycloneDX", "specVersion": "1.7", "serialNumber": "urn:uuid:1",
                 "metadata": {"timestamp": "2026-10-01T00:00:00Z", "manufacturer": {"name": "Acme Inc"}},
                 "components": [{"bom-ref": "lib", "name": "acme-lib", "purl": "pkg:maven/com.acme/acme-lib@1.2.3"}],
                 "vulnerabilities": [{"id": "CVE-2025-7",
                   "analysis": {"state": "not_affected", "justification": "%s", "detail": "Checked by Acme."},
                   "affects": [{"ref": "lib"}]}]}
                """.formatted(cycloneDx));

        assertThat(plan.entries()).singleElement().satisfies(entry -> {
            assertThat(entry.justification()).isEqualTo(openVex);
            assertThat(entry.assessedBy()).isEqualTo("Acme Inc (CycloneDX VEX)");
            assertThat(entry.note()).isEqualTo("From supplier.vex.json (urn:uuid:1), statement of 2026-10-01, "
                    + "CycloneDX justification " + cycloneDx + ": Checked by Acme.");
        });
        assertThat(VexImport.CYCLONEDX_JUSTIFICATIONS).containsEntry(cycloneDx, openVex).hasSize(9);
    }

    @Test
    void aCycloneDxFalsePositiveOrAStatementWithoutJustificationIsSkipped() {
        VexImport.Plan plan = plan("""
                {"bomFormat": "CycloneDX", "specVersion": "1.7",
                 "vulnerabilities": [
                   {"id": "CVE-1", "analysis": {"state": "false_positive"}, "affects": [{"ref": "pkg:npm/lodash@4.17.20"}]},
                   {"id": "CVE-2", "analysis": {"state": "not_affected", "detail": "Trust us."},
                    "affects": [{"ref": "pkg:npm/lodash@4.17.20"}]},
                   {"id": "CVE-3", "analysis": {"state": "not_affected", "justification": "magic"},
                    "affects": [{"ref": "pkg:npm/lodash@4.17.20"}]}]}
                """);

        assertThat(plan.entries()).isEmpty();
        assertThat(plan.skipped()).extracting(VexImport.Skipped::reason).containsExactly(
                "its status is false_positive; only not_affected statements are imported",
                VexImport.NO_JUSTIFICATION, "unknown justification magic");
    }

    @Test
    void anUnknownAuthorAndALongReasonStillMakeAShortEntry() {
        VexImport.Plan plan = plan("""
                {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "urn:x", "author": "   ", "version": 1,
                 "statements": [{"vulnerability": {"name": "CVE-2025-1"}, "products": ["pkg:npm/lodash@4.17.20"],
                   "status": "not_affected", "justification": "component_not_present",
                   "impact_statement": "%s"}]}
                """.formatted("x".repeat(900)));

        assertThat(plan.entries()).singleElement().satisfies(entry -> {
            assertThat(entry.assessedBy()).isEqualTo("unknown supplier (OpenVEX)");
            assertThat(entry.note()).hasSize(VexImport.NOTE_LIMIT).startsWith("From supplier.vex.json (urn:x): xxx")
                    .endsWith("x...");
        });
    }
}
