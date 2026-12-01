package com.witnyx.core.checks.quality;

import com.witnyx.core.checks.quality.BsiProfile.FieldRule;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BsiProfileTest {

    private final BsiProfile profile = BsiProfile.bundled();

    @Test
    void loadsTheBundledProfile() {
        assertThat(profile.profile()).isEqualTo("bsi-tr-03183-2@2.1.0");
        assertThat(profile.fields()).extracting(FieldRule::id).containsExactly(
                "sbom-creator", "timestamp", "component-creator", "component-name", "component-version", "filename",
                "dependencies", "distribution-licences", "deployable-hash", "executable", "archive", "structured",
                "sbom-uri", "source-code-uri", "deployable-uri", "other-identifiers", "original-licences",
                "effective-licence", "source-code-hash", "security-txt-url");
        assertThat(profile.fields()).filteredOn(f -> f.level().equals("required")).hasSize(12);
        assertThat(profile.fields()).filteredOn(f -> f.level().equals("additional")).hasSize(5);
        assertThat(profile.fields()).filteredOn(f -> f.level().equals("optional")).hasSize(3);
    }

    @Test
    void everyFieldSaysWhereEachFormatKeepsItAndHowToFixIt() {
        assertThat(profile.fields()).allSatisfy(f -> {
            assertThat(f.locations()).containsOnlyKeys("cyclonedx-json", "cyclonedx-xml", "spdx-json");
            assertThat(f.locations().values()).allSatisfy(locations -> assertThat(locations).isNotEmpty()
                    .allSatisfy(l -> assertThat(l.basis()).isIn("TR", "TAX", "SCH", "PROP")));
            assertThat(f.trRef()).startsWith("§");
            assertThat(f.hint()).isNotBlank();
            assertThat(f.label()).isNotBlank();
        });
    }

    @Test
    void knowsWhichComponentClassesEachFieldAppliesTo() {
        assertThat(profile.field("sbom-creator").appliesTo()).isEmpty();
        assertThat(profile.field("component-creator").appliesTo()).containsExactly("described", "referenced");
        assertThat(profile.field("component-version").appliesTo()).containsExactly("described", "referenced");
        assertThat(profile.field("filename").appliesTo()).containsExactly("described");
        assertThat(profile.field("deployable-hash").locations().get("cyclonedx-json").getFirst().basis()).isEqualTo("TR");
    }

    @Test
    void namesTheTrReferencesR1Found() {
        assertThat(profile.field("component-creator").trRef()).contains("§3.2.9, p. 10");
        assertThat(profile.field("distribution-licences").trRef()).contains("§8.1.13, p. 20");
        for (String id : List.of("executable", "archive", "structured")) {
            assertThat(profile.field(id).trRef()).as(id).contains("Table 7, p. 19");
        }
    }

    @Test
    void tagsEachCycloneDxXmlLocationWithItsOwnBasis() {
        // R1: the vcs reference and license/id are our proposals (PROP), unlike the schema locations beside them.
        for (String id : List.of("source-code-uri", "distribution-licences", "original-licences")) {
            assertThat(profile.field(id).locations().get("cyclonedx-xml")).as(id)
                    .extracting(BsiProfile.Location::basis).containsExactly("SCH", "PROP");
        }
        assertThat(profile.field("source-code-uri").locations().get("cyclonedx-xml").get(1).path())
                .contains("@type='vcs'");
        assertThat(profile.field("distribution-licences").locations().get("cyclonedx-xml").get(1).path())
                .endsWith("/id");
    }

    @Test
    void aMissingOrBrokenResourceIsAnIllegalStateException() {
        // Not an ExceptionInInitializerError: the CLI turns this into WX-INTERNAL (Plan 4A ruling 11).
        assertThatThrownBy(() -> BsiProfile.load("/com/witnyx/core/quality/missing.json"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("Missing resource /com/witnyx/core/quality/missing.json");
        assertThatThrownBy(() -> BsiProfile.load("/sboms/cyclonedx-1.6-minimal.json"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageStartingWith("Invalid SBOM profile: ");
        assertThat(BsiProfile.load(BsiProfile.RESOURCE)).isEqualTo(BsiProfile.bundled());
    }

    @Test
    void isReadOnceAndCannotBeChanged() {
        assertThat(BsiProfile.bundled()).isSameAs(BsiProfile.bundled());
        List<BsiProfile.Location> locations = profile.field("filename").locations().get("cyclonedx-json");
        assertThatThrownBy(() -> locations.add(new BsiProfile.Location("x", "TR")))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void refusesAFieldWithAnUnknownLevel() {
        assertThatThrownBy(() -> BsiProfile.parse("""
                {"profile": "p", "source": "s", "fields": [{"id": "x", "label": "X", "level": "should",
                 "scope": "sbom", "trRef": "§1", "appliesTo": [], "locations": {}, "hint": "h"}]}"""))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("x: unknown level should");
        // A missing level is reported the same way, not as a NullPointerException from Set.contains.
        assertThatThrownBy(() -> BsiProfile.parse("""
                {"profile": "p", "source": "s", "fields": [{"id": "x", "label": "X",
                 "scope": "sbom", "trRef": "§1", "appliesTo": [], "locations": {}, "hint": "h"}]}"""))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("x: unknown level null");
    }

    @Test
    void refusesADuplicateId() {
        String field = """
                {"id": "x", "label": "X", "level": "required", "scope": "sbom", "trRef": "§1", "appliesTo": [],
                 "locations": {"cyclonedx-json": [{"path": "a", "basis": "TR"}],
                               "cyclonedx-xml": [{"path": "a", "basis": "SCH"}],
                               "spdx-json": [{"path": "a", "basis": "PROP"}]}, "hint": "h"}""";
        assertThatThrownBy(() -> BsiProfile.parse(
                "{\"profile\": \"p\", \"source\": \"s\", \"fields\": [" + field + ", " + field + "]}"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("x: duplicate id");
    }
}
