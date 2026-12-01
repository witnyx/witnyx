package com.witnyx.core.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

/** Every finding has a fix and a docs link (spec §12.2, Plan 3B ruling 9). */
class FindingTest {

    private static final String DOCS = "https://docs.witnyx.dev/findings/vulnerability";

    @Test
    void refusesAFindingWithoutAFix() {
        assertThatNullPointerException()
                .isThrownBy(() -> new Finding("CVE-2099-0001", FindingKind.VULNERABILITY, Severity.HIGH,
                        FindingStatus.ACTIVE, null, Map.of(), null, DOCS))
                .withMessage("every finding needs a fix (spec section 12.2)");
    }

    @Test
    void refusesAFindingWithoutADocsUrl() {
        assertThatNullPointerException()
                .isThrownBy(() -> new Finding("CVE-2099-0001", FindingKind.VULNERABILITY, Severity.HIGH,
                        FindingStatus.ACTIVE, null, Map.of(), Fix.investigate(), null))
                .withMessage("every finding needs a docs URL (spec section 12.2)");
    }

    @Test
    void investigateNamesNoVersionAndNoFilesYet() throws Exception {
        assertThat(Fix.UPGRADE).isEqualTo("upgrade");
        assertThat(Fix.INVESTIGATE).isEqualTo("investigate");
        assertThat(Fix.investigate()).isEqualTo(new Fix("investigate", null, List.of()));
        assertThat(new ObjectMapper().writeValueAsString(Fix.investigate()))
                .isEqualTo("{\"action\":\"investigate\",\"files\":[]}");
    }

    @Test
    void namesAVersionOnlyForAnUpgrade() {
        // Plan 4A ruling 12; report-v1.json says the same with if/then.
        assertThatCode(() -> new Fix(Fix.UPGRADE, "2.15.0", List.of())).doesNotThrowAnyException();
        assertThatCode(() -> new Fix(Fix.UPGRADE, null, List.of())).doesNotThrowAnyException();
        for (String action : List.of(Fix.INVESTIGATE, "improve-sbom", "add-file", "edit-file")) {
            assertThatCode(() -> new Fix(action, null, List.of())).as(action).doesNotThrowAnyException();
            assertThatIllegalArgumentException().as(action)
                    .isThrownBy(() -> new Fix(action, "2.15.0", List.of()))
                    .withMessage("Fix.to is allowed only with the action upgrade, not " + action);
        }
    }
}
