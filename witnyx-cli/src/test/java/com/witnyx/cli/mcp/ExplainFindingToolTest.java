package com.witnyx.cli.mcp;

import com.witnyx.core.report.ComponentRef;
import com.witnyx.core.report.Finding;
import com.witnyx.core.report.FindingKind;
import com.witnyx.core.report.FindingStatus;
import com.witnyx.core.report.Fix;
import com.witnyx.core.report.Severity;
import com.witnyx.core.testing.TestFindings;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Which next actions explain_finding gives with a finding. */
class ExplainFindingToolTest {

    private static Finding finding(String id, String name) {
        return new Finding(id, FindingKind.EXPLOITED, Severity.CRITICAL, FindingStatus.ACTIVE,
                new ComponentRef("pkg:npm/" + name + "@1", name, "1"), Map.of(), Fix.investigate(),
                TestFindings.docsUrl(FindingKind.EXPLOITED));
    }

    /**
     * Audit 2026-12-02: a component named like a common word, such as "to" or "for", matched every action with that
     * word in it. An action belongs to a finding only when it names both the finding's ID and its component.
     */
    @Test
    void anActionMustNameTheFindingsIdAsWellAsItsComponent() {
        List<String> actions = List.of(
                "Upgrade to to 2.0.0 in package.json (CVE-1)",
                "Upgrade lodash to 4.17.21 in package.json (CVE-2)",
                "Find a fixed version of for for CVE-3",
                "Add a security contact (email address or URL) to SECURITY.md",
                "Review the not-affected assessment of CVE-1 for to in .witnyx.yml: it expires on 2027-01-01");

        assertThat(ExplainFindingTool.actionsNaming(finding("CVE-1", "to"), actions)).containsExactly(
                "Upgrade to to 2.0.0 in package.json (CVE-1)",
                "Review the not-affected assessment of CVE-1 for to in .witnyx.yml: it expires on 2027-01-01");
        assertThat(ExplainFindingTool.actionsNaming(finding("CVE-3", "for"), actions))
                .containsExactly("Find a fixed version of for for CVE-3");
        assertThat(ExplainFindingTool.actionsNaming(finding("CVE-2", "lodash"), actions))
                .containsExactly("Upgrade lodash to 4.17.21 in package.json (CVE-2)");
        assertThat(ExplainFindingTool.actionsNaming(finding("CVE-1", "lodash"), actions)).isEmpty();
    }

    @Test
    void anIdThatIsPartOfALongerIdIsNotIt() {
        List<String> actions = List.of("Upgrade a to 2.0.0 (CVE-2021-12345)");

        assertThat(ExplainFindingTool.actionsNaming(finding("CVE-2021-1234", "a"), actions)).isEmpty();
        assertThat(ExplainFindingTool.actionsNaming(finding("CVE-2021-12345", "a"), actions)).hasSize(1);
    }
}
