package com.witnyx.core.checks;

import com.witnyx.core.checks.disclosure.DisclosureSources;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.feeds.kev.KevCatalog;
import com.witnyx.core.feeds.osv.OsvVulnerability;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CheckContextTest {

    private static final Instant NOW = Instant.parse("2026-11-14T09:12:03Z");
    private static final Purl LODASH = Purl.parse("pkg:npm/lodash@4.17.20");
    private static final Component COMPONENT =
            new Component("c", "lodash", "4.17.20", LODASH, null, List.of(), Map.of());
    private static final OsvVulnerability VULN =
            new OsvVulnerability("GHSA-1", List.of(), null, List.of(), List.of());

    @Test
    void startsEmptyAndAddsDataStepByStep() {
        KevCatalog kev = new KevCatalog(Map.of(), "v", NOW, false);

        CheckContext context = CheckContext.of(List.of(COMPONENT), NOW)
                .withVulnerabilities(Map.of(LODASH, List.of(VULN)))
                .withKev(kev);

        assertThat(context.components()).containsExactly(COMPONENT);
        assertThat(context.vulnerabilitiesOf(LODASH)).containsExactly(VULN);
        assertThat(context.kev()).isSameAs(kev);
        assertThat(context.now()).isEqualTo(NOW);
    }

    @Test
    void hasNoDataUntilItIsAdded() {
        CheckContext context = CheckContext.of(List.of(COMPONENT), NOW);

        assertThat(context.kev()).isNull();
        assertThat(context.vulnerabilitiesOf(LODASH)).isEmpty();
    }

    @Test
    void copiesWhatItIsGiven() {
        List<Component> components = new ArrayList<>(List.of(COMPONENT));
        Map<Purl, List<OsvVulnerability>> vulnerabilities = new HashMap<>();
        vulnerabilities.put(LODASH, new ArrayList<>(List.of(VULN)));

        CheckContext context = CheckContext.of(components, NOW).withVulnerabilities(vulnerabilities);
        components.clear();
        vulnerabilities.get(LODASH).clear();

        assertThat(context.components()).hasSize(1);
        assertThat(context.vulnerabilitiesOf(LODASH)).hasSize(1);
    }

    @Test
    void requiresATimestamp() {
        assertThatThrownBy(() -> CheckContext.of(List.of(), null)).isInstanceOf(NullPointerException.class);
    }

    @Test
    void carriesTheQualityResultThroughTheOtherWithMethods() {
        QualityResult quality = new QualityResult(true, null, "bsi-tr-03183-2@2.1.0", 100, 2, 2, List.of(),
                List.of(), false, false, List.of());

        CheckContext context = CheckContext.of(List.of(COMPONENT), NOW).withQuality(quality).withKev(null).withEol(null);

        assertThat(context.quality()).isSameAs(quality);
        assertThat(CheckContext.of(List.of(COMPONENT), NOW).quality()).isNull();
    }

    @Test
    void carriesTheDisclosureSourcesThroughEveryWither() {
        DisclosureSources sources = DisclosureSources.of(null, null, false, ".well-known/security.txt", false, null,
                false, false);

        CheckContext context = CheckContext.of(List.of(), NOW).withDisclosure(sources).withKev(null).withEol(null);

        assertThat(context.disclosure()).isSameAs(sources);
        assertThat(CheckContext.of(List.of(), NOW).disclosure()).isNull();
    }
}
