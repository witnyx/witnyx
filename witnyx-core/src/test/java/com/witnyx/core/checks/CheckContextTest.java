package com.witnyx.core.checks;

import com.witnyx.core.checks.disclosure.DisclosureSources;
import com.witnyx.core.checks.quality.QualityResult;
import com.witnyx.core.feeds.kev.KevCatalog;
import com.witnyx.core.feeds.osv.OsvAffected;
import com.witnyx.core.feeds.osv.OsvVulnerability;
import com.witnyx.core.sbom.Component;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.sbom.PurlQualifiers;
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
    void givesAComponentOnlyTheRecordsThatApplyToItsRelease() {
        Purl openssl = Purl.parse("pkg:deb/debian/openssl@3.0.11-1~deb12u2");
        OsvVulnerability fixedInBookworm = new OsvVulnerability("DEBIAN-CVE-2023-5363", List.of(), null, List.of(),
                List.of(new OsvAffected("Debian:12", "openssl", null, List.of("3.0.11-1~deb12u2"),
                        List.of(new OsvAffected.Range("ECOSYSTEM", List.of(new OsvAffected.Event("introduced", "0"),
                                new OsvAffected.Event("fixed", "3.0.11-1~deb12u2")))), List.of()),
                        new OsvAffected("Debian:13", "openssl", null, List.of("3.0.12-1"))));
        Component bookworm = new Component("c", "openssl", null, openssl, null, List.of(), Map.of(),
                new PurlQualifiers("debian-12", null));
        Component trixie = new Component("c", "openssl", null, openssl, null, List.of(), Map.of(),
                new PurlQualifiers("debian-13", null));
        Component unknown = new Component("c", "openssl", null, openssl, null, List.of(), Map.of());
        Component noPurl = new Component("c", "openssl", null, null, null, List.of(), Map.of());

        CheckContext context = CheckContext.of(List.of(bookworm, trixie, unknown, noPurl), NOW)
                .withVulnerabilities(Map.of(openssl, List.of(fixedInBookworm)));

        assertThat(context.vulnerabilitiesOf(bookworm)).isEmpty();
        assertThat(context.vulnerabilitiesOf(trixie)).containsExactly(fixedInBookworm);
        assertThat(context.vulnerabilitiesOf(unknown)).containsExactly(fixedInBookworm);
        assertThat(context.vulnerabilitiesOf(noPurl)).isEmpty();
        assertThat(context.vulnerabilitiesOf(openssl)).containsExactly(fixedInBookworm);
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
