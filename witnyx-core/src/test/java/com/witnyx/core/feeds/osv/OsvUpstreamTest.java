package com.witnyx.core.feeds.osv;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * OSV's {@code upstream} field. Distribution records (Debian, Ubuntu, Red Hat, AlmaLinux, Rocky Linux, Alpine,
 * Chainguard and others) name their CVE there, not in {@code aliases}.
 */
class OsvUpstreamTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static OsvVulnerability parsed(String json) throws IOException {
        return OsvClient.parseVulnerability(MAPPER.readTree(json));
    }

    private static OsvVulnerability withUpstream(String id, String... upstream) {
        return new OsvVulnerability(id, List.of(), List.of(upstream), null, List.of(), List.of());
    }

    @Test
    void readsTheCveThatADebianRecordNamesUpstream() throws IOException {
        OsvVulnerability v = parsed(TestResources.text("/osv/DEBIAN-CVE-2023-5363.json"));

        assertThat(v.upstream()).containsExactly("CVE-2023-5363");
        assertThat(v.ids()).containsExactly("DEBIAN-CVE-2023-5363", "CVE-2023-5363");
        assertThat(v.cveIds()).containsExactly("CVE-2023-5363");
        assertThat(v.allCveIds()).containsExactly("CVE-2023-5363");
    }

    @Test
    void anAdvisoryThatNamesSeveralCvesUpstreamKeepsThemForTheLookupOnly() throws IOException {
        OsvVulnerability v = parsed(TestResources.text("/osv/RHSA-2023_1405.json"));

        assertThat(v.upstream()).containsExactly("CVE-2022-4304", "CVE-2022-4450", "CVE-2023-0215", "CVE-2023-0286");
        assertThat(v.ids()).containsExactly("RHSA-2023:1405");
        assertThat(v.cveIds()).isEmpty();
        assertThat(v.allCveIds()).containsExactly("CVE-2022-4304", "CVE-2022-4450", "CVE-2023-0215", "CVE-2023-0286");
    }

    @Test
    void keepsOnlyCveAndGhsaShapedUpstreamIds() throws IOException {
        // USN-6450-1 also names the Ubuntu record of each CVE upstream, and DSA records the Debian one.
        OsvVulnerability v = parsed("""
                {"id": "USN-6450-1", "upstream": ["CVE-2023-2975", "UBUNTU-CVE-2023-2975", "DEBIAN-CVE-2023-2975",
                 "GHSA-2xpw-w6gg-jr37", "DSA-5764-1", "PYSEC-2023-1", "MAL-2023-1", "cve-2023-3446", "CVE-2023",
                 "GHSA-test", " CVE-2023-3817", "CVE-2023-3817 ", 42, null, "CVE-2023-5363"]}""");

        // JSON text is trimmed, as for aliases; an ID listed twice is kept once.
        assertThat(v.upstream())
                .containsExactly("CVE-2023-2975", "GHSA-2xpw-w6gg-jr37", "CVE-2023-3817", "CVE-2023-5363");
    }

    @Test
    void aCveListedTwiceUpstreamIsOneFlaw() {
        OsvVulnerability v = withUpstream("DEBIAN-CVE-2024-0001", "CVE-2024-0001", "CVE-2024-0001");

        assertThat(v.upstream()).containsExactly("CVE-2024-0001");
        assertThat(v.cveIds()).containsExactly("CVE-2024-0001");
    }

    @Test
    void aDistributionIdUpstreamDoesNotCountAsASecondFlaw() {
        // DSA-5764-1 names one CVE and the Debian record of that CVE.
        OsvVulnerability v = withUpstream("DSA-5764-1", "CVE-2024-6119", "DEBIAN-CVE-2024-6119");

        assertThat(v.ids()).containsExactly("DSA-5764-1", "CVE-2024-6119");
        assertThat(v.cveIds()).containsExactly("CVE-2024-6119");
    }

    @Test
    void aCveAndAGitHubAdvisoryUpstreamAreOneFlaw() {
        // Chainguard, Wolfi, MinimOS and Echo name a flaw's CVE and GitHub advisory, as CGA-25fv-7x9q-62fr does.
        OsvVulnerability v = withUpstream("CGA-25fv-7x9q-62fr", "CVE-2025-66471", "GHSA-2xpw-w6gg-jr37");

        assertThat(v.ids()).containsExactly("CGA-25fv-7x9q-62fr", "CVE-2025-66471", "GHSA-2xpw-w6gg-jr37");
        assertThat(v.cveIds()).containsExactly("CVE-2025-66471");
        assertThat(v.allCveIds()).containsExactly("CVE-2025-66471");
    }

    @Test
    void twoGitHubAdvisoriesUpstreamAreTwoFlaws() {
        OsvVulnerability v = withUpstream("CGA-test", "GHSA-2xpw-w6gg-jr37", "GHSA-34jh-p97f-mpxf");

        assertThat(v.ids()).containsExactly("CGA-test");
        assertThat(v.cveIds()).isEmpty();
        assertThat(v.allCveIds()).isEmpty();
    }

    @Test
    void listsEachCveOnceAndTheRecordsOwnFirst() {
        OsvVulnerability v = new OsvVulnerability("GHSA-test", List.of("CVE-2024-0002"),
                List.of("CVE-2024-0001", "CVE-2024-0002"), null, List.of(), List.of());

        assertThat(v.cveIds()).containsExactly("CVE-2024-0002");
        assertThat(v.allCveIds()).containsExactly("CVE-2024-0002", "CVE-2024-0001");
    }

    @Test
    void aRecordWithoutUpstreamIsReadAsBefore() throws IOException {
        OsvVulnerability parsed = parsed(TestResources.text("/osv/GHSA-jfh8-c2jp-5v3q.json"));
        OsvVulnerability built = new OsvVulnerability("GHSA-test", List.of("CVE-2024-0001"), null, List.of(),
                List.of());

        assertThat(parsed.upstream()).isEmpty();
        assertThat(parsed.ids()).containsExactly("GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228");
        assertThat(built.upstream()).isEmpty();
        assertThat(built.ids()).containsExactly("GHSA-test", "CVE-2024-0001");
        assertThat(built.allCveIds()).containsExactly("CVE-2024-0001");
    }
}
