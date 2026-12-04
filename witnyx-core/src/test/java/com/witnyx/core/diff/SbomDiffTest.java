package com.witnyx.core.diff;

import com.witnyx.core.sbom.Sbom;
import com.witnyx.core.testing.TestSboms;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.witnyx.core.diff.DiffFixtures.cdx;
import static com.witnyx.core.diff.DiffFixtures.component;
import static org.assertj.core.api.Assertions.assertThat;

class SbomDiffTest {

    @Test
    void componentsAreAddedRemovedAndUpdated() {
        Sbom old = TestSboms.sbom(cdx("2.4.0",
                component("lodash", "4.17.20", "pkg:npm/lodash@4.17.20", "MIT"),
                component("request", "2.88.2", "pkg:npm/request@2.88.2", "Apache-2.0"),
                component("kept", "1.0.0", "pkg:npm/kept@1.0.0")));
        Sbom now = TestSboms.sbom(cdx("2.4.1",
                component("lodash", "4.17.21", "pkg:npm/lodash@4.17.21", "MIT"),
                component("left-pad", "1.3.0", "pkg:npm/left-pad@1.3.0", "WTFPL", "MIT"),
                component("kept", "1.0.0", "pkg:npm/kept@1.0.0")));

        SbomDiff diff = SbomDiff.of(old, now);

        assertThat(diff.added()).containsExactly(
                new SbomDiff.Entry("pkg:npm/left-pad", "left-pad", List.of("1.3.0"), List.of("MIT", "WTFPL")));
        assertThat(diff.removed()).containsExactly(
                new SbomDiff.Entry("pkg:npm/request", "request", List.of("2.88.2"), List.of("Apache-2.0")));
        assertThat(diff.updated()).containsExactly(
                new SbomDiff.Update("pkg:npm/lodash", "lodash", List.of("4.17.20"), List.of("4.17.21")));
        assertThat(diff.licenceChanges()).isEmpty();
        assertThat(diff.isEmpty()).isFalse();
    }

    @Test
    void severalVersionsOfOnePackageAreComparedAsASet() {
        Sbom old = TestSboms.sbom(cdx("1",
                component("lodash", "1.0.0", "pkg:npm/lodash@1.0.0"),
                component("lodash", "2.0.0", "pkg:npm/lodash@2.0.0")));
        Sbom now = TestSboms.sbom(cdx("2",
                component("lodash", "2.0.0", "pkg:npm/lodash@2.0.0"),
                component("lodash", "2.1.0", "pkg:npm/lodash@2.1.0")));

        assertThat(SbomDiff.of(old, now).updated()).containsExactly(new SbomDiff.Update("pkg:npm/lodash", "lodash",
                List.of("1.0.0", "2.0.0"), List.of("2.0.0", "2.1.0")));
    }

    @Test
    void versionsAreInVersionOrder() {
        Sbom old = TestSboms.sbom(cdx("1", component("a", "1.9", "pkg:npm/a@1.9")));
        Sbom now = TestSboms.sbom(cdx("2",
                component("a", "1.10", "pkg:npm/a@1.10"), component("a", "1.9", "pkg:npm/a@1.9")));

        assertThat(SbomDiff.of(old, now).updated()).singleElement()
                .extracting(SbomDiff.Update::newVersions).isEqualTo(List.of("1.9", "1.10"));
    }

    @Test
    void componentsWithoutAPackageUrlAreMatchedByName() {
        Sbom old = TestSboms.sbom(cdx("1", component("vendored-lib", "1.0", null), component("gone-lib", "3", null)));
        Sbom now = TestSboms.sbom(cdx("2", component("vendored-lib", "1.1", null)));

        SbomDiff diff = SbomDiff.of(old, now);

        assertThat(diff.updated()).containsExactly(
                new SbomDiff.Update(null, "vendored-lib", List.of("1.0"), List.of("1.1")));
        assertThat(diff.removed()).containsExactly(new SbomDiff.Entry(null, "gone-lib", List.of("3"), List.of()));
    }

    @Test
    void aComponentWithoutVersionHasNoVersions() {
        Sbom old = TestSboms.sbom(cdx("1", component("a", null, "pkg:npm/a")));
        Sbom now = TestSboms.sbom(cdx("2", component("a", "1.0", "pkg:npm/a@1.0")));

        assertThat(SbomDiff.of(old, now).updated()).containsExactly(
                new SbomDiff.Update("pkg:npm/a", "a", List.of(), List.of("1.0")));
    }

    @Test
    void aLicenceChangeShowsEvenWhenTheVersionStayed() {
        Sbom old = TestSboms.sbom(cdx("1", component("a", "1.0", "pkg:npm/a@1.0", "MIT")));
        Sbom now = TestSboms.sbom(cdx("2", component("a", "1.0", "pkg:npm/a@1.0", "GPL-3.0-only")));

        SbomDiff diff = SbomDiff.of(old, now);

        assertThat(diff.updated()).isEmpty();
        assertThat(diff.licenceChanges()).containsExactly(
                new SbomDiff.LicenceChange("pkg:npm/a", "a", List.of("MIT"), List.of("GPL-3.0-only")));
    }

    @Test
    void qualifiersAndTheProductDoNotCount() {
        Sbom old = TestSboms.sbom(cdx("2.4.0", component("a", "1.0", "pkg:maven/g/a@1.0?type=jar")));
        Sbom now = TestSboms.sbom(cdx("2.4.1", component("a", "1.0", "pkg:maven/g/a@1.0")));

        assertThat(SbomDiff.of(old, now).isEmpty()).isTrue();
    }

    @Test
    void theDistroAndEpochQualifiersDoNotCountEither() {
        Sbom old = TestSboms.sbom(cdx("1",
                component("openssl", "1.1.1k-9.el8_7", "pkg:rpm/redhat/openssl@1.1.1k-9.el8_7?epoch=1&distro=rhel-8.6"),
                component("curl", "7.88.1-10", "pkg:deb/debian/curl@7.88.1-10?arch=amd64&distro=debian-12")));
        Sbom now = TestSboms.sbom(cdx("2",
                component("openssl", "1.1.1k-9.el8_7", "pkg:rpm/redhat/openssl@1.1.1k-9.el8_7?distro=rhel-8.7"),
                component("curl", "7.88.1-10", "pkg:deb/debian/curl@7.88.1-10?distro=bookworm#usr")));

        assertThat(SbomDiff.of(old, now).isEmpty()).isTrue();
    }

    @Test
    void theSameComponentsAsCycloneDxAndAsSpdxAreTheSame() {
        Sbom cyclonedx = TestSboms.sbom(cdx("1",
                component("lodash", "4.17.21", "pkg:npm/lodash@4.17.21", "MIT"),
                component("request", "2.88.2", "pkg:npm/request@2.88.2", "Apache-2.0")));
        Sbom spdx = TestSboms.sbom("""
                {
                  "spdxVersion": "SPDX-2.3",
                  "SPDXID": "SPDXRef-DOCUMENT",
                  "name": "my-app",
                  "documentDescribes": ["SPDXRef-app"],
                  "packages": [
                    {"SPDXID": "SPDXRef-app", "name": "my-app", "versionInfo": "1"},
                    {"SPDXID": "SPDXRef-1", "name": "lodash", "versionInfo": "4.17.21",
                     "licenseConcluded": "MIT",
                     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                       "referenceLocator": "pkg:npm/lodash@4.17.21"}]},
                    {"SPDXID": "SPDXRef-2", "name": "request", "versionInfo": "2.88.2",
                     "licenseConcluded": "Apache-2.0",
                     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                       "referenceLocator": "pkg:npm/request@2.88.2"}]}
                  ]
                }
                """);

        assertThat(SbomDiff.of(cyclonedx, spdx).isEmpty()).isTrue();
    }

    @Test
    void everyListIsSortedByPackageUrlThenName() {
        Sbom old = TestSboms.sbom(cdx("1", component("x", "1", null)));
        Sbom now = TestSboms.sbom(cdx("2",
                component("zeta", "1", "pkg:npm/zeta@1"), component("b", "1", null),
                component("alpha", "1", "pkg:npm/alpha@1"), component("x", "1", null)));

        assertThat(SbomDiff.of(old, now).added()).extracting(SbomDiff.Entry::name)
                .containsExactly("alpha", "zeta", "b");
    }
}
