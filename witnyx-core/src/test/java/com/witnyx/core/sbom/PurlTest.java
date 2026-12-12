package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class PurlTest {

    @Test
    void parsesMavenAndDropsQualifiers() {
        Purl p = Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar");

        assertThat(p.type()).isEqualTo("maven");
        assertThat(p.namespace()).isEqualTo("org.apache.logging.log4j");
        assertThat(p.name()).isEqualTo("log4j-core");
        assertThat(p.version()).isEqualTo("2.14.1");
        assertThat(p.canonical()).isEqualTo("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1");
        assertThat(p.displayName()).isEqualTo("org.apache.logging.log4j:log4j-core");
    }

    @Test
    void parsesScopedNpmWhetherOrNotTheAtSignIsEncoded() {
        Purl encoded = Purl.parse("pkg:npm/%40angular/core@17.0.0");
        Purl plain = Purl.parse("pkg:npm/@angular/core@17.0.0");

        assertThat(encoded).isEqualTo(plain);
        assertThat(encoded.namespace()).isEqualTo("@angular");
        assertThat(encoded.canonical()).isEqualTo("pkg:npm/%40angular/core@17.0.0");
        assertThat(encoded.displayName()).isEqualTo("@angular/core");
    }

    @Test
    void parsesWithoutNamespaceOrVersion() {
        Purl p = Purl.parse("pkg:pypi/django");

        assertThat(p.namespace()).isNull();
        assertThat(p.version()).isNull();
        assertThat(p.canonical()).isEqualTo("pkg:pypi/django");
    }

    @Test
    void lowercasesTheType() {
        assertThat(Purl.parse("pkg:Maven/g/a@1").type()).isEqualTo("maven");
    }

    @Test
    void withoutVersionDropsOnlyTheVersion() {
        assertThat(Purl.parse("pkg:maven/g/a@1.0").withoutVersion()).isEqualTo(Purl.parse("pkg:maven/g/a"));
    }

    @Test
    void keepsColonAndTildeLiteralInCanonicalForm() {
        Purl p = Purl.parse("pkg:deb/debian/curl@1:7.88.1-10~deb12u5");

        assertThat(p.version()).isEqualTo("1:7.88.1-10~deb12u5");
        assertThat(p.canonical()).isEqualTo("pkg:deb/debian/curl@1:7.88.1-10~deb12u5");
    }

    @Test
    void allowsSlashInVersion() {
        Purl p = Purl.parse("pkg:generic/foo@feature/x");

        assertThat(p.type()).isEqualTo("generic");
        assertThat(p.namespace()).isNull();
        assertThat(p.name()).isEqualTo("foo");
        assertThat(p.version()).isEqualTo("feature/x");
    }

    @Test
    void normalisesPypiNames() {
        assertThat(Purl.parse("pkg:pypi/Django_Rest_Framework@3.15.2").name()).isEqualTo("django-rest-framework");
    }

    @Test
    void lowercasesGithubNamespacesAndNames() {
        Purl purl = Purl.parse("pkg:github/Spring-Projects/Spring-Framework@v6.1.0");

        assertThat(purl.namespace()).isEqualTo("spring-projects");
        assertThat(purl.name()).isEqualTo("spring-framework");
        assertThat(purl.version()).isEqualTo("v6.1.0");
    }

    @Test
    void keepsTheCaseOfOtherTypes() {
        assertThat(Purl.parse("pkg:maven/org.Example/MyLib@1.0").namespace()).isEqualTo("org.Example");
        assertThat(Purl.parse("pkg:nuget/Newtonsoft.Json@13.0.1").name()).isEqualTo("Newtonsoft.Json");
    }

    @Test
    void dropsTheSubpathAndQualifiersThatContainSlashes() {
        Purl go = Purl.parse("pkg:golang/github.com/gorilla/context@234fd47e07d1004f0aed9c#api");
        Purl maven = Purl.parse("pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1?repository_url=repo.spring.io/release");

        assertThat(go.namespace()).isEqualTo("github.com/gorilla");
        assertThat(go.version()).isEqualTo("234fd47e07d1004f0aed9c");
        assertThat(maven.version()).isEqualTo("1.9.1");
    }

    @Test
    void distroEpochAndSubpathChangeNeitherEqualityNorTheCanonicalForm() {
        Purl plain = Purl.parse("pkg:rpm/redhat/openssl@1.1.1k-9.el8_7");
        Purl qualified = Purl.parse("pkg:rpm/redhat/openssl@1.1.1k-9.el8_7?arch=x86_64&epoch=1&distro=rhel-8.7#usr/lib");
        Purl otherRelease = Purl.parse("pkg:rpm/redhat/openssl@1.1.1k-9.el8_7?distro=rhel-8.6&epoch=1");

        assertThat(qualified).isEqualTo(plain).isEqualTo(otherRelease).hasSameHashCodeAs(plain);
        assertThat(qualified.canonical()).isEqualTo("pkg:rpm/redhat/openssl@1.1.1k-9.el8_7");
    }

    @Test
    void roundTripsAPlusSignInTheVersion() {
        Purl purl = Purl.parse("pkg:maven/org.example/lib@1.0%2Bbuild.5");

        assertThat(purl.version()).isEqualTo("1.0+build.5");
        assertThat(purl.canonical()).isEqualTo("pkg:maven/org.example/lib@1.0%2Bbuild.5");
    }

    @Test
    void rejectsBrokenEscapesAndAMissingName() {
        assertThat(Purl.tryParse("pkg:maven/org.example/lib@1.0%zz")).isEmpty();
        assertThat(Purl.tryParse("pkg:maven/")).isEmpty();
    }

    @Test
    void rejectsInvalidInput() {
        assertThat(Purl.tryParse(null)).isEmpty();
        assertThat(Purl.tryParse("")).isEmpty();
        assertThat(Purl.tryParse("maven/g/a@1")).isEmpty();
        assertThat(Purl.tryParse("pkg:maven")).isEmpty();
        assertThatThrownBy(() -> Purl.parse("not-a-purl")).isInstanceOf(IllegalArgumentException.class);
    }

    /**
     * Issue #19: the slashes after the scheme were stripped one at a time, copying the rest of the value each time,
     * so two million of them took about a minute.
     */
    @Test
    void slashesAfterTheSchemeAreSkippedInTimeInProportionToThem() {
        String raw = "pkg:" + "/".repeat(2_000_000) + "npm/lodash@4.17.21";

        Purl purl = assertTimeoutPreemptively(Duration.ofSeconds(5), () -> Purl.parse(raw));

        assertThat(purl).isEqualTo(Purl.parse("pkg:npm/lodash@4.17.21"));
    }

    /** Issue #19: the canonical form of a namespace of a million segments, each encoded, is built in one pass. */
    @Test
    void theCanonicalFormOfANamespaceOfManySegmentsTakesTimeInProportionToIt() {
        Purl purl = Purl.parse("pkg:maven/" + "%40/".repeat(1_000_000) + "lib@1");

        String canonical = assertTimeoutPreemptively(Duration.ofSeconds(5), purl::canonical);

        assertThat(canonical).isEqualTo("pkg:maven/" + "%40/".repeat(1_000_000) + "lib@1");
    }
}
