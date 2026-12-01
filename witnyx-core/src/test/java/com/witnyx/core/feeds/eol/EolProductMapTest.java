package com.witnyx.core.feeds.eol;

import com.witnyx.core.sbom.Purl;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EolProductMapTest {

    private static EolProduct product(String slug) {
        return new EolProduct(slug, slug, null, List.of());
    }

    private static final EolCatalog CATALOG = new EolCatalog(
            Map.of("tomcat", product("tomcat"), "spring-framework", product("spring-framework"),
                    "angular", product("angular"), "dotnet", product("dotnet"), "log4j", product("log4j")),
            Map.of("pkg:maven/org.apache.tomcat/tomcat", "tomcat",
                    "pkg:maven/org.springframework/spring-core", "spring-framework",
                    "pkg:maven/org.example/odd-one", "log4j"),
            Instant.parse("2026-11-14T00:00:00Z"), false, null);

    private static final EolProductMap MAP = EolProductMap.parse("""
            {"version": 1, "overrides": [
              {"purl": "pkg:maven/org.apache.tomcat/*", "product": "tomcat"},
              {"purl": "pkg:maven/org.apache.tomcat.embed/*", "product": "tomcat"},
              {"purl": "pkg:maven/org.springframework/spring-*", "product": "spring-framework"},
              {"purl": "pkg:maven/org.example/odd-one", "product": "tomcat"},
              {"purl": "pkg:npm/%40angular/*", "product": "angular"},
              {"purl": "pkg:nuget/microsoft.aspnetcore.*", "product": "dotnet"},
              {"purl": "pkg:npm/gone", "product": "no-such-product"}
            ]}
            """);

    private static String slugFor(String purl) {
        return MAP.productFor(Purl.parse(purl), CATALOG).map(EolProduct::slug).orElse(null);
    }

    @Test
    void anExactOverrideBeatsEndoflifeDatesOwnIdentifier() {
        assertThat(slugFor("pkg:maven/org.example/odd-one@1.0")).isEqualTo("tomcat");
    }

    @Test
    void usesEndoflifeDatesIdentifiersForExactMatches() {
        assertThat(slugFor("pkg:maven/org.springframework/spring-core@6.0.23")).isEqualTo("spring-framework");
    }

    @Test
    void fallsBackToPrefixOverrides() {
        assertThat(slugFor("pkg:maven/org.apache.tomcat.embed/tomcat-embed-core@10.1.30")).isEqualTo("tomcat");
        assertThat(slugFor("pkg:maven/org.springframework/spring-webflux@6.1.0")).isEqualTo("spring-framework");
        assertThat(slugFor("pkg:npm/%40angular/common@17.0.0")).isEqualTo("angular");
        assertThat(slugFor("pkg:nuget/Microsoft.AspNetCore.Authentication.JwtBearer@8.0.1")).isEqualTo("dotnet");
    }

    @Test
    void findsNothingForUnknownPackagesOrMissingProducts() {
        assertThat(slugFor("pkg:npm/left-pad@1.3.0")).isNull();
        assertThat(slugFor("pkg:npm/gone@1.0.0")).isNull();
    }

    @Test
    void theBundledMapPointsOnlyAtProductsConfirmedInSpikeS2() {
        Set<String> confirmed = Set.of("spring-framework", "spring-boot", "spring-security", "log4j", "tomcat",
                "eclipse-jetty", "hibernate-orm", "quarkus-framework", "micronaut", "kotlin", "apache-struts",
                "angular", "react", "electron", "dotnet", "symfony");

        assertThat(EolProductMap.bundled().products()).isNotEmpty().isSubsetOf(confirmed);
    }

    @Test
    void rejectsAnEntryThatIsNotAPackageUrl() {
        assertThatThrownBy(() -> EolProductMap.parse("{\"overrides\":[{\"purl\":\"maven:x\",\"product\":\"y\"}]}"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static final EolCatalog NO_PRODUCT_CATALOG = new EolCatalog(
            Map.of("log4j", product("log4j"), "symfony", product("symfony"), "dotnet", product("dotnet"),
                    "eclipse-jetty", product("eclipse-jetty"), "tomcat", product("tomcat")),
            Map.of("pkg:maven/org.example/vetoed", "tomcat", "pkg:maven/org.example/vetoed-too/sub", "tomcat"),
            Instant.parse("2026-11-14T00:00:00Z"), false, null);

    @Test
    void anOverrideWithANullProductMeansNoProduct() {
        EolProductMap map = EolProductMap.parse("""
                {"version": 1, "overrides": [
                  {"purl": "pkg:maven/org.example/*", "product": "tomcat"},
                  {"purl": "pkg:maven/org.example/vetoed", "product": null},
                  {"purl": "pkg:maven/org.example/nothing-*", "product": null}
                ]}
                """);

        assertThat(map.productFor(Purl.parse("pkg:maven/org.example/vetoed@1.0"), NO_PRODUCT_CATALOG)).isEmpty();
        assertThat(map.productFor(Purl.parse("pkg:maven/org.example/nothing-at-all@1.0"), NO_PRODUCT_CATALOG)).isEmpty();
        assertThat(map.productFor(Purl.parse("pkg:maven/org.example/other@1.0"), NO_PRODUCT_CATALOG)).isPresent();
        assertThat(map.products()).containsExactly("tomcat");
    }

    @Test
    void anEntryWithoutAProductOrWithANonTextOneIsInvalid() {
        assertThatThrownBy(() -> EolProductMap.parse("{\"overrides\":[{\"purl\":\"pkg:npm/x\"}]}"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> EolProductMap.parse("{\"overrides\":[{\"purl\":\"pkg:npm/x\",\"product\":5}]}"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static String bundledSlug(String purl) {
        return EolProductMap.bundled().productFor(Purl.parse(purl), NO_PRODUCT_CATALOG).map(EolProduct::slug).orElse(null);
    }

    @Test
    void theBundledMapLeavesSeparatelyVersionedProjectsAlone() {
        assertThat(bundledSlug("pkg:maven/org.apache.logging.log4j/log4j-api-kotlin@1.5.0")).isNull();
        assertThat(bundledSlug("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")).isEqualTo("log4j");
        assertThat(bundledSlug("pkg:composer/symfony/deprecation-contracts@3.4.0")).isNull();
        assertThat(bundledSlug("pkg:composer/symfony/flex@2.8.1")).isNull();
        assertThat(bundledSlug("pkg:composer/symfony/console@6.4.1")).isEqualTo("symfony");
        assertThat(bundledSlug("pkg:nuget/Microsoft.AspNetCore.OData@8.2.5")).isNull();
        assertThat(bundledSlug("pkg:nuget/Microsoft.AspNetCore.Mvc.Versioning@5.1.0")).isNull();
        assertThat(bundledSlug("pkg:nuget/Microsoft.AspNetCore.Authentication.JwtBearer@8.0.1")).isEqualTo("dotnet");
        assertThat(bundledSlug("pkg:maven/org.eclipse.jetty/jetty-reactive-httpclient@4.0.3")).isNull();
    }
}
