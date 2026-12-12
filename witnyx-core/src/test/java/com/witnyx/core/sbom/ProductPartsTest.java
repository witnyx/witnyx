package com.witnyx.core.sbom;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class ProductPartsTest {

    private static Component component(String ref, String purl) {
        return new Component(ref, "name", "1", purl == null ? null : Purl.parse(purl), null, List.of(), Map.of());
    }

    @Test
    void thePartsFollowTheComponents() {
        List<Component> all = ProductParts.join(List.of(component("a", null)), List.of(component("b", null)));

        assertThat(all).extracting(Component::ref).containsExactly("a", "b");
    }

    @Test
    void aPartListedByBomRefOrByPackageUrlIsLeftOut() {
        List<Component> all = ProductParts.join(List.of(component("lib", "pkg:npm/lib@2")), List.of(
                component("lib", null),
                component("lib-x64", "pkg:npm/lib@2?arch=x64"),
                component("app", "pkg:npm/app@1")));

        // "lib-x64" is listed already: a package URL compares without its qualifiers.
        assertThat(all).extracting(Component::ref).containsExactly("lib", "app");
    }

    @Test
    void eachPartIsAddedOnceAndNoComponentIsDropped() {
        Component same = component("same", "pkg:npm/same@1");

        List<Component> all = ProductParts.join(List.of(same, same),
                List.of(component("part", null), component("part", null)));

        assertThat(all).extracting(Component::ref).containsExactly("same", "same", "part");
    }

    @Test
    void withoutPartsTheComponentsAreUnchanged() {
        List<Component> components = List.of(component("a", null), component(null, null));

        assertThat(ProductParts.join(components, List.of())).containsExactlyElementsOf(components);
    }

    /**
     * Issue #19: a hash set searches one by one the package URLs that share a hash code, since they cannot be
     * ordered, so 65,536 components and parts took about half a minute to join.
     */
    @Test
    void packageUrlsThatShareAHashCodeAreComparedInTimeInProportionToThem() {
        List<String> names = CollidingStrings.of(16);
        List<String> listed = names.subList(0, names.size() / 2);
        List<Component> components = listed.stream().map(name -> component(null, "pkg:npm/" + name + "@1")).toList();
        List<Component> parts = names.stream().map(name -> component(null, "pkg:npm/" + name + "@1")).toList();

        List<Component> all = assertTimeoutPreemptively(Duration.ofSeconds(5),
                () -> ProductParts.join(components, parts));

        assertThat(all).extracting(c -> c.purl().name()).containsExactlyElementsOf(names);
    }
}
