package com.witnyx.core.sbom;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * The product's own parts ({@code metadata.component.components}) in the component list (Plan 3B ruling 12). Both
 * CycloneDX readers use it, so JSON and XML give the same list.
 */
final class ProductParts {

    /**
     * Orders package URLs by their four parts, so two compare equal exactly when they are equal. A hash set searches
     * one by one those that share a hash code, since a package URL has no order of its own, so a hostile SBOM's
     * package URLs took time in proportion to the square of their number (issue #19); a sorted set never does.
     */
    private static final Comparator<Purl> ORDER = Comparator.comparing(Purl::type)
            .thenComparing(Purl::namespace, Comparator.nullsFirst(Comparator.naturalOrder()))
            .thenComparing(Purl::name)
            .thenComparing(Purl::version, Comparator.nullsFirst(Comparator.naturalOrder()));

    private ProductParts() {
    }

    /**
     * The SBOM's components, then the product's own parts that it does not list already. A part is listed already
     * when a component has its bom-ref, or else its package URL. The SBOM's components keep their order and are never
     * dropped.
     */
    static List<Component> join(List<Component> components, List<Component> parts) {
        List<Component> all = new ArrayList<>(components);
        Set<String> refs = new HashSet<>();
        Set<Purl> purls = new TreeSet<>(ORDER);
        components.forEach(c -> remember(c, refs, purls));
        for (Component part : parts) {
            boolean listed = (part.ref() != null && refs.contains(part.ref()))
                    || (part.purl() != null && purls.contains(part.purl()));
            if (!listed) {
                all.add(part);
                remember(part, refs, purls);
            }
        }
        return all;
    }

    private static void remember(Component component, Set<String> refs, Set<Purl> purls) {
        if (component.ref() != null) {
            refs.add(component.ref());
        }
        if (component.purl() != null) {
            purls.add(component.purl());
        }
    }
}
