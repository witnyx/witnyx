package com.witnyx.core.sbom;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * The product's own parts ({@code metadata.component.components}) in the component list (Plan 3B ruling 12). Both
 * CycloneDX readers use it, so JSON and XML give the same list.
 */
final class ProductParts {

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
        Set<Purl> purls = new HashSet<>();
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
