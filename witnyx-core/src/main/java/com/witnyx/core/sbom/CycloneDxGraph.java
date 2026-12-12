package com.witnyx.core.sbom;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Which CycloneDX components have a dependencies[] entry, and which composition states the completeness of their list
 * (R1 "Dependencies on other components"). Shared by the JSON and XML extractors.
 */
final class CycloneDxGraph {

    private static final String NOT_SPECIFIED = "not_specified";

    private final Set<String> listed;
    private final Map<String, String> dependencyAggregate = new HashMap<>();
    private final Map<String, String> assemblyAggregate = new HashMap<>();

    /**
     * A hash set keeps refs that share a hash code in a tree, since strings can be ordered. An immutable set probes
     * slot after slot for them, so a hostile SBOM's refs took time in proportion to the square of their number
     * (issue #19).
     */
    CycloneDxGraph(Set<String> listedRefs) {
        this.listed = new HashSet<>(listedRefs);
    }

    /** A composition with this aggregate lists ref under dependencies. */
    void dependency(String ref, String aggregate) {
        if (ref != null) {
            dependencyAggregate.merge(ref, aggregate, CycloneDxGraph::keepFirstStated);
        }
    }

    /** A composition with this aggregate lists ref under assemblies. */
    void assembly(String ref, String aggregate) {
        if (ref != null) {
            assemblyAggregate.merge(ref, aggregate, CycloneDxGraph::keepFirstStated);
        }
    }

    /**
     * The first composition that lists a ref wins, except that a later aggregate replaces not_specified: R1's
     * Dependencies row is met by any composition whose aggregate states completeness.
     */
    private static String keepFirstStated(String stored, String next) {
        return NOT_SPECIFIED.equals(stored) ? next : stored;
    }

    boolean listed(String ref) {
        return ref != null && listed.contains(ref);
    }

    /**
     * The aggregate that covers ref, or null. A component with nested components must also be listed under
     * assemblies (R1, Table 9 p. 25); when only a not_specified composition lists it there, the result is
     * not_specified.
     */
    String completeness(String ref, boolean hasNestedComponents) {
        if (ref == null) {
            return null;
        }
        String aggregate = dependencyAggregate.get(ref);
        if (aggregate == null || !hasNestedComponents) {
            return aggregate;
        }
        String assembly = assemblyAggregate.get(ref);
        if (assembly == null) {
            return null;
        }
        return NOT_SPECIFIED.equals(assembly) ? NOT_SPECIFIED : aggregate;
    }
}
