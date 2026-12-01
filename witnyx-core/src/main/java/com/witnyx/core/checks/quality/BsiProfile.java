package com.witnyx.core.checks.quality;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A versioned set of SBOM field rules (spec §7.3, ruling 2). The bundled profile is BSI TR-03183-2 2.1.0 as checked
 * in docs/spikes/2026-11-14-r1-bsi-tr-03183-2.md. {@link QualityAssessor} evaluates each field by its ID.
 *
 * @param profile the profile ID shown in reports, e.g. "bsi-tr-03183-2@2.1.0"
 * @param source  where the rules come from
 * @param fields  the rules, in report order
 */
public record BsiProfile(String profile, String source, List<FieldRule> fields) {

    static final String RESOURCE = "/com/witnyx/core/quality/bsi-tr-03183-2@2.1.0.json";

    private static final Set<String> LEVELS = Set.of("required", "additional", "optional");
    private static final Set<String> SCOPES = Set.of("sbom", "component");
    private static final Set<String> CLASSES = Set.of("described", "referenced");
    private static final Set<String> FORMATS = Set.of("cyclonedx-json", "cyclonedx-xml", "spdx-json");
    private static final Set<String> BASES = Set.of("TR", "TAX", "SCH", "PROP");

    /** The bundled profile once read; null until the first call of {@link #bundled()} succeeds. */
    private static volatile BsiProfile bundledProfile;

    /** Where a format keeps a field, and whether that comes from the TR, the BSI taxonomy, a schema or us (R1). */
    public record Location(String path, String basis) {
    }

    /**
     * @param level     "required" (MUST), "additional" (MUST if it exists) or "optional" (MAY)
     * @param scope     "sbom" or "component"
     * @param appliesTo the component classes the field is expected for, "described" and/or "referenced";
     *                  empty for SBOM-level fields
     * @param locations format ("cyclonedx-json", "cyclonedx-xml", "spdx-json") → where the field is read
     * @param hint      a generic fix hint (ruling 5)
     */
    public record FieldRule(String id, String label, String level, String scope, String trRef,
                            List<String> appliesTo, Map<String, List<Location>> locations, String hint) {
        public FieldRule {
            appliesTo = appliesTo == null ? List.of() : List.copyOf(appliesTo);
            // The bundled profile is shared by every caller, so the location lists are copied too.
            Map<String, List<Location>> copy = new LinkedHashMap<>();
            if (locations != null) {
                locations.forEach((format, list) -> copy.put(format, List.copyOf(list)));
            }
            locations = Collections.unmodifiableMap(copy);
        }
    }

    public BsiProfile {
        fields = List.copyOf(fields);
    }

    /**
     * The bundled BSI TR-03183-2 2.1.0 profile. It is read on first use and is immutable, so QualityCheck and
     * QualityAssessor share it. A missing or broken resource throws {@link IllegalStateException} on every call,
     * never an {@code Error} (Plan 4A ruling 11).
     */
    public static BsiProfile bundled() {
        BsiProfile profile = bundledProfile;
        if (profile == null) {
            synchronized (BsiProfile.class) {
                profile = bundledProfile;
                if (profile == null) {
                    profile = load(RESOURCE);
                    bundledProfile = profile;
                }
            }
        }
        return profile;
    }

    /** Reads a profile from the class path. A missing, unreadable or invalid one is an IllegalStateException. */
    static BsiProfile load(String resource) {
        try (InputStream in = BsiProfile.class.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource " + resource);
            }
            return parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new IllegalStateException("Could not read resource " + resource, e);
        }
    }

    static BsiProfile parse(String json) {
        BsiProfile parsed;
        try {
            parsed = new ObjectMapper().readValue(json, BsiProfile.class);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Invalid SBOM profile: " + e.getOriginalMessage(), e);
        }
        parsed.validate();
        return parsed;
    }

    /** The rule with this ID. */
    public FieldRule field(String id) {
        return fields.stream()
                .filter(f -> f.id().equals(id))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("No field " + id + " in " + profile));
    }

    private void validate() {
        Set<String> ids = new HashSet<>();
        for (FieldRule f : fields) {
            require(ids.add(f.id()), f, "duplicate id");
            // Set.of(...).contains(null) throws, so every membership check tests for null first.
            require(f.level() != null && LEVELS.contains(f.level()), f, "unknown level " + f.level());
            require(f.scope() != null && SCOPES.contains(f.scope()), f, "unknown scope " + f.scope());
            require(f.scope().equals("sbom") == f.appliesTo().isEmpty(), f,
                    "appliesTo must be empty for SBOM-level fields and only for them");
            require(CLASSES.containsAll(f.appliesTo()), f, "unknown component class in " + f.appliesTo());
            require(f.locations().keySet().equals(FORMATS), f, "locations must cover exactly " + FORMATS);
            for (List<Location> locations : f.locations().values()) {
                require(!locations.isEmpty(), f, "a format has no location");
                for (Location location : locations) {
                    require(location.basis() != null && BASES.contains(location.basis()), f,
                            "unknown basis " + location.basis());
                }
            }
            require(f.hint() != null && !f.hint().isBlank(), f, "no hint");
        }
    }

    private static void require(boolean ok, FieldRule field, String problem) {
        if (!ok) {
            throw new IllegalStateException("Invalid SBOM profile field " + field.id() + ": " + problem);
        }
    }
}
