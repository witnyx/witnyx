package com.witnyx.core.checks.quality;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.sbom.SbomFacts;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Generator-specific fix hints (Plan 3B ruling 21), read from a bundled data file. Each hint names the generator
 * option it relies on, the documentation or source that confirms it, and the generator version and date it was
 * checked against. When the SBOM's generator is recognised, its hint replaces the profile's generic hint for that
 * field in the field's quality finding.
 *
 * @param description what the file holds, for whoever edits it
 * @param generators  the known generators; detection tries them in this order
 */
public record GeneratorHints(String description, List<Generator> generators) {

    static final String RESOURCE = "/com/witnyx/core/quality/generator-hints.json";

    /**
     * One way a generator names itself in an SBOM's tools. {@code name} must equal the tool's name; {@code vendor}
     * and {@code group}, when given, must equal its vendor and group. Values are compared exactly.
     */
    public record Match(String vendor, String group, String name) {
        boolean matches(SbomFacts.Tool tool) {
            return name.equals(tool.name()) && (vendor == null || vendor.equals(tool.vendor()))
                    && (group == null || group.equals(tool.group()));
        }
    }

    /**
     * @param text    the hint shown in the field's quality finding
     * @param option  the generator option, parameter or setting the hint names
     * @param source  the documentation or source that confirms it (https)
     * @param version the generator version it was checked against
     * @param checked the date it was checked, as yyyy-mm-dd
     */
    public record Hint(String text, String option, String source, String version, String checked) {
    }

    /**
     * @param name  the name the report shows, e.g. "cdxgen"
     * @param match the ways the generator names itself; any one is enough
     * @param hints field ID to hint; only required fields, because only they produce findings
     */
    public record Generator(String name, List<Match> match, Map<String, Hint> hints) {
        public Generator {
            match = match == null ? List.of() : List.copyOf(match);
            hints = hints == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(hints));
        }
    }

    /**
     * The generator of one SBOM.
     *
     * @param name    the generator's name in the data file
     * @param version the version the SBOM gives for the matching tool; null when it gives none
     * @param hints   field ID to hint text, for the fields the generator has a hint for
     */
    public record Detected(String name, String version, Map<String, String> hints) {
        public Detected {
            hints = Collections.unmodifiableMap(new LinkedHashMap<>(hints));
        }
    }

    public GeneratorHints {
        generators = generators == null ? List.of() : List.copyOf(generators);
    }

    /**
     * The bundled hints, checked against the bundled profile. They are immutable. Read on each call, like
     * {@code CallerDetector.bundled()}, so a broken data file fails inside the caller's error handling.
     */
    public static GeneratorHints bundled() {
        return load();
    }

    private static GeneratorHints load() {
        try (InputStream in = GeneratorHints.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource " + RESOURCE);
            }
            return parse(new String(in.readAllBytes(), StandardCharsets.UTF_8), BsiProfile.bundled());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Parses and checks a hints file. Every hint must be for a required field of {@code profile}. */
    static GeneratorHints parse(String json, BsiProfile profile) {
        GeneratorHints parsed;
        try {
            parsed = new ObjectMapper().readValue(json, GeneratorHints.class);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Invalid generator hints: " + e.getOriginalMessage(), e);
        }
        parsed.validate(profile);
        return parsed;
    }

    /** The generator with this name. */
    public Generator generator(String name) {
        return generators.stream()
                .filter(g -> g.name().equals(name))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("No generator " + name));
    }

    /**
     * The generator that made the SBOM: the first generator, in file order, that one of {@code tools} matches. cdxgen
     * comes first because it also lists the tools it wraps, such as cyclonedx-maven-plugin. Null when none matches.
     */
    public Detected detect(List<SbomFacts.Tool> tools) {
        for (Generator generator : generators) {
            for (SbomFacts.Tool tool : tools) {
                if (generator.match().stream().anyMatch(m -> m.matches(tool))) {
                    Map<String, String> texts = new LinkedHashMap<>();
                    generator.hints().forEach((field, hint) -> texts.put(field, hint.text()));
                    return new Detected(generator.name(), tool.version(), texts);
                }
            }
        }
        return null;
    }

    private void validate(BsiProfile profile) {
        require(!generators.isEmpty(), "no generators");
        Set<String> names = new HashSet<>();
        for (Generator g : generators) {
            require(nonBlank(g.name()), "a generator has no name");
            require(names.add(g.name()), "duplicate generator " + g.name());
            require(!g.match().isEmpty(), g.name() + " has no match");
            for (Match m : g.match()) {
                require(nonBlank(m.name()), g.name() + " has a match without a name");
            }
            for (Map.Entry<String, Hint> entry : g.hints().entrySet()) {
                String where = g.name() + " hint " + entry.getKey();
                // Only required fields produce findings (QualityCheck), so a hint for any other field is never shown.
                require(profile.fields().stream()
                                .anyMatch(f -> f.id().equals(entry.getKey()) && f.level().equals("required")),
                        where + ": not a required field of " + profile.profile());
                Hint h = entry.getValue();
                require(h != null, where + ": empty");
                require(nonBlank(h.text()) && nonBlank(h.option()) && nonBlank(h.version()),
                        where + ": text, option and version are required");
                require(h.source() != null && h.source().startsWith("https://"),
                        where + ": source must be an https URL");
                require(isDate(h.checked()), where + ": checked must be a date (yyyy-mm-dd)");
            }
        }
    }

    private static boolean nonBlank(String s) {
        return s != null && !s.isBlank();
    }

    private static boolean isDate(String s) {
        if (s == null) {
            return false;
        }
        try {
            LocalDate.parse(s);
            return true;
        } catch (DateTimeParseException e) {
            return false;
        }
    }

    private static void require(boolean ok, String problem) {
        if (!ok) {
            throw new IllegalStateException("Invalid generator hints: " + problem);
        }
    }
}
