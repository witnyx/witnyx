package com.witnyx.cli;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.RecordComponent;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The committed reachability metadata holds nothing that only the machine running the native-image agent needed
 * (plan M3, plan-1-followups P1-246): no Flight Recorder or JVM management types, no resource of the jdk.jfr module
 * and no logging bundle for one country, such as logging_en_JO. The same three rules are MACHINE_SPECIFIC_PREFIXES,
 * MACHINE_SPECIFIC_MODULES and MACHINE_SPECIFIC_RESOURCE in src/native-image/filter-agent-metadata.py.
 */
class ReachabilityMetadataTest {

    private static final String RESOURCE =
            "/META-INF/native-image/com.witnyx/witnyx-cli/reachability-metadata.json";

    private static final List<String> MACHINE_SPECIFIC_PREFIXES =
            List.of("jdk.jfr.", "jdk.internal.event.", "sun.management.", "com.sun.management.");

    private static final List<String> MACHINE_SPECIFIC_MODULES = List.of("jdk.jfr");

    private static final Pattern MACHINE_SPECIFIC_RESOURCE =
            Pattern.compile("sun/util/logging/resources/logging_[a-z]+_[A-Z]+\\.properties");

    private static JsonNode metadata() throws IOException {
        try (InputStream in = ReachabilityMetadataTest.class.getResourceAsStream(RESOURCE)) {
            assertThat(in).as(RESOURCE).isNotNull();
            return new ObjectMapper().readTree(in);
        }
    }

    /**
     * Jackson writes a report record through its accessors, which the native image can call only when the metadata
     * lists them. A record component added to the report without its accessor here fails every native run that
     * writes a report with WX-INTERNAL (MissingReflectionRegistrationError), and only the native smoke test would
     * notice: issue #8's repoDir did. So every report record the metadata names lists each accessor Jackson calls.
     */
    @Test
    void listsEveryAccessorJacksonCallsOnAReportRecord() throws Exception {
        List<String> missing = new ArrayList<>();
        int records = 0;
        for (JsonNode entry : metadata().path("reflection")) {
            String type = entry.path("type").isTextual() ? entry.path("type").asText() : "";
            if (!type.startsWith("com.witnyx.core.report.") || type.endsWith("[]")) {
                continue;
            }
            Class<?> c = Class.forName(type);
            if (!c.isRecord()) {
                continue;
            }
            records++;
            Set<String> listed = new HashSet<>();
            entry.path("methods").forEach(m -> listed.add(m.path("name").asText()));
            for (RecordComponent component : c.getRecordComponents()) {
                boolean written = !component.getAccessor().isAnnotationPresent(JsonIgnore.class);
                if (written && !listed.contains(component.getName())) {
                    missing.add(type + "." + component.getName() + "()");
                }
            }
        }

        assertThat(records).as("report records in the metadata").isGreaterThan(5);
        assertThat(missing).isEmpty();
    }

    @Test
    void holdsNoEntryThatOnlyTheAgentsMachineNeeded() throws IOException {
        JsonNode metadata = metadata();
        List<String> found = new ArrayList<>();
        for (String section : List.of("reflection", "jni")) {
            for (JsonNode entry : metadata.path(section)) {
                String type = entry.path("type").isTextual() ? entry.path("type").asText() : "";
                if (MACHINE_SPECIFIC_PREFIXES.stream().anyMatch(type::startsWith)) {
                    found.add(section + " " + type);
                }
            }
        }
        for (JsonNode entry : metadata.path("resources")) {
            String module = entry.path("module").asText("");
            String glob = entry.path("glob").asText("");
            if (MACHINE_SPECIFIC_MODULES.contains(module) || MACHINE_SPECIFIC_RESOURCE.matcher(glob).matches()) {
                found.add("resources " + module + " " + glob);
            }
        }

        assertThat(found).isEmpty();
    }
}
