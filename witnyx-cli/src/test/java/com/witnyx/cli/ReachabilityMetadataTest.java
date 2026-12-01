package com.witnyx.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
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

    @Test
    void holdsNoEntryThatOnlyTheAgentsMachineNeeded() throws IOException {
        JsonNode metadata;
        try (InputStream in = ReachabilityMetadataTest.class.getResourceAsStream(RESOURCE)) {
            assertThat(in).as(RESOURCE).isNotNull();
            metadata = new ObjectMapper().readTree(in);
        }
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
