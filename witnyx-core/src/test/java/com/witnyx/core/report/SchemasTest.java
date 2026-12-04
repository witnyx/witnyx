package com.witnyx.core.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.core.diff.Diff;
import com.witnyx.core.error.ErrorReport;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SchemasTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void everyListedNameHasItsSchema() throws IOException {
        for (String name : Schemas.NAMES) {
            assertThat(MAPPER.readTree(Schemas.get(name)).path("$id").asText()).endsWith("/" + name + "/v1.json");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"report", "error", "config", "init", "help", "upload", "diff", "vex"})
    void eachSchemaIsDraft202012WithItsVersionedId(String name) throws IOException {
        JsonNode schema = MAPPER.readTree(Schemas.get(name));

        assertThat(schema.path("$schema").asText()).isEqualTo("https://json-schema.org/draft/2020-12/schema");
        assertThat(schema.path("$id").asText()).isEqualTo("https://witnyx.dev/schemas/" + name + "/v1.json");
        assertThat(Schemas.resource(name)).isEqualTo("/com/witnyx/core/schemas/" + name + "-v1.json");
    }

    @Test
    void theIdsAreTheOnesTheDocumentsName() throws IOException {
        assertThat(MAPPER.readTree(Schemas.get("report")).path("$id").asText()).isEqualTo(Report.SCHEMA);
        assertThat(MAPPER.readTree(Schemas.get("error")).path("$id").asText()).isEqualTo(ErrorReport.SCHEMA);
        assertThat(MAPPER.readTree(Schemas.get("diff")).path("$id").asText()).isEqualTo(Diff.SCHEMA);
    }

    @ParameterizedTest
    @ValueSource(strings = {"report", "error", "config", "init", "help", "upload", "diff", "vex"})
    void theBundledTextIsTheSourceFileUnfiltered(String name) throws IOException {
        // Maven filters core resources; the config schema's email pattern would not survive that.
        Path source = Path.of("src/main/resources" + Schemas.resource(name));

        assertThat(Schemas.get(name)).isEqualTo(Files.readString(source));
    }

    @Test
    void rejectsAnUnknownName() {
        assertThatThrownBy(() -> Schemas.get("sarif"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Unknown schema 'sarif'; expected one of report, error, config, init, help, upload, diff, "
                        + "vex.");
        assertThatThrownBy(() -> Schemas.resource("Report")).isInstanceOf(IllegalArgumentException.class);
    }
}
