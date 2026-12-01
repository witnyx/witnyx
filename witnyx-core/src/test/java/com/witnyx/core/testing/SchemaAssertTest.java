package com.witnyx.core.testing;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SchemaAssertTest {

    private static final String SARIF = "/sarif/sarif-schema-2.1.0.json";
    private static final String VALID = """
            {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": [
              {"ruleId": "r", "level": "error", "message": {"text": "m"}}]}]}
            """;

    @Test
    void acceptsAValidDocument() {
        SchemaAssert.assertValid(SARIF, VALID);
        assertThat(SchemaAssert.problems(SARIF, VALID)).isEmpty();
    }

    @Test
    void listsEveryProblemOfAnInvalidDocument() {
        String invalid = VALID.replace("\"error\"", "\"fatal\"").replace("\"2.1.0\"", "\"2.0.0\"");

        assertThat(SchemaAssert.problems(SARIF, invalid)).hasSize(2)
                .anySatisfy(p -> assertThat(p).contains("level"))
                .anySatisfy(p -> assertThat(p).contains("version"));
        assertThatThrownBy(() -> SchemaAssert.assertValid(SARIF, invalid))
                .isInstanceOf(AssertionError.class)
                .hasMessageContaining("does not match " + SARIF)
                .hasMessageContaining("level");
    }

    @Test
    void refusesTextThatIsNotJson() {
        assertThatThrownBy(() -> SchemaAssert.assertValid(SARIF, "{ not json"))
                .isInstanceOf(AssertionError.class)
                .hasMessageContaining("not JSON");
    }

    @Test
    void namesAMissingSchema() {
        assertThatThrownBy(() -> SchemaAssert.assertValid("/no/such/schema.json", "{}"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("No schema on the class path at /no/such/schema.json.");
    }
}
