package com.witnyx.cli.mcp;

import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.policy.ConfigLoader;
import com.witnyx.core.policy.NotAffectedEntry;
import com.witnyx.core.policy.WitnyxConfig;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.sbom.Purl;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.time.LocalDate;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Ruling 9: the editor keeps the owner's text, and every result loads with ConfigLoader. */
class NotAffectedEditorTest {

    private static final LocalDate EXPIRES = LocalDate.of(2027, 5, 20);
    private static final NotAffectedEntry ENTRY = entry("CVE-2021-44228", "We never log user input.");

    /** The entry's lines at column 2, as most files indent their lists. */
    private static final String ITEM = """
              - id: CVE-2021-44228
                component: pkg:maven/org.apache.logging.log4j/log4j-core
                justification: vulnerable_code_not_in_execute_path
                note: We never log user input.
                assessedBy: test-agent (agent)
                approvedBy:
                approvedOn:
                expires: 2027-05-20
            """;

    private static NotAffectedEntry entry(String id, String note) {
        return new NotAffectedEntry(id, Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core"),
                "vulnerable_code_not_in_execute_path", note, "test-agent (agent)", null, null, EXPIRES);
    }

    /** The new text loads, ends with {@code expected} as its last entry, is still pending, and matches the schema. */
    private static WitnyxConfig assertLoads(String text, NotAffectedEntry expected) throws IOException {
        WitnyxConfig config = new ConfigLoader().parse(text, ".witnyx.yml");
        assertThat(config.notAffected()).last().isEqualTo(expected);
        assertThat(config.notAffected().getLast().approved()).isFalse();
        assertThat(SchemaAssert.problems(Schemas.resource("config"), new YAMLMapper().readTree(text))).isEmpty();
        return config;
    }

    @Test
    void withoutAFileItCreatesOneWithVersionAndTheList() throws IOException {
        NotAffectedEditor.Edit edit = NotAffectedEditor.propose(null, ENTRY);

        assertThat(edit.newText()).isEqualTo("version: 1\nnotAffected:\n" + ITEM);
        assertThat(edit.entryYaml()).isEqualTo("""
                - id: CVE-2021-44228
                  component: pkg:maven/org.apache.logging.log4j/log4j-core
                  justification: vulnerable_code_not_in_execute_path
                  note: We never log user input.
                  assessedBy: test-agent (agent)
                  approvedBy:
                  approvedOn:
                  expires: 2027-05-20
                """);
        assertLoads(edit.newText(), ENTRY);
    }

    @Test
    void appendsAfterTheLastItemOfABlockListAndKeepsEverythingElse() throws IOException {
        String before = """
                # Settings for the release security check.
                version: 1

                failOn: [exploited]   # the flag wins

                notAffected:
                  # Reviewed by the security team.
                  - id: GHSA-aaaa-bbbb-cccc
                    component: pkg:npm/left-pad
                    justification: component_not_present
                    assessedBy: Jane Doe
                    approvedBy: Jane Doe <jane@example.com>
                    approvedOn: 2026-11-01
                    expires: 2027-04-30
                    # Checked again in March.
                """;
        String after = """

                # Where security.txt lives.
                securityTxtUrl: https://example.com/.well-known/security.txt
                """;

        NotAffectedEditor.Edit edit = NotAffectedEditor.propose(before + after, ENTRY);

        assertThat(edit.newText()).isEqualTo(before + ITEM + after);
        WitnyxConfig config = assertLoads(edit.newText(), ENTRY);
        assertThat(config.notAffected()).hasSize(2);
        assertThat(config.notAffected().getFirst().approved()).isTrue();
        assertThat(config.failOn()).containsExactly("exploited");
    }

    @Test
    void appendsToAListWrittenAtColumnZero() throws IOException {
        String before = """
                version: 1
                notAffected:
                - id: GHSA-aaaa-bbbb-cccc
                  component: pkg:npm/left-pad
                  justification: component_not_present
                  expires: 2027-04-30
                """;
        String after = "failOn: [exploited]\n";

        NotAffectedEditor.Edit edit = NotAffectedEditor.propose(before + after, ENTRY);

        assertThat(edit.newText()).isEqualTo(before + edit.entryYaml() + after);
        assertThat(assertLoads(edit.newText(), ENTRY).notAffected()).hasSize(2);
    }

    @Test
    void aKeyWithoutItemsGetsTheEntryRightBelowIt() throws IOException {
        String before = "version: 1\nnotAffected:   # none yet\n";
        String after = "failOn: [exploited]\n";

        assertThat(NotAffectedEditor.propose(before + after, ENTRY).newText()).isEqualTo(before + ITEM + after);
        assertThat(NotAffectedEditor.propose("version: 1\nnotAffected:", ENTRY).newText())
                .isEqualTo("version: 1\nnotAffected:\n" + ITEM);
        assertLoads(NotAffectedEditor.propose(before + after, ENTRY).newText(), ENTRY);
    }

    @Test
    void withoutTheKeyItAppendsABlockAtTheEndOfTheInitTemplate() throws IOException {
        String template = TestResources.text("/com/witnyx/cli/init/witnyx.yml");

        NotAffectedEditor.Edit edit = NotAffectedEditor.propose(template, ENTRY);

        assertThat(edit.newText()).isEqualTo(template + "notAffected:\n" + ITEM);
        assertThat(assertLoads(edit.newText(), ENTRY).failOn()).containsExactly("exploited");
        assertThat(NotAffectedEditor.propose("version: 1", ENTRY).newText())
                .isEqualTo("version: 1\nnotAffected:\n" + ITEM);
    }

    @Test
    void keepsWindowsLineBreaksAndAByteOrderMark() throws IOException {
        String bom = Character.toString(0xFEFF);
        String before = bom + "notAffected:\r\n  - id: GHSA-aaaa-bbbb-cccc\r\n    component: pkg:npm/left-pad\r\n"
                + "    justification: component_not_present\r\n    expires: 2027-04-30\r\n";
        String after = "version: 1\r\n";

        NotAffectedEditor.Edit edit = NotAffectedEditor.propose(before + after, ENTRY);

        assertThat(edit.newText()).isEqualTo(before + ITEM.replace("\n", "\r\n") + after);
        assertLoads(edit.newText(), ENTRY);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "version: 1\nnotAffected: []\n",
            "version: 1\nnotAffected: [{id: CVE-1, component: pkg:npm/a, justification: component_not_present, "
                    + "expires: 2027-01-01}]\n",
            "version: 1\nnotAffected: &entries\n  - id: CVE-1\n    component: pkg:npm/a\n"
                    + "    justification: component_not_present\n    expires: 2027-01-01\n",
            "version: 1\nnotAffected: ~\n",
            "version: 1\nnotAffected:\n  id: CVE-1\n  component: pkg:npm/a\n  justification: component_not_present\n"
                    + "  expires: 2027-01-01\n",
            "version: 1\n\"notAffected\":\n  - id: CVE-1\n    component: pkg:npm/a\n"
                    + "    justification: component_not_present\n    expires: 2027-01-01\n"})
    void refusesAnyOtherLayoutWithTheEntryInTheHint(String text) {
        assertThatThrownBy(() -> NotAffectedEditor.propose(text, ENTRY))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).contains("nothing was written");
                    assertThat(e.hint()).endsWith("\n" + NotAffectedEditor.yaml(ENTRY));
                    assertThat(e.retryable()).isFalse();
                });
    }

    @Test
    void refusesAFileThatDoesNotLoad() {
        assertThatThrownBy(() -> NotAffectedEditor.propose("version: 2\n", ENTRY))
                .isInstanceOfSatisfying(WitnyxException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.CONFIG);
                    assertThat(e.getMessage()).isEqualTo(".witnyx.yml does not load, so nothing was written: "
                            + ".witnyx.yml: version must be 1, found 2.");
                    assertThat(e.hint()).endsWith("\n" + NotAffectedEditor.yaml(ENTRY));
                });
    }

    @Test
    void refusesTheSameIdInAnyLetterCaseForTheSameComponent() throws IOException {
        String text = """
                version: 1
                notAffected:
                  - id: cve-2021-44228
                    component: pkg:maven/org.apache.logging.log4j/log4j-core
                    justification: component_not_present
                    expires: 2027-04-30
                """;

        assertThatThrownBy(() -> NotAffectedEditor.propose(text, ENTRY))
                .isInstanceOfSatisfying(WitnyxException.class, e -> assertThat(e.getMessage()).isEqualTo(
                        ".witnyx.yml already has a notAffected entry for CVE-2021-44228 and "
                                + "pkg:maven/org.apache.logging.log4j/log4j-core, so nothing was written."));
        NotAffectedEntry otherVersion = new NotAffectedEntry("CVE-2021-44228",
                Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"), "component_not_present", null,
                "test-agent (agent)", null, null, EXPIRES);
        assertLoads(NotAffectedEditor.propose(text, otherVersion).newText(), otherVersion);
    }

    static Stream<String> hostileValues() {
        return Stream.of("CVE-1: not # a comment", "#leading hash", "- leading dash", "'single quoted'",
                "\"double quoted\"", "key: value", "*alias", "&anchor", "!tag", "%percent", "@at", "`backtick`",
                "|", ">", "{flow}", "[flow]", "?question", "true", "null", "~", "Yes", "off", "123", "1e3", "0x1F",
                "2027-05-20", ".inf", "<<", "ends with a colon:", "back\\slash", "line\nbreak", "tab\there",
                "nul" + (char) 0 + "byte", "del" + (char) 0x7F, Character.toString(0x202E) + "reversed",
                "caf" + (char) 0xE9, "smile " + Character.toString(0x1F600), "a" + (char) 0x2028 + "b");
    }

    @ParameterizedTest
    @MethodSource("hostileValues")
    void hostileValuesAreQuotedAndLoadBackUnchanged(String value) throws IOException {
        NotAffectedEntry hostile = new NotAffectedEntry(value, Purl.parse("pkg:npm/%40scope/name@1.0.0"),
                "component_not_present", value, value, null, null, EXPIRES);

        NotAffectedEditor.Edit edit = NotAffectedEditor.propose("version: 1\nnotAffected:\n", hostile);

        assertLoads(edit.newText(), hostile);
        assertThat(edit.newText().chars()).as("ASCII only").allMatch(c -> c < 0x80);
    }

    @Test
    void writesPlainScalarsWhenTheyAreSafeAndQuotesTheRest() {
        assertThat(NotAffectedEditor.scalar("CVE-2021-44228")).isEqualTo("CVE-2021-44228");
        assertThat(NotAffectedEditor.scalar("pkg:npm/%40angular/core@17.0.0"))
                .isEqualTo("pkg:npm/%40angular/core@17.0.0");
        assertThat(NotAffectedEditor.scalar("my-agent (agent)")).isEqualTo("my-agent (agent)");
        assertThat(NotAffectedEditor.scalar("a: b")).isEqualTo("\"a: b\"");
        assertThat(NotAffectedEditor.scalar("say \"hi\" \\ bye")).isEqualTo("\"say \\\"hi\\\" \\\\ bye\"");
        assertThat(NotAffectedEditor.scalar("null")).isEqualTo("\"null\"");
        assertThat(NotAffectedEditor.scalar("line\nbreak")).isEqualTo("\"line\\x0Abreak\"");
        assertThat(NotAffectedEditor.scalar(Character.toString(0x202E) + "x"))
                .isEqualTo("\"" + "\\" + "u202Ex\"");
        assertThat(NotAffectedEditor.scalar(Character.toString(0x1F600)))
                .isEqualTo("\"" + "\\" + "U0001F600\"");
    }

    @Test
    void refusesAFileThatWouldGrowPast256KiB() {
        NotAffectedEntry huge = entry("CVE-2021-44228", "x".repeat(NotAffectedEditor.MAX_BYTES));

        assertThatThrownBy(() -> NotAffectedEditor.propose(null, huge))
                .isInstanceOfSatisfying(WitnyxException.class, e -> assertThat(e.getMessage())
                        .isEqualTo("With the new entry, .witnyx.yml would be larger than 256 KiB, so nothing "
                                + "was written."));
    }

    @Test
    void writesPendingEntriesOnly() {
        NotAffectedEntry approved = new NotAffectedEntry("CVE-2021-44228",
                Purl.parse("pkg:maven/org.apache.logging.log4j/log4j-core"), "component_not_present", null,
                "test-agent (agent)", "Jane Doe <jane@example.com>", LocalDate.of(2026, 11, 1), EXPIRES);

        assertThatThrownBy(() -> NotAffectedEditor.propose(null, approved))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
