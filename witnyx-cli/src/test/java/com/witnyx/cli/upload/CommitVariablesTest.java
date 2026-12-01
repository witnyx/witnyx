package com.witnyx.cli.upload;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** The CI variables that name the commit of a build (Plan U ruling 10). */
class CommitVariablesTest {

    private final List<String> notes = new ArrayList<>();

    @Test
    void theNamesAreInRulingTensOrder() {
        assertThat(CommitVariables.NAMES).containsExactly("GITHUB_SHA", "CI_COMMIT_SHA", "BITBUCKET_COMMIT",
                "CIRCLE_SHA1", "BUILDKITE_COMMIT", "BUILD_SOURCEVERSION", "GIT_COMMIT", "TRAVIS_COMMIT",
                "DRONE_COMMIT_SHA", "CODEBUILD_RESOLVED_SOURCE_VERSION", "SEMAPHORE_GIT_SHA");
    }

    @Test
    void noVariablesGiveNoCommitAndNoNote() {
        assertThat(CommitVariables.find(Map.of(), notes)).isEmpty();
        assertThat(CommitVariables.find(Map.of("PATH", "/usr/bin"), notes)).isEmpty();
        assertThat(notes).isEmpty();
    }

    @Test
    void eachNameIsFoundAlone() {
        for (String name : CommitVariables.NAMES) {
            assertThat(CommitVariables.find(Map.of(name, "abcdef1234567"), notes))
                    .contains(new CommitVariables.Found("abcdef1234567", name));
        }
        assertThat(notes).isEmpty();
    }

    @Test
    void theFirstNameInTheListWinsWhateverTheMapsOrder() {
        Map<String, String> variables = new LinkedHashMap<>();
        variables.put("SEMAPHORE_GIT_SHA", "3333333");
        variables.put("GIT_COMMIT", "2222222");
        variables.put("GITHUB_SHA", "1111111");

        assertThat(CommitVariables.find(variables, notes)).contains(new CommitVariables.Found("1111111", "GITHUB_SHA"));
        assertThat(notes).isEmpty();
    }

    @Test
    void theValueIsStrippedAndLowerCased() {
        assertThat(CommitVariables.find(Map.of("CI_COMMIT_SHA", "  ABCDEF1\n"), notes))
                .contains(new CommitVariables.Found("abcdef1", "CI_COMMIT_SHA"));
    }

    @Test
    void blankVariablesAreSkippedWithoutANote() {
        Map<String, String> variables = new LinkedHashMap<>();
        variables.put("GITHUB_SHA", "");
        variables.put("CI_COMMIT_SHA", "   ");
        variables.put("BITBUCKET_COMMIT", "\t\n");
        variables.put("CIRCLE_SHA1", "abcdef1");

        assertThat(CommitVariables.find(variables, notes)).contains(new CommitVariables.Found("abcdef1", "CIRCLE_SHA1"));
        assertThat(notes).isEmpty();
    }

    @Test
    void aSetButBadVariableIsSkippedWithANoteThatNamesItAndNotItsValueAndTheSearchGoesOn() {
        Map<String, String> variables = new LinkedHashMap<>();
        variables.put("GITHUB_SHA", "v2.4.1-secret-looking");
        variables.put("GIT_COMMIT", "abcdef1");

        assertThat(CommitVariables.find(variables, notes)).contains(new CommitVariables.Found("abcdef1", "GIT_COMMIT"));
        assertThat(notes).containsExactly(
                "GITHUB_SHA is set but is not a commit (7 to 64 hexadecimal characters), so it was not used.");
        assertThat(String.join("", notes)).doesNotContain("v2.4.1");
    }

    @Test
    void everyBadVariableGetsItsOwnNoteAndNoneLeftGivesNoCommit() {
        Map<String, String> variables = new LinkedHashMap<>();
        variables.put("GITHUB_SHA", "abc");
        variables.put("CI_COMMIT_SHA", "x".repeat(40));
        variables.put("GIT_COMMIT", "a".repeat(65));

        assertThat(CommitVariables.find(variables, notes)).isEmpty();
        assertThat(notes).hasSize(3);
        assertThat(notes.get(0)).startsWith("GITHUB_SHA ");
        assertThat(notes.get(1)).startsWith("CI_COMMIT_SHA ");
        assertThat(notes.get(2)).startsWith("GIT_COMMIT ");
        assertThat(String.join("", notes)).doesNotContain("xxxx").doesNotContain("aaaa");
    }

    @Test
    void aNullValueIsTreatedAsNotSet() {
        Map<String, String> variables = new LinkedHashMap<>();
        variables.put("GITHUB_SHA", null);
        variables.put("CIRCLE_SHA1", "abcdef1");

        assertThat(CommitVariables.find(variables, notes)).contains(new CommitVariables.Found("abcdef1", "CIRCLE_SHA1"));
        assertThat(notes).isEmpty();
    }
}
