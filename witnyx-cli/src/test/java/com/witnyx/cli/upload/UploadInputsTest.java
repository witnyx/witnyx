package com.witnyx.cli.upload;

import com.witnyx.core.error.ErrorCode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The key, environment, event and commit checks of ruling 9, steps 2 to 5 (and ruling 5 and ruling 10). */
class UploadInputsTest {

    private static final String KEY = "wxk_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg";
    private static final String VARIABLE = "WITNYX_API_KEY";

    private final List<String> notes = new ArrayList<>();

    private UploadTarget target(Map<String, String> variables, String env, String event, String commit) {
        return UploadInputs.target(variables, env, event, commit, notes);
    }

    private UploadFailure failure(Map<String, String> variables, String env, String event, String commit) {
        UploadFailure[] caught = new UploadFailure[1];
        assertThatThrownBy(() -> target(variables, env, event, commit)).isInstanceOfSatisfying(UploadException.class,
                e -> caught[0] = e.failure());
        return caught[0];
    }

    /** The key must be in no text the failure carries. */
    private static void assertKeyAbsent(UploadFailure failure, String key) {
        String all = failure.message() + "|" + failure.hint() + "|" + failure;
        assertThat(all).doesNotContain(key.strip());
        if (key.strip().length() > 3) {
            assertThat(all).doesNotContain(key.strip().substring(1, 4));
        }
    }

    @Test
    void aGoodTargetCarriesTheKeyEnvironmentAndEvent() {
        UploadTarget target = target(Map.of(VARIABLE, KEY), "production", "deploy", null);

        assertThat(target.key()).isEqualTo(KEY);
        assertThat(target.environment()).isEqualTo("production");
        assertThat(target.event()).isEqualTo("deploy");
        assertThat(target.commit()).isNull();
        assertThat(target.commitSource()).isNull();
        assertThat(notes).isEmpty();
    }

    @Test
    void theKeyIsStripped() {
        assertThat(target(Map.of(VARIABLE, "  " + KEY + "\n"), "production", "deploy", null).key()).isEqualTo(KEY);
    }

    @Test
    void aMissingKeyIsNoKeyWithRlConfigAndTheMessageNamesTheVariable() {
        UploadFailure failure = failure(Map.of(), "production", "deploy", null);

        assertThat(failure.reason()).isEqualTo(UploadFailure.Reason.NO_KEY);
        assertThat(failure.code()).isEqualTo(ErrorCode.CONFIG);
        assertThat(failure.message()).isEqualTo("WITNYX_API_KEY is not set");
        assertThat(failure.hint()).isEqualTo("Set WITNYX_API_KEY to your Witnyx key. Nothing is sent "
                + "without one.");
        assertThat(failure.retryable()).isFalse();
        assertThat(failure.httpStatus()).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "\t\n  "})
    void aBlankKeyIsNoKey(String blank) {
        assertThat(failure(Map.of(VARIABLE, blank), "production", "deploy", null).reason())
                .isEqualTo(UploadFailure.Reason.NO_KEY);
    }

    @Test
    void theKeyIsCheckedFirstSoWithNoKeyABadEnvironmentEventAndCommitAreNotReported() {
        UploadFailure failure = failure(Map.of(), "Bad Env!", "rollback", "v2.4.1");

        assertThat(failure.reason()).isEqualTo(UploadFailure.Reason.NO_KEY);
        assertThat(notes).isEmpty();
    }

    @Test
    void aMissingEnvironmentIsReportedBeforeABadEvent() {
        UploadFailure failure = failure(Map.of(VARIABLE, KEY), null, "rollback", null);

        assertThat(failure.reason()).isEqualTo(UploadFailure.Reason.BAD_INPUT);
        assertThat(failure.code()).isEqualTo(ErrorCode.CONFIG);
        assertThat(failure.message()).isEqualTo("--env is required");
    }

    @Test
    void aBadEnvironmentIsReportedBeforeABadEventAndBeforeTheCommitIsRead() {
        UploadFailure failure = failure(Map.of(VARIABLE, KEY), "Production", "rollback", "v2.4.1");

        assertThat(failure.message()).isEqualTo("--env \"Production\" is not an environment name");
        assertThat(notes).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "Production", "-prod", "prod_1", "prod 1", "prod?",
            "a23456789012345678901234567890123"})
    void anEnvironmentTheContractRefusesIsBadInput(String environment) {
        UploadFailure failure = failure(Map.of(VARIABLE, KEY), environment, "deploy", null);

        assertThat(failure.reason()).isEqualTo(UploadFailure.Reason.BAD_INPUT);
        assertThat(failure.message()).startsWith("--env \"");
        assertThat(failure.hint()).contains("lower-case letters, digits and hyphens");
    }

    @Test
    void anEnvironmentOfOneAndOfThirtyTwoCharactersIsAccepted() {
        assertThat(target(Map.of(VARIABLE, KEY), "a", "deploy", null).environment()).isEqualTo("a");
        String longest = "a" + "b".repeat(31);
        assertThat(target(Map.of(VARIABLE, KEY), longest, "deploy", null).environment()).isEqualTo(longest);
        assertThat(target(Map.of(VARIABLE, KEY), "0-9-x", "deploy", null).environment()).isEqualTo("0-9-x");
    }

    @Test
    void aRefusedEnvironmentShowsAtMostItsFirstFortyCharacters() {
        String value = "X".repeat(40) + "TAIL" + "Y".repeat(500);

        UploadFailure failure = failure(Map.of(VARIABLE, KEY), value, "deploy", null);

        assertThat(failure.message()).isEqualTo("--env \"" + "X".repeat(40) + "...\" is not an environment name");
        assertThat(failure.message()).doesNotContain("TAIL");
    }

    @Test
    void aRefusedEnvironmentOfExactlyFortyCharactersIsShownWhole() {
        String value = "X".repeat(40);

        assertThat(failure(Map.of(VARIABLE, KEY), value, "deploy", null).message())
                .isEqualTo("--env \"" + value + "\" is not an environment name");
    }

    @Test
    void theCutNeverSplitsASurrogatePair() {
        // 39 letters, then a code point outside the basic plane (two chars), then more: the cut is after 40 code points.
        String value = "X".repeat(39) + Character.toString(0x1F600) + "TAIL";

        String message = failure(Map.of(VARIABLE, KEY), value, "deploy", null).message();

        assertThat(message).isEqualTo("--env \"" + "X".repeat(39) + Character.toString(0x1F600)
                + "...\" is not an environment name");
    }

    @Test
    void aMissingEventIsBadInput() {
        UploadFailure failure = failure(Map.of(VARIABLE, KEY), "production", null, null);

        assertThat(failure.reason()).isEqualTo(UploadFailure.Reason.BAD_INPUT);
        assertThat(failure.code()).isEqualTo(ErrorCode.CONFIG);
        assertThat(failure.message()).isEqualTo("--event is required");
    }

    @Test
    void deployAndReleaseAreAccepted() {
        assertThat(target(Map.of(VARIABLE, KEY), "production", "deploy", null).event()).isEqualTo("deploy");
        assertThat(target(Map.of(VARIABLE, KEY), "production", "release", null).event()).isEqualTo("release");
    }

    @ParameterizedTest
    @ValueSource(strings = {"Deploy", "RELEASE", "rollback", "", " deploy", "deploy "})
    void anyOtherEventIsBadInput(String event) {
        UploadFailure failure = failure(Map.of(VARIABLE, KEY), "production", event, null);

        assertThat(failure.reason()).isEqualTo(UploadFailure.Reason.BAD_INPUT);
        assertThat(failure.code()).isEqualTo(ErrorCode.CONFIG);
        assertThat(failure.message()).isEqualTo("--event \"" + event + "\" is not deploy or release");
        assertThat(failure.hint()).isEqualTo("Use --event deploy or --event release, in lower case.");
    }

    @Test
    void aRefusedEventShowsAtMostItsFirstFortyCharacters() {
        String message = failure(Map.of(VARIABLE, KEY), "production", "z".repeat(100), null).message();

        assertThat(message).isEqualTo("--event \"" + "z".repeat(40) + "...\" is not deploy or release");
    }

    // The key (ruling 5).

    @Test
    void aKeyOfTwoHundredAndFiftySixPrintableCharactersIsAccepted() {
        String key = "k".repeat(255) + "~";

        assertThat(target(Map.of(VARIABLE, key), "production", "deploy", null).key()).isEqualTo(key);
        assertThat(target(Map.of(VARIABLE, "!"), "production", "deploy", null).key()).isEqualTo("!");
    }

    @Test
    void everyKeyThatIsNotOneToTwoHundredAndFiftySixPrintableAsciiCharactersIsBadInputWithAFixedMessage() {
        List<String> keys = List.of(
                "k".repeat(257),
                "wxk_abc def",
                "wxk_abc\tdef",
                "wxk_abc" + (char) 7 + "def",
                "wxk_abc" + (char) 0 + "def",
                "wxk_abc" + (char) 127 + "def",
                "wxk_abc" + (char) 0xE9 + "def",
                "wxk_abc" + Character.toString(0x1F511) + "def",
                "wxk_abc\ndef");
        for (String key : keys) {
            UploadFailure failure = failure(Map.of(VARIABLE, key), "production", "deploy", null);

            assertThat(failure.reason()).as(key).isEqualTo(UploadFailure.Reason.BAD_INPUT);
            assertThat(failure.code()).isEqualTo(ErrorCode.CONFIG);
            assertThat(failure.message()).isEqualTo("WITNYX_API_KEY is not a key");
            assertThat(failure.hint()).isEqualTo("A key is 1 to 256 printable ASCII characters with no space. "
                    + "Copy it again from the service.");
            assertKeyAbsent(failure, key);
        }
    }

    @Test
    void noFailureMentionsTheKeyWhateverItIs() {
        for (String key : List.of(KEY, "wxk_abc def", "k".repeat(257))) {
            assertKeyAbsent(failure(Map.of(VARIABLE, key), null, "deploy", null), key);
            assertKeyAbsent(failure(Map.of(VARIABLE, key), "Bad Env", "deploy", null), key);
            assertKeyAbsent(failure(Map.of(VARIABLE, key), "production", "rollback", null), key);
        }
        assertKeyAbsent(failure(Map.of(), "production", "deploy", null), KEY);
    }

    @Test
    void theCliDoesNotCheckTheRlkFormat() {
        assertThat(target(Map.of(VARIABLE, "not-an-rlk-key"), "production", "deploy", null).key())
                .isEqualTo("not-an-rlk-key");
    }

    // The commit (ruling 10).

    @Test
    void theCommitOptionIsStrippedAndLowerCasedAndItsSourceIsTheOption() {
        UploadTarget target = target(Map.of(VARIABLE, KEY), "production", "deploy", "  ABCDEF1  ");

        assertThat(target.commit()).isEqualTo("abcdef1");
        assertThat(target.commitSource()).isEqualTo("--commit");
        assertThat(notes).isEmpty();
    }

    @Test
    void aCommitOfSixtyFourCharactersIsAccepted() {
        assertThat(target(Map.of(VARIABLE, KEY), "production", "deploy", "A".repeat(64)).commit())
                .isEqualTo("a".repeat(64));
    }

    @Test
    void theCommitOptionWinsOverTheVariables() {
        UploadTarget target = target(Map.of(VARIABLE, KEY, "GITHUB_SHA", "1111111"), "production", "deploy",
                "2222222");

        assertThat(target.commit()).isEqualTo("2222222");
        assertThat(target.commitSource()).isEqualTo("--commit");
    }

    @ParameterizedTest
    @ValueSource(strings = {"v2.4.1", "HEAD", "abcdef", "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789a",
            "", "   ", "abc def1"})
    void aBadCommitOptionAddsANoteNamingTheOptionButNotTheValueAndGivesNoCommit(String commit) {
        UploadTarget target = target(Map.of(VARIABLE, KEY), "production", "deploy", commit);

        assertThat(target.commit()).isNull();
        assertThat(target.commitSource()).isNull();
        assertThat(notes).containsExactly(
                "--commit is not a commit (7 to 64 hexadecimal characters), so the upload goes without one.");
        if (!commit.isBlank()) {
            assertThat(notes.get(0)).doesNotContain(commit.strip());
        }
    }

    @Test
    void aBadCommitOptionDoesNotFallBackToTheVariables() {
        UploadTarget target = target(Map.of(VARIABLE, KEY, "GITHUB_SHA", "1111111"), "production", "deploy",
                "HEAD");

        assertThat(target.commit()).isNull();
        assertThat(target.commitSource()).isNull();
        assertThat(notes).hasSize(1);
    }

    @Test
    void withoutTheOptionTheFirstGoodVariableWinsAndItsNameIsTheSource() {
        UploadTarget target = target(Map.of(VARIABLE, KEY, "GIT_COMMIT", "ABCDEF1", "CIRCLE_SHA1", "2222222"),
                "production", "deploy", null);

        assertThat(target.commit()).isEqualTo("2222222");
        assertThat(target.commitSource()).isEqualTo("CIRCLE_SHA1");
        assertThat(notes).isEmpty();
    }

    @Test
    void aSetButBadVariableIsSkippedWithANoteThatNamesItAndNotItsValue() {
        UploadTarget target = target(Map.of(VARIABLE, KEY, "GITHUB_SHA", "refs/heads/main", "GIT_COMMIT", "abcdef1"),
                "production", "deploy", null);

        assertThat(target.commit()).isEqualTo("abcdef1");
        assertThat(target.commitSource()).isEqualTo("GIT_COMMIT");
        assertThat(notes).hasSize(1);
        assertThat(notes.get(0)).startsWith("GITHUB_SHA ").doesNotContain("refs/heads");
    }

    @Test
    void blankVariablesAreSkippedSilentlyAndNoVariableGivesNoCommitAndNoNote() {
        UploadTarget blank = target(Map.of(VARIABLE, KEY, "GITHUB_SHA", "  ", "CI_COMMIT_SHA", ""), "production",
                "deploy", null);
        UploadTarget none = target(Map.of(VARIABLE, KEY), "production", "deploy", null);

        assertThat(blank.commit()).isNull();
        assertThat(none.commit()).isNull();
        assertThat(none.commitSource()).isNull();
        assertThat(notes).isEmpty();
    }

    @Test
    void theKeyVariableIsNeverTreatedAsACommitVariable() {
        assertThat(CommitVariables.NAMES).doesNotContain(VARIABLE);
    }
}
