package com.witnyx.cli.upload;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

/** The key, environment, event and commit of an upload (Plan U ruling 5). */
class UploadTargetTest {

    private static UploadTarget withKey(String key) {
        return new UploadTarget(key, "production", "deploy", null, null);
    }

    @Test
    void theKeyPrefixIsTheFirstTwelveCharactersOfAKeyThatStartsWithRlk() {
        assertThat(withKey("wxk_abcdefgh").keyPrefix()).isEqualTo("wxk_abcdefgh");
        assertThat(withKey("wxk_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG").keyPrefix()).isEqualTo("wxk_abcdefgh");
    }

    @Test
    void aShortKeyOrAnotherPrefixHasNoKeyPrefix() {
        assertThat(withKey("wxk_abcdefg").keyPrefix()).isNull();
        assertThat(withKey("wxk_").keyPrefix()).isNull();
        assertThat(withKey("sk_abcdefghijklmnop").keyPrefix()).isNull();
        assertThat(withKey("RLK_abcdefghijklmnop").keyPrefix()).isNull();
        assertThat(withKey("xrlk_abcdefghijklmnop").keyPrefix()).isNull();
    }

    @Test
    void toStringNeverShowsTheKeyButShowsTheRest() {
        UploadTarget target = new UploadTarget("wxk_SECRETSECRETSECRET", "staging", "release", "abcdef1",
                "GITHUB_SHA");

        assertThat(target.toString()).doesNotContain("SECRET").doesNotContain("wxk_")
                .contains("staging").contains("release").contains("abcdef1").contains("GITHUB_SHA");
    }

    @Test
    void theKeyEnvironmentAndEventAreRequired() {
        assertThatNullPointerException().isThrownBy(() -> new UploadTarget(null, "production", "deploy", null, null));
        assertThatNullPointerException().isThrownBy(() -> new UploadTarget("k", null, "deploy", null, null));
        assertThatNullPointerException().isThrownBy(() -> new UploadTarget("k", "production", null, null, null));
    }
}
