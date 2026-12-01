package com.witnyx.core.checks.quality;

import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SpdxLicensesTest {

    private static final SpdxLicenses SPDX = SpdxLicenses.bundled();

    @Test
    void bundlesTheSpdxLicenseList3290() {
        assertThat(SPDX.listVersion()).isEqualTo("3.29.0");
        assertThat(ids("spdx-license-ids.txt")).isEqualTo(740);
        assertThat(ids("spdx-exception-ids.txt")).isEqualTo(86);
    }

    @Test
    void aMissingOrBrokenListIsAnIllegalStateException() {
        String licenses = "/com/witnyx/core/quality/spdx-license-ids.txt";
        String exceptions = "/com/witnyx/core/quality/spdx-exception-ids.txt";

        // Not an ExceptionInInitializerError: the CLI turns this into WX-INTERNAL (Plan 4A ruling 11).
        assertThatThrownBy(() -> SpdxLicenses.load("/com/witnyx/core/quality/missing.txt", exceptions))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("Missing bundled resource /com/witnyx/core/quality/missing.txt");
        assertThatThrownBy(() -> SpdxLicenses.load(licenses, "/kev/kev-sample.json"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("/kev/kev-sample.json does not start with an SPDX License List header");
        assertThat(SpdxLicenses.load(licenses, exceptions).listVersion()).isEqualTo("3.29.0");
        assertThat(SpdxLicenses.bundled()).isSameAs(SpdxLicenses.bundled());
    }

    private static long ids(String file) {
        return TestResources.text("/com/witnyx/core/quality/" + file).lines()
                .filter(line -> !line.isBlank() && !line.startsWith("#"))
                .count();
    }

    @Test
    void knowsLicenceIdsIgnoringCase() {
        assertThat(SPDX.isLicenseId("Apache-2.0")).isTrue();
        assertThat(SPDX.isLicenseId("apache-2.0")).isTrue();
        assertThat(SPDX.isLicenseId("GPL-2.0")).as("deprecated IDs count").isTrue();
        assertThat(SPDX.isLicenseId("GPL-2.0+")).as("deprecated ID with +").isTrue();
        assertThat(SPDX.isLicenseId("Classpath-exception-2.0")).as("an exception is not a licence").isFalse();
        assertThat(SPDX.isLicenseId("Apache 2.0")).isFalse();
        assertThat(SPDX.isLicenseId(null)).isFalse();
    }

    @Test
    void knowsExceptionIdsIgnoringCase() {
        assertThat(SPDX.isExceptionId("Classpath-exception-2.0")).isTrue();
        assertThat(SPDX.isExceptionId("llvm-exception")).isTrue();
        assertThat(SPDX.isExceptionId("MIT")).isFalse();
        assertThat(SPDX.isExceptionId(null)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "MIT",
            "mit",
            "APACHE-2.0",
            "GPL-2.0-only",
            "GPL-2.0",
            "GPL-2.0+",
            "LGPL-2.1+",
            "MIT+",
            "LGPL-2.1-or-later",
            "MIT OR Apache-2.0",
            "MIT or Apache-2.0",
            "MIT AND BSD-3-Clause",
            "mit and apache-2.0",
            "(MIT OR Apache-2.0) AND BSD-3-Clause",
            "GPL-2.0-or-later WITH Classpath-exception-2.0",
            "gpl-2.0-only with classpath-exception-2.0",
            "Apache-2.0 WITH LLVM-exception OR MIT",
            "EPL-2.0 OR GPL-2.0-only WITH Classpath-exception-2.0",
            "LicenseRef-scancode-public-domain",
            "LicenseRef-my-company-1.0",
            "DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2",
            "MIT WITH AdditionRef-my-exception",
            "MIT WITH DocumentRef-other:AdditionRef-my-exception",
            "((MIT))",
            "(MIT)AND(Apache-2.0)",
            "MIT  OR\tApache-2.0",
            "MIT\nOR Apache-2.0",
            "  MIT  "})
    void acceptsValidExpressions(String expression) {
        assertThat(SPDX.isValidExpression(expression)).as(expression).isTrue();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
            "   ",
            "NONE",
            "NOASSERTION",
            "none",
            "Foo-1.0",
            "Apache 2.0",
            "MIT,Apache-2.0",
            "MIT MIT",
            "MIT AND",
            "AND MIT",
            "MIT OR OR Apache-2.0",
            "MIT And Apache-2.0",
            "(MIT",
            "MIT)",
            "MIT OR (Apache-2.0",
            "()",
            "+",
            "GPL-2.0++",
            "LicenseRef-",
            "LicenseRef-foo+",
            "licenseref-foo",
            "DocumentRef-x:Apache-2.0",
            "DocumentRef-x:LicenseRef-",
            "MIT WITH",
            "WITH Classpath-exception-2.0",
            "Apache-2.0 WITH MIT",
            "MIT WITH LicenseRef-x",
            "(MIT OR Apache-2.0) WITH Classpath-exception-2.0",
            "GPL-2.0-only WITH Classpath-exception-2.0 WITH LLVM-exception",
            "AdditionRef-foo",
            "Classpath-exception-2.0",
            "MIT\u00a0OR Apache-2.0"})
    void rejectsInvalidExpressions(String expression) {
        assertThat(SPDX.isValidExpression(expression)).as(String.valueOf(expression)).isFalse();
    }

    @Test
    void rejectsExpressionsTooLongOrTooDeepToParseSafely() {
        String deepest = "(".repeat(SpdxLicenses.MAX_DEPTH) + "MIT" + ")".repeat(SpdxLicenses.MAX_DEPTH);
        String tooDeep = "(".repeat(SpdxLicenses.MAX_DEPTH + 1) + "MIT" + ")".repeat(SpdxLicenses.MAX_DEPTH + 1);
        String tooLong = "MIT OR ".repeat(600) + "MIT";

        assertThat(SPDX.isValidExpression(deepest)).isTrue();
        assertThat(SPDX.isValidExpression(tooDeep)).isFalse();
        assertThat(tooLong.length()).isGreaterThan(SpdxLicenses.MAX_LENGTH);
        assertThat(SPDX.isValidExpression(tooLong)).isFalse();
        assertThat(SPDX.isValidExpression("(".repeat(100_000))).isFalse();
    }
}
