package com.witnyx.core.testing;

import com.witnyx.core.sbom.SbomHints;

/** Hints a test can tell apart from the command line's, as a caller other than the command line words them. */
public final class TestSbomHints {

    /** Each hint names its case, and none mentions standard input. */
    public static final SbomHints TOOL = new SbomHints() {
        @Override
        public String several() {
            return "Choose one of them.";
        }

        @Override
        public String none() {
            return "Name the SBOM.";
        }

        @Override
        public String tooLarge(String limit) {
            return "At most " + limit + ".";
        }

        @Override
        public String notRead() {
            return "Only a regular file.";
        }
    };

    private TestSbomHints() {
    }
}
