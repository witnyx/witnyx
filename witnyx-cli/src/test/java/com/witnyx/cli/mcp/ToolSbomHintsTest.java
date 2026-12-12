package com.witnyx.cli.mcp;

import com.witnyx.core.sbom.SbomHints;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The hints an MCP tool gives for an SBOM it cannot find or will not read (issue #9). */
class ToolSbomHintsTest {

    /**
     * For a tool, - is a file name, so no hint offers it for standard input. An SBOM above the limit cannot be read
     * through a tool at all, so that hint names the command line, whose path has no limit.
     */
    @Test
    void noHintOffersStandardInputAndTheLimitNamesTheCommandLine() {
        SbomHints hints = ToolSbomHints.HINTS;

        assertThat(List.of(hints.several(), hints.none(), hints.tooLarge("256 MiB"), hints.notRead()))
                .allSatisfy(hint -> assertThat(hint).doesNotContain("standard input").doesNotContain(" - "));
        assertThat(hints.tooLarge("256 MiB")).isEqualTo("An MCP tool reads at most 256 MiB of an SBOM. witnyx check "
                + "reads a larger one from its path on the command line.");
    }
}
