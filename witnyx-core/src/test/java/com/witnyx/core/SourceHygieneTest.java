package com.witnyx.core;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** Invisible characters in source change how code reads without being seen ("Trojan Source"); write them as escapes. */
class SourceHygieneTest {

    private static final List<Path> ROOTS = List.of(Path.of("src"), Path.of("../witnyx-cli/src"));

    @Test
    void javaSourcesContainNoInvisibleCharacters() throws IOException {
        List<String> problems = new ArrayList<>();
        for (Path root : ROOTS) {
            assertThat(root).as("a folder this test reads").isDirectory();
            try (Stream<Path> files = Files.walk(root)) {
                for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
                    List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
                    for (int i = 0; i < lines.size(); i++) {
                        String line = lines.get(i);
                        for (int j = 0; j < line.length(); j++) {
                            if (isInvisible(line.charAt(j))) {
                                problems.add(file + ":" + (i + 1) + ": U+" + String.format("%04X", (int) line.charAt(j)));
                            }
                        }
                    }
                }
            }
        }
        assertThat(Path.of("src")).isDirectory();
        assertThat(problems).as("write these characters as \\uXXXX escapes").isEmpty();
    }

    @Test
    void recognisesInvisibleCharacters() {
        assertThat(isInvisible('\u202e')).isTrue();
        assertThat(isInvisible('\u00a0')).isTrue();
        assertThat(isInvisible('\ufeff')).isTrue();
        assertThat(isInvisible('\u3000')).isTrue();
        assertThat(isInvisible('\u001b')).isTrue();
        assertThat(isInvisible('\t')).isFalse();
        assertThat(isInvisible(' ')).isFalse();
        assertThat(isInvisible('\u2192')).isFalse();
    }

    /** Control (except tab), format, line/paragraph separators, and any space other than the ASCII space. */
    static boolean isInvisible(char c) {
        int type = Character.getType(c);
        return (type == Character.CONTROL && c != '\t')
                || type == Character.FORMAT
                || type == Character.LINE_SEPARATOR
                || type == Character.PARAGRAPH_SEPARATOR
                || (type == Character.SPACE_SEPARATOR && c != ' ');
    }
}
