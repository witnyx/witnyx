package com.witnyx.core.testing;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Golden-file assertions for writer output (Plan 3A ruling 20). The expected text is a class-path resource that
 * lives under {@code src/test/resources}; Windows line endings in it are read as plain newlines. Run the tests
 * with {@code -Dwitnyx.golden.update=true} to rewrite the files from the actual output. Each rewritten test
 * then fails with "golden file updated; review the diff", so an update is never silent.
 */
public final class Golden {

    public static final String UPDATE_PROPERTY = "witnyx.golden.update";

    private Golden() {
    }

    /** @param goldenResource the path below {@code src/test/resources}, e.g. {@code "golden/text/failing.txt"} */
    public static void assertMatches(String actual, String goldenResource) {
        if (Boolean.getBoolean(UPDATE_PROPERTY)) {
            // Maven runs each module's tests from the module folder, so this is that module's src/test/resources.
            Path file = Path.of("src", "test", "resources").resolve(goldenResource);
            try {
                Files.createDirectories(file.getParent());
                Files.writeString(file, actual, StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            throw new AssertionError("golden file updated; review the diff: " + file);
        }
        String expected;
        try (InputStream in = Golden.class.getResourceAsStream("/" + goldenResource)) {
            if (in == null) {
                throw new AssertionError("golden file missing: src/test/resources/" + goldenResource
                        + "; run the test with -D" + UPDATE_PROPERTY + "=true to create it");
            }
            expected = new String(in.readAllBytes(), StandardCharsets.UTF_8).replace("\r\n", "\n");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        assertThat(actual).as("golden file %s", goldenResource).isEqualTo(expected);
    }
}
