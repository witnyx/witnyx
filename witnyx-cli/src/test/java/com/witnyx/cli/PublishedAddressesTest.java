package com.witnyx.cli;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every address the product publishes, prints or sends says witnyx.dev (plan K2, ruling R9). The guard reads
 * the main code and resources of both modules, the docs site's sources, the upload contract, AGENTS.md, README.md
 * and the agent skill. Mail is on witnyx.dev too (spec D7); an address after an "@" does not count, so a test may
 * name one. Specs and tests are not read: the specs keep the address they were written with, and some tests use an
 * old address on purpose, as something to refuse. The rule is tested on strings first.
 */
class PublishedAddressesTest {

    /** Surefire runs the CLI tests in witnyx-cli, so the repository root is "..", as in DocsSite. */
    private static final Path ROOT = Path.of("..");

    /** The files and folders the guard reads. */
    private static final List<Path> SCANNED = List.of(
            ROOT.resolve(Path.of("witnyx-core", "src", "main")),
            ROOT.resolve(Path.of("witnyx-cli", "src", "main")),
            ROOT.resolve(Path.of("docs", "site", "src")),
            ROOT.resolve(Path.of("docs", "upload-contract-v1.md")),
            ROOT.resolve("AGENTS.md"),
            ROOT.resolve("README.md"),
            ROOT.resolve("skills"));

    /**
     * A witnyx.com host, with its scheme when it has one: the host itself or any name under it. Not right after
     * an "@", a letter, a digit, a dot or a hyphen, so the email address and longer names do not count.
     */
    private static final Pattern OLD_ADDRESS = Pattern.compile(
            "(?i)(?<![\\w@.-])(?:https?://)?(?:[a-z0-9-]+\\.)*witnyx\\.com\\b");

    /** An old address the guard allows: the file, from the repository root, the address as found, and why. */
    record Allowed(String file, String address, String reason) {

        String found() {
            return file + ": " + address;
        }
    }

    /** The old addresses that may stay, each once. None: the upload contract starts as a fresh version 1. */
    private static final List<Allowed> ALLOWED = List.of();

    /** Each old address in the text, in order. */
    static List<String> oldAddresses(String text) {
        List<String> found = new ArrayList<>();
        Matcher matcher = OLD_ADDRESS.matcher(text);
        while (matcher.find()) {
            found.add(matcher.group());
        }
        return found;
    }

    /** Each old address in the scanned files, as "file: address", the file from the repository root. */
    static List<String> oldAddressesInTheRepository() throws IOException {
        List<String> found = new ArrayList<>();
        for (Path scanned : SCANNED) {
            assertThat(scanned).as("a file or folder the guard reads").exists();
            List<Path> files;
            try (Stream<Path> walk = Files.walk(scanned)) {
                files = walk.filter(Files::isRegularFile).sorted().toList();
            }
            for (Path file : files) {
                // Latin-1 decodes any bytes, and the ASCII pattern reads the same in it as in UTF-8 (as DocsUrlsTest).
                String text = new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1);
                oldAddresses(text).forEach(address -> found.add(DocsCommandsTest.fromRoot(file) + ": " + address));
            }
        }
        return found;
    }

    @Test
    void theRuleFindsEveryOldAddressWithItsScheme() {
        assertThat(oldAddresses("""
                "schema" : "https://witnyx.com/schemas/report/v1.json",
                User-Agent: witnyx/<version> (+https://witnyx.com)
                POST https://app.witnyx.com/api/v1/deploys, through CONNECT app.witnyx.com:443
                See HTTP://Witnyx.COM.
                """)).containsExactly("https://witnyx.com", "https://witnyx.com",
                "https://app.witnyx.com", "app.witnyx.com", "HTTP://Witnyx.COM");
    }

    @Test
    void theRuleLeavesOutTheEmailAddressTheNewAddressesAndLongerNames() {
        assertThat(oldAddresses("""
                Write to someone@witnyx.com or to security@app.witnyx.com.
                https://witnyx.dev/schemas/report/v1.json, app.witnyx.dev and docs.witnyx.dev
                package com.witnyx.cli; witnyx.community; my-witnyx.com; notwitnyx.com
                """)).isEmpty();
    }

    @Test
    void thePublishedFilesSayWitnyxDevApartFromTheAllowedOldAddresses() throws IOException {
        assertThat(oldAddressesInTheRepository())
                .as("witnyx.com addresses; every public address is on witnyx.dev")
                .containsExactlyInAnyOrderElementsOf(ALLOWED.stream().map(Allowed::found).toList());
    }
}
