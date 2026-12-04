package com.witnyx.cli;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.witnyx.cli.upload.Gap;
import com.witnyx.cli.upload.GapReason;
import com.witnyx.cli.upload.GapStore;
import com.witnyx.cli.upload.ServerAddress;
import com.witnyx.cli.upload.Sleeper;
import com.witnyx.cli.upload.UploadInputs;
import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.testing.MutableClock;
import com.witnyx.core.testing.SchemaAssert;
import com.witnyx.core.testing.StubHttpServer;
import com.witnyx.core.testing.TestResources;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import picocli.CommandLine;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.random.RandomGenerator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * {@code witnyx upload} end to end, through {@link Main#commandLine(Environment)} (Plan U, Task 5). The service is
 * a loopback {@link StubHttpServer}, every file is in the test's folder, the clock is the test's, waits are recorded
 * and never slept, and every run checks that the key appears nowhere but in the {@code Authorization} header.
 */
class UploadCommandTest {

    private static final String KEY = "wxk_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde";
    private static final String OTHER_KEY = "wxk_ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210_-edcba";
    private static final String THIRD_KEY = "wxk_thirdKeyOfAnotherService0123456789-_abcdef";
    private static final List<String> KEYS = List.of(KEY, OTHER_KEY, THIRD_KEY);

    private static final String DEPLOY = "0b6f5c2e-6f7d-4d21-9a3c-1f2e3d4c5b6a";
    private static final String SERVICE = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
    private static final String OTHER_SERVICE = "16fd2706-8baf-433b-82eb-8c7fada847da";
    private static final String EVIDENCE_HASH = "a1".repeat(32);
    private static final String COMMIT = "4f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39";
    private static final Instant START = Instant.parse("2026-11-18T10:00:00Z");
    private static final String DEPLOYS = "/api/v1/deploys";
    private static final String ISSUES_HINT = "please report this at https://github.com/witnyx/witnyx/issues";
    private static final String PROXY_HINT =
            "The service or a proxy in front of it failed; the service may have recorded the upload anyway.";
    private static final String NOT_REMEMBERED = "This failure is not remembered: it was found before the key, --env "
            + "and --event it would be filed under were all accepted.";
    private static final String UNREADABLE = "The service recorded the upload, but its answer could not be read.";
    private static final String FOLDER_NEW = " The folder did not exist before this run, so this runner may start "
            + "empty each time: keep the folder between runs, for example with your CI's cache, or this failure is "
            + "lost.";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @TempDir
    Path dir;

    private StubHttpServer server;
    private final MutableClock time = new MutableClock(START);
    private final List<Duration> waits = new ArrayList<>();
    private Clock clock = time;
    private Sleeper sleeper = this::sleep;
    private RandomGenerator random = new SplittableRandom(11);

    @BeforeEach
    void setUp() throws IOException {
        server = StubHttpServer.start();
        TestResources.copyTo("/sboms/cyclonedx-1.6-minimal.json", dir, "bom.json");
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    // ---- How the tests run the command ----

    /** The test's sleeper: it records the wait and moves the clock by it, so nothing sleeps. */
    private void sleep(Duration wait) {
        waits.add(wait);
        time.advance(wait);
    }

    private Path sbom() {
        return dir.resolve("bom.json");
    }

    private Path cache() {
        return dir.resolve("cache");
    }

    private Path uploads() {
        return cache().resolve("uploads");
    }

    private String host() {
        return "127.0.0.1:" + server.baseUri().getPort();
    }

    /** {@code upload}, the test's cache folder, the stub as the service, then {@code more}. */
    private String[] upload(String... more) {
        List<String> args = new ArrayList<>(List.of("upload", "--cache-dir", cache().toString(),
                "--api-url", server.baseUri().toString()));
        args.addAll(List.of(more));
        return args.toArray(String[]::new);
    }

    /** {@link #upload} with the test's SBOM and {@code --env production}, then {@code more}. */
    private String[] standard(String... more) {
        List<String> args = new ArrayList<>(List.of("--sbom", sbom().toString(), "--env", "production"));
        args.addAll(List.of(more));
        return upload(args.toArray(String[]::new));
    }

    /** The variables of a run with {@link #KEY}, plus {@code pairs} (name, value, name, value...). */
    private static Map<String, String> keyed(String... pairs) {
        return with(KEY, pairs);
    }

    private static Map<String, String> with(String key, String... pairs) {
        Map<String, String> variables = new HashMap<>();
        variables.put(UploadInputs.KEY_VARIABLE, key);
        for (int i = 0; i < pairs.length; i += 2) {
            variables.put(pairs[i], pairs[i + 1]);
        }
        return variables;
    }

    /** Runs {@code args} with {@link #KEY}. */
    private CliHarness.Run run(String... args) throws IOException {
        return run(keyed(), args);
    }

    /**
     * Runs {@code args} through {@link Main#commandLine(Environment)}, with the test's clock, sleeper and random
     * source in the upload command, then checks that no key leaked.
     */
    private CliHarness.Run run(Map<String, String> variables, String... args) throws IOException {
        CommandLine cmd = Main.commandLine(CliHarness.env(variables));
        UploadCommand command = cmd.getSubcommands().get("upload").getCommand();
        command.clock = clock;
        command.sleeper = sleeper;
        command.random = random;
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        PrintWriter outWriter = new PrintWriter(out);
        PrintWriter errWriter = new PrintWriter(err);
        cmd.setOut(outWriter);
        cmd.setErr(errWriter);
        int exitCode = cmd.execute(args);
        outWriter.flush();
        errWriter.flush();
        CliHarness.Run run = new CliHarness.Run(exitCode, out.toString(), err.toString());
        // A file channel refuses to read on an interrupted thread; the flag is the test's to check afterwards.
        boolean interrupted = Thread.interrupted();
        try {
            assertNoKeyLeaked(run);
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
        return run;
    }

    /**
     * The key appears nowhere but in the {@code Authorization} header of a request: not on standard output or
     * standard error, not in the name or the content of any file below the test's folder (the cache among them), and
     * in no other header and no part of any request (Global Constraints).
     */
    private void assertNoKeyLeaked(CliHarness.Run run) throws IOException {
        List<Path> files;
        try (Stream<Path> walk = Files.walk(dir)) {
            files = walk.toList();
        }
        for (String key : KEYS) {
            assertThat(run.out()).doesNotContain(key);
            assertThat(run.err()).doesNotContain(key);
            for (Path file : files) {
                assertThat(file.toString()).doesNotContain(key);
                if (Files.isRegularFile(file) && Files.isReadable(file)) {
                    assertThat(new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1))
                            .as(file.toString()).doesNotContain(key);
                }
            }
            for (StubHttpServer.Recorded request : server.requests()) {
                assertThat(request.body()).doesNotContain(key);
                request.headers().forEach((name, values) -> {
                    if (name.equalsIgnoreCase("Authorization")) {
                        assertThat(values).hasSize(1);
                        assertThat(KEYS.stream().map(k -> "Bearer " + k)).contains(values.getFirst());
                    } else {
                        assertThat(values.toString()).doesNotContain(key);
                    }
                });
            }
        }
    }

    // ---- The service's answers and what was sent ----

    private String sbomSha256() throws IOException {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(sbom())));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A 201 answer of the contract, for the test's SBOM, from {@code service}. */
    private String receipt(String service, int gapsRecorded) throws IOException {
        return """
                {
                  "uploadVersion": 1,
                  "deploy": "%s",
                  "service": "%s",
                  "receivedAt": "2026-11-18T10:00:01.234Z",
                  "evidence": {"seq": 42, "hash": "%s"},
                  "sbom": {"sha256": "%s", "format": "cyclonedx", "components": 2, "componentsWithPurl": 2},
                  "report": null,
                  "gapsRecorded": %d
                }""".formatted(DEPLOY, service, EVIDENCE_HASH, sbomSha256(), gapsRecorded);
    }

    private static String error(String code, String message, String field) {
        return "{\"error\":{\"code\":\"" + code + "\",\"message\":\"" + message + "\",\"field\":"
                + (field == null ? "null" : "\"" + field + "\"") + "}}";
    }

    /** Queues one answer of the service. The answers come in order; the last one repeats. */
    private void answer(int status, String body) {
        server.on("POST", DEPLOYS, status, body);
    }

    private void recordedAnswer() throws IOException {
        answer(201, receipt(SERVICE, 0));
    }

    private void unavailable() {
        answer(503, error("unavailable", "down", null));
    }

    /** The parts of a recorded multipart request, by name, as text. */
    private static Map<String, String> parts(StubHttpServer.Recorded request) {
        String type = request.headers().get("Content-type").getFirst();
        String boundary = type.substring(type.indexOf("boundary=") + "boundary=".length());
        Map<String, String> parts = new LinkedHashMap<>();
        String[] pieces = request.body().split(Pattern.quote("--" + boundary));
        for (int i = 1; i < pieces.length && !pieces[i].startsWith("--"); i++) {
            int split = pieces[i].indexOf("\r\n\r\n");
            Matcher name = Pattern.compile("name=\"([a-z]+)\"").matcher(pieces[i].substring(0, split));
            assertThat(name.find()).isTrue();
            parts.put(name.group(1), pieces[i].substring(split + 4, pieces[i].length() - 2));
        }
        return parts;
    }

    private static JsonNode metadata(StubHttpServer.Recorded request) throws IOException {
        return MAPPER.readTree(parts(request).get("metadata"));
    }

    private JsonNode lastMetadata() throws IOException {
        return metadata(server.requests().getLast());
    }

    // ---- The gap store, as the next run reads it ----

    private GapStore store(String key) {
        return new GapStore(cache(), key, time, wait -> { }, new SplittableRandom(3));
    }

    /** The gaps waiting for {@code key}, read through the store as the next upload reads them. */
    private List<Gap> pending(String key) throws IOException {
        try (GapStore.Session session = store(key).open(Duration.ZERO).orElseThrow()) {
            return session.pending();
        }
    }

    private List<Path> files(String kind) throws IOException {
        if (!Files.isDirectory(uploads())) {
            return List.of();
        }
        Pattern name = Pattern.compile("gaps-" + GapStore.id(KEY) + "\\." + kind + "-.*\\.json");
        try (Stream<Path> list = Files.list(uploads())) {
            return list.filter(file -> name.matcher(file.getFileName().toString()).matches()).sorted().toList();
        }
    }

    private static Gap gap(Instant failedAt, GapReason reason) {
        return new Gap(failedAt, "production", "deploy", null, reason);
    }

    // ---- Agent mode ----

    /**
     * The only document on standard output, ASCII only and valid against upload-v1.json; every line on standard error
     * starts with the agent prefix.
     */
    private static JsonNode document(CliHarness.Run run) throws IOException {
        JsonNode document;
        try (JsonParser parser = MAPPER.createParser(run.out())) {
            document = MAPPER.readTree(parser);
            assertThat(document).as("one JSON document on standard output").isNotNull();
            assertThat(parser.nextToken()).as("nothing after the document").isNull();
        }
        SchemaAssert.assertValid(Schemas.resource("upload"), run.out());
        assertThat(run.out().chars()).allMatch(c -> c < 0x80);
        assertThat(run.err().lines()).allMatch(line -> line.startsWith(ErrorOutput.PREFIX));
        return document;
    }

    /** A not_uploaded document with this failure, exit code 0, and the run's memory sentence as its last note. */
    private static JsonNode notUploaded(CliHarness.Run run, String reason, String code, boolean remembered)
            throws IOException {
        JsonNode document = document(run);
        assertThat(run.exitCode()).isZero();
        assertThat(document.path("status").asText()).isEqualTo("not_uploaded");
        assertThat(document.path("exitCode").asInt()).isZero();
        assertThat(document.path("failure").path("reason").asText()).isEqualTo(reason);
        assertThat(document.path("failure").path("code").asText()).isEqualTo(code);
        assertThat(document.path("failureRemembered").asBoolean()).isEqualTo(remembered);
        List<String> err = run.err().lines().toList();
        assertThat(err.getLast()).isEqualTo("witnyx: warning " + code + ": "
                + document.path("failure").path("message").asText());
        assertThat(err.get(err.size() - 2)).isEqualTo("witnyx: note: "
                + document.path("notes").get(document.path("notes").size() - 1).asText());
        return document;
    }

    // ---- A person, recorded ----

    @Test
    void aPersonSeesOneLineWithTheDeployAndItsEvidenceEntry() throws IOException {
        recordedAnswer();

        CliHarness.Run run = run(standard());

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).isEqualTo("Uploaded " + sbom() + " (3 components) to " + host() + ": deploy " + DEPLOY
                + ", evidence entry 42." + System.lineSeparator());
        assertThat(run.err()).isEmpty();
    }

    @Test
    void theRequestIsOnePostWithTheKeyTheMetadataAndTheSbom() throws IOException {
        recordedAnswer();

        run(standard());

        assertThat(server.requests()).hasSize(1);
        StubHttpServer.Recorded request = server.requests().getFirst();
        assertThat(request.method()).isEqualTo("POST");
        assertThat(request.path()).isEqualTo(DEPLOYS);
        assertThat(request.headers().get("Authorization")).containsExactly("Bearer " + KEY);
        assertThat(request.headers().get("User-agent"))
                .containsExactly("witnyx/" + WitnyxVersion.get() + " (+https://witnyx.dev)");
        Map<String, String> parts = parts(request);
        assertThat(parts.keySet()).containsExactly("metadata", "sbom");
        assertThat(parts.get("metadata")).isEqualTo("{\"uploadVersion\":1,\"environment\":\"production\","
                + "\"event\":\"deploy\",\"reportedAt\":\"2026-11-18T10:00:00.000Z\",\"client\":{\"name\":"
                + "\"witnyx\",\"version\":\"" + WitnyxVersion.get() + "\"}}");
        assertThat(parts.get("sbom")).isEqualTo(Files.readString(sbom()));
        assertThat(request.body()).doesNotContain(dir.toString());
    }

    @Test
    void theLineNamesTheCommitAndWhereItCameFrom() throws IOException {
        recordedAnswer();

        CliHarness.Run fromVariable = run(keyed("GITHUB_SHA", COMMIT.toUpperCase()), standard());
        CliHarness.Run fromOption = run(keyed("GITHUB_SHA", COMMIT), standard("--commit", " abc1234 ",
                "--event", "release"));

        assertThat(fromVariable.out()).isEqualTo("Uploaded " + sbom() + " (3 components) to " + host() + ": deploy "
                + DEPLOY + ", evidence entry 42, commit " + COMMIT + " (from GITHUB_SHA)." + System.lineSeparator());
        assertThat(metadata(server.requests().get(0)).path("commit").asText()).isEqualTo(COMMIT);
        assertThat(fromOption.out()).contains(", commit abc1234 (from --commit).");
        assertThat(metadata(server.requests().get(1)).path("commit").asText()).isEqualTo("abc1234");
        assertThat(metadata(server.requests().get(1)).path("event").asText()).isEqualTo("release");
    }

    @Test
    void gapsThatWereSentAreCountedOnASecondLine() throws IOException {
        recordedAnswer();
        store(KEY).remember(gap(START.minusSeconds(60), GapReason.NETWORK));

        CliHarness.Run one = run(standard());
        store(KEY).remember(gap(START.minusSeconds(50), GapReason.TIMEOUT));
        store(KEY).remember(gap(START.minusSeconds(40), GapReason.REJECTED));
        CliHarness.Run two = run(standard());
        CliHarness.Run none = run(standard());

        assertThat(one.out().lines().toList()).last().isEqualTo("Reported 1 earlier upload that failed.");
        assertThat(two.out().lines().toList()).last().isEqualTo("Reported 2 earlier uploads that failed.");
        assertThat(none.out().lines()).hasSize(1);
    }

    @Test
    void anAnswerThatCannotBeReadStillCountsAsRecorded() throws IOException {
        answer(201, "this is not the contract's receipt");

        CliHarness.Run run = run(standard("--require-upload"));

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).isEqualTo("Uploaded " + sbom() + " (3 components) to " + host()
                + "; the service's answer could not be read." + System.lineSeparator());
        assertThat(run.err().lines().toList()).containsExactly("note: " + UNREADABLE);
    }

    @Test
    void theGapsSentWithAnAnswerThatCannotBeReadAreRemovedAllTheSame() throws IOException {
        store(KEY).remember(gap(START.minusSeconds(10), GapReason.NETWORK));
        answer(201, "{}");

        CliHarness.Run unreadable = run(standard());
        CliHarness.Run next = run(standard());

        assertThat(metadata(server.requests().get(0)).path("gaps")).hasSize(1);
        assertThat(unreadable.out().lines().toList()).last().isEqualTo("Reported 1 earlier upload that failed.");
        assertThat(pending(KEY)).isEmpty();
        assertThat(metadata(server.requests().get(1)).has("gaps")).isFalse();
        assertThat(next.out().lines()).hasSize(1);
    }

    @Test
    void notesGoToStandardErrorBeforeTheOutcome() throws IOException {
        String other = "cd".repeat(32);
        answer(201, receipt(SERVICE, 3).replace(sbomSha256(), other));

        CliHarness.Run run = run(keyed("GITHUB_SHA", "not-a-commit", "CI_COMMIT_SHA", COMMIT), standard());

        assertThat(run.err().lines().toList()).containsExactly(
                "note: GITHUB_SHA is set but is not a commit (7 to 64 hexadecimal characters), so it was not used.",
                "note: The service recorded the SBOM with SHA-256 " + other + ", but the file sent has "
                        + sbomSha256() + ".",
                "note: The service says it recorded 3 earlier failures; this upload reported 0.");
        assertThat(run.out()).contains(", commit " + COMMIT + " (from CI_COMMIT_SHA).");
        assertThat(run.exitCode()).isZero();
    }

    // ---- A person, not recorded ----

    @Test
    void aFailureIsAWarningWithItsHintAndTheMemorySentenceAndExitsZero() throws IOException {
        unavailable();

        CliHarness.Run run = run(standard());

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).isEmpty();
        assertThat(run.err().lines().toList()).containsExactly(
                "warning WX-UPLOAD: The upload was not recorded: " + host() + " answered HTTP 503 (unavailable: down).",
                "hint: " + PROXY_HINT,
                "note: The deploy is not blocked. The failure is remembered in " + uploads() + " and reported with "
                        + "the next upload from this machine that succeeds, if the folder is kept." + FOLDER_NEW
                        + " Pass --require-upload to fail the build instead.");
        assertThat(files("new")).hasSize(1);
    }

    @Test
    void aFolderThatExistedBeforeTheRunGetsNoWarningAboutStartingEmpty() throws IOException {
        Files.createDirectories(uploads());
        unavailable();

        CliHarness.Run run = run(standard());

        assertThat(run.err().lines().toList()).last().isEqualTo("note: The deploy is not blocked. The failure is "
                + "remembered in " + uploads() + " and reported with the next upload from this machine that "
                + "succeeds, if the folder is kept. Pass --require-upload to fail the build instead.");
    }

    @Test
    void requireUploadMakesTheFailureAnErrorAndExitsTwo() throws IOException {
        Files.createDirectories(uploads());
        unavailable();

        CliHarness.Run run = run(standard("--require-upload"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.out()).isEmpty();
        assertThat(run.err().lines().toList()).containsExactly(
                "error WX-UPLOAD: The upload was not recorded: " + host() + " answered HTTP 503 (unavailable: down).",
                "hint: " + PROXY_HINT,
                "note: The failure is remembered in " + uploads() + " and reported with the next upload from this "
                        + "machine that succeeds, if the folder is kept.");
    }

    @Test
    void aFailureThatCannotBeRememberedSaysWhy() throws IOException {
        Files.createDirectories(cache());
        Files.writeString(uploads(), "a file where the folder should be");
        unavailable();

        CliHarness.Run run = run(standard());

        assertThat(run.exitCode()).isZero();
        assertThat(run.err().lines().toList()).containsExactly(
                "note: The remembered failures could not be read, so this upload reports none of them: " + uploads()
                        + " is not a folder.",
                "warning WX-UPLOAD: The upload was not recorded: " + host() + " answered HTTP 503 (unavailable: down).",
                "hint: " + PROXY_HINT,
                "note: The deploy is not blocked. The failure could not be remembered: " + uploads()
                        + " is not a folder. Pass --require-upload to fail the build instead.");
        assertThat(server.requests()).hasSize(1);
    }

    @Test
    void withoutAKeyNothingIsReadOrSentOrRemembered() throws IOException {
        CliHarness.Run run = run(Map.of(), upload("--sbom", dir.resolve("missing.json").toString(), "--env", "x"));

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).isEmpty();
        assertThat(run.err().lines().toList()).containsExactly(
                "warning WX-CONFIG: The upload was not recorded: WITNYX_API_KEY is not set",
                "hint: Set WITNYX_API_KEY to your Witnyx key. Nothing is sent without one.",
                "note: The deploy is not blocked. " + NOT_REMEMBERED + " Pass --require-upload to fail the build "
                        + "instead.");
        assertThat(server.requests()).isEmpty();
        assertThat(cache()).doesNotExist();
    }

    @Test
    void aBadEnvironmentIsNotRememberedEither() throws IOException {
        CliHarness.Run run = run(upload("--sbom", sbom().toString(), "--env", "Production", "--require-upload"));

        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(run.err().lines().toList()).containsExactly(
                "error WX-CONFIG: The upload was not recorded: --env \"Production\" is not an environment name",
                "hint: Use lower-case letters, digits and hyphens, starting with a letter or a digit, up to 32 "
                        + "characters, for example production.",
                "note: " + NOT_REMEMBERED);
        assertThat(server.requests()).isEmpty();
        assertThat(cache()).doesNotExist();
    }

    // ---- GitHub Actions ----

    @Test
    void onGitHubActionsAFailureAlsoPrintsOneFixedWarningCommand() throws IOException {
        unavailable();

        CliHarness.Run run = run(keyed("GITHUB_ACTIONS", "true"), standard());

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).isEqualTo("::warning title=Witnyx upload::The upload was not recorded "
                + "(http_status). The deploy went ahead; see this step's log." + System.lineSeparator());
        assertThat(run.err()).startsWith("warning WX-UPLOAD: ");
    }

    @Test
    void theWarningCommandIsNotForAnAgentNorForARecordedOrBlockingRunNorOutsideGitHubActions() throws IOException {
        recordedAnswer();
        unavailable();
        Map<String, String> github = keyed("GITHUB_ACTIONS", "true");

        CliHarness.Run recorded = run(github, standard());
        CliHarness.Run agent = run(github, standard("--agent"));
        CliHarness.Run blocking = run(github, standard("--require-upload"));
        CliHarness.Run elsewhere = run(keyed("GITHUB_ACTIONS", "false"), standard());

        assertThat(document(agent).path("status").asText()).isEqualTo("not_uploaded");
        assertThat(agent.out()).doesNotContain("::warning");
        assertThat(blocking.out()).isEmpty();
        assertThat(elsewhere.out()).isEmpty();
        assertThat(recorded.out()).startsWith("Uploaded ").doesNotContain("::warning");
    }

    // ---- Agent mode ----

    @Test
    void anAgentGetsTheUploadDocumentAndTwoLinesOnStandardError() throws IOException {
        answer(201, receipt(SERVICE, 0));

        CliHarness.Run run = run(keyed("GITHUB_SHA", COMMIT), standard("--agent"));
        JsonNode document = document(run);

        assertThat(run.exitCode()).isZero();
        assertThat(run.err().lines().toList()).containsExactly(
                "witnyx: uploading " + sbom() + " (3 components) to " + host(),
                "witnyx: done: uploaded, exit code 0");
        assertThat(document.path("status").asText()).isEqualTo("uploaded");
        assertThat(document.path("exitCode").asInt()).isZero();
        assertThat(document.path("endpoint").asText()).isEqualTo(server.baseUri() + DEPLOYS);
        assertThat(document.path("environment").asText()).isEqualTo("production");
        assertThat(document.path("event").asText()).isEqualTo("deploy");
        assertThat(document.path("commit").asText()).isEqualTo(COMMIT);
        assertThat(document.path("commitSource").asText()).isEqualTo("GITHUB_SHA");
        assertThat(document.path("sbom").path("path").asText()).isEqualTo(sbom().toString());
        assertThat(document.path("sbom").path("sha256").asText()).isEqualTo(sbomSha256());
        assertThat(document.path("sbom").path("format").asText()).isEqualTo("cyclonedx");
        assertThat(document.path("sbom").path("componentCount").asInt()).isEqualTo(3);
        assertThat(document.path("receipt").path("deploy").asText()).isEqualTo(DEPLOY);
        assertThat(document.path("receipt").path("service").asText()).isEqualTo(SERVICE);
        assertThat(document.path("receipt").path("evidenceSeq").asLong()).isEqualTo(42);
        assertThat(document.path("receipt").path("evidenceHash").asText()).isEqualTo(EVIDENCE_HASH);
        assertThat(document.path("receipt").path("receivedAt").asText()).isEqualTo("2026-11-18T10:00:01.234Z");
        assertThat(document.path("gapsSent").asInt()).isZero();
        assertThat(document.path("gapsPending").asInt()).isZero();
        assertThat(document.has("failure")).isFalse();
        assertThat(document.has("failureRemembered")).isFalse();
        assertThat(document.path("notes")).isEmpty();
    }

    @Test
    void anAgentIsDetectedFromTheEnvironmentToo() throws IOException {
        recordedAnswer();

        CliHarness.Run run = run(keyed("CLAUDECODE", "1"), standard());

        assertThat(document(run).path("status").asText()).isEqualTo("uploaded");
    }

    @Test
    void anAgentsUploadWithAnUnreadableAnswerHasNoReceipt() throws IOException {
        answer(201, "{}");

        CliHarness.Run run = run(standard("--agent", "--require-upload"));
        JsonNode document = document(run);

        assertThat(run.exitCode()).isZero();
        assertThat(document.path("status").asText()).isEqualTo("uploaded");
        assertThat(document.has("receipt")).isFalse();
        assertThat(document.path("notes")).hasSize(1);
        assertThat(document.path("notes").get(0).asText()).isEqualTo(UNREADABLE);
        assertThat(run.err().lines().toList()).containsExactly(
                "witnyx: uploading " + sbom() + " (3 components) to " + host(),
                "witnyx: note: " + UNREADABLE,
                "witnyx: done: uploaded, exit code 0");
    }

    @Test
    void anAgentWithoutAKey() throws IOException {
        CliHarness.Run run = run(Map.of(), standard("--agent"));

        JsonNode document = notUploaded(run, "no_key", "WX-CONFIG", false);
        assertThat(document.path("failure").path("message").asText()).isEqualTo("WITNYX_API_KEY is not set");
        assertThat(document.path("failure").path("retryable").asBoolean()).isFalse();
        assertThat(document.path("endpoint").asText()).isEqualTo(server.baseUri() + DEPLOYS);
        assertThat(document.has("environment")).isFalse();
        assertThat(document.has("sbom")).isFalse();
        assertThat(document.has("gapsPending")).isFalse();
        assertThat(document.path("notes")).hasSize(1);
        assertThat(document.path("notes").get(0).asText()).isEqualTo(NOT_REMEMBERED);
        assertThat(run.err().lines()).hasSize(2);
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void anAgentWithABadEvent() throws IOException {
        CliHarness.Run run = run(standard("--agent", "--event", "Deploy"));

        JsonNode document = notUploaded(run, "bad_input", "WX-CONFIG", false);
        assertThat(document.path("failure").path("message").asText())
                .isEqualTo("--event \"Deploy\" is not deploy or release");
        assertThat(document.has("environment")).isFalse();
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void anAgentWithAMissingSbom() throws IOException {
        Path missing = dir.resolve("missing.json");

        CliHarness.Run run = run(upload("--sbom", missing.toString(), "--env", "production", "--agent"));

        JsonNode document = notUploaded(run, "sbom", "WX-SBOM-NOT-FOUND", true);
        assertThat(document.path("failure").path("message").asText()).isEqualTo("SBOM file not found: " + missing);
        assertThat(document.path("environment").asText()).isEqualTo("production");
        assertThat(document.has("sbom")).isFalse();
        assertThat(document.path("gapsSent").asInt()).isZero();
        assertThat(document.path("gapsPending").asInt()).isEqualTo(1);
        assertThat(server.requests()).isEmpty();
        assertThat(pending(KEY)).extracting(Gap::reason).containsExactly(GapReason.OTHER);
    }

    @Test
    void anAgentWithoutTheSbomOption() throws IOException {
        CliHarness.Run run = run(upload("--env", "production", "--agent"));

        JsonNode document = notUploaded(run, "sbom", "WX-CONFIG", true);
        assertThat(document.path("failure").path("message").asText()).isEqualTo("--sbom is required");
    }

    @Test
    void anAgentWhoseServiceCannotBeReached() throws IOException {
        int closed;
        try (ServerSocket socket = new ServerSocket(0)) {
            closed = socket.getLocalPort();
        }

        CliHarness.Run run = run(keyed(), "upload", "--cache-dir", cache().toString(), "--api-url",
                "http://127.0.0.1:" + closed, "--sbom", sbom().toString(), "--env", "production", "--agent");

        JsonNode document = notUploaded(run, "network", "WX-UPLOAD", true);
        assertThat(document.path("failure").path("message").asText())
                .isEqualTo("Could not connect to 127.0.0.1:" + closed + ".");
        assertThat(document.path("failure").path("retryable").asBoolean()).isTrue();
        assertThat(document.path("failure").has("httpStatus")).isFalse();
        assertThat(document.path("endpoint").asText()).isEqualTo("http://127.0.0.1:" + closed + DEPLOYS);
        assertThat(waits).containsExactly(Duration.ofSeconds(1), Duration.ofSeconds(2));
        assertThat(run.err().lines().toList()).first()
                .isEqualTo("witnyx: uploading " + sbom() + " (3 components) to 127.0.0.1:" + closed);
    }

    @Test
    void anAgentWhoseTimeRunsOutBeforeTheRequestSentNoGaps() throws IOException {
        store(KEY).remember(gap(START.minusSeconds(10), GapReason.NETWORK));
        // Each reading of this clock moves it 61 seconds, so the 120-second budget is gone before the request.
        clock = new Clock() {
            private Instant now = START;

            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }

            @Override
            public synchronized Instant instant() {
                now = now.plusSeconds(61);
                return now;
            }
        };

        CliHarness.Run run = run(standard("--agent"));

        JsonNode document = notUploaded(run, "timeout", "WX-UPLOAD", true);
        assertThat(document.path("failure").path("message").asText())
                .isEqualTo("Timed out before anything was sent to " + host() + ": time budget of 120 s exceeded.");
        assertThat(document.path("gapsSent").asInt()).isZero();
        assertThat(document.path("gapsPending").asInt()).isEqualTo(2);
        assertThat(server.requests()).isEmpty();
        assertThat(pending(KEY)).extracting(Gap::reason).containsExactly(GapReason.NETWORK, GapReason.TIMEOUT);
    }

    @Test
    void anAgentOverTheHourlyLimit() throws IOException {
        server.on("POST", DEPLOYS, 429, error("rate_limited", "Over the hourly limit.", null),
                Map.of("Retry-After", "0"));

        CliHarness.Run run = run(standard("--agent"));

        JsonNode document = notUploaded(run, "rate_limited", "WX-UPLOAD", true);
        assertThat(document.path("failure").path("httpStatus").asInt()).isEqualTo(429);
        assertThat(document.path("failure").path("serviceCode").asText()).isEqualTo("rate_limited");
        assertThat(server.requests()).hasSize(3);
        assertThat(waits).containsExactly(Duration.ZERO, Duration.ZERO);
    }

    @Test
    void anAgentWhoseKeyIsRefused() throws IOException {
        answer(401, error("unauthorized", "The key is not valid.", null));

        CliHarness.Run run = run(standard("--agent"));

        JsonNode document = notUploaded(run, "rejected", "WX-UPLOAD", true);
        assertThat(document.path("failure").path("httpStatus").asInt()).isEqualTo(401);
        assertThat(document.path("failure").path("hint").asText()).isEqualTo("The service refused the key that "
                + "starts with wxk_AbCdEfGh: check WITNYX_API_KEY, and whether the key was revoked.");
        assertThat(server.requests()).hasSize(1);
    }

    @Test
    void anAgentWhoseServiceFails() throws IOException {
        unavailable();

        CliHarness.Run run = run(standard("--agent", "--require-upload"));

        JsonNode document = document(run);
        assertThat(run.exitCode()).isEqualTo(2);
        assertThat(document.path("exitCode").asInt()).isEqualTo(2);
        assertThat(document.path("failure").path("reason").asText()).isEqualTo("http_status");
        assertThat(document.path("failure").path("httpStatus").asInt()).isEqualTo(503);
        assertThat(document.path("failureRemembered").asBoolean()).isTrue();
        assertThat(document.path("gapsPending").asInt()).isEqualTo(1);
        assertThat(run.err().lines().toList()).containsExactly(
                "witnyx: uploading " + sbom() + " (3 components) to " + host(),
                "witnyx: note: The failure is remembered in " + uploads() + " and reported with the next upload "
                        + "from this machine that succeeds, if the folder is kept." + FOLDER_NEW,
                "witnyx: error WX-UPLOAD: " + host() + " answered HTTP 503 (unavailable: down).");
    }

    @Test
    void anUnexpectedExceptionIsTheFailureInternalAndIsRemembered() throws IOException {
        random = new RandomGenerator() {
            @Override
            public long nextLong() {
                throw new IllegalStateException("the random source is broken");
            }

            @Override
            public int nextInt() {
                return 0x5eed1e55;
            }
        };

        CliHarness.Run run = run(standard("--agent"));

        JsonNode document = notUploaded(run, "internal", "WX-INTERNAL", true);
        assertThat(document.path("failure").path("message").asText())
                .isEqualTo("java.lang.IllegalStateException: the random source is broken");
        assertThat(document.path("failure").path("hint").asText()).isEqualTo(ISSUES_HINT);
        assertThat(document.path("sbom").path("componentCount").asInt()).isEqualTo(3);
        assertThat(server.requests()).isEmpty();
        assertThat(pending(KEY)).extracting(Gap::reason).containsExactly(GapReason.OTHER);
    }

    /** The random source breaks with an Error only inside the remember step, after the request was answered. */
    private void errorWhileRemembering() {
        SplittableRandom inner = new SplittableRandom(5);
        random = new RandomGenerator() {
            @Override
            public long nextLong() {
                return inner.nextLong();
            }

            @Override
            public int nextInt() {
                throw new OutOfMemoryError("the file name could not be drawn");
            }
        };
    }

    @Test
    void anErrorWhileRememberingStillEndsWithTheUploadOutcomeForAPerson() throws IOException {
        unavailable();
        errorWhileRemembering();

        CliHarness.Run run = run(standard());

        assertThat(run.exitCode()).isZero();
        assertThat(run.err()).doesNotContain("null");
        assertThat(run.err().lines().toList()).anyMatch(line -> line.startsWith("warning WX-UPLOAD: "));
        assertThat(run.err().lines().toList()).anyMatch(line -> line.startsWith("note: The deploy is not blocked. "
                + "The failure could not be remembered: ") && line.endsWith(" Pass --require-upload to fail the build "
                + "instead."));
    }

    @Test
    void anErrorWhileRememberingStillGivesAnAgentTheUploadDocumentAndExitZero() throws IOException {
        unavailable();
        errorWhileRemembering();

        CliHarness.Run run = run(standard("--agent"));

        JsonNode document = document(run);
        assertThat(run.exitCode()).isZero();
        assertThat(document.path("status").asText()).isEqualTo("not_uploaded");
        assertThat(document.path("exitCode").asInt()).isZero();
        assertThat(document.path("failure").path("reason").asText()).isEqualTo("http_status");
        assertThat(document.path("failureRemembered").asBoolean()).isFalse();
        assertThat(run.out()).doesNotContain("null").doesNotContain("WX-INTERNAL");
        assertThat(run.err()).doesNotContain("null");
    }

    @Test
    void anAgentsArgumentThatCannotBeParsedGivesTheErrorDocumentAndExitsTwo() throws IOException {
        CliHarness.Run unknown = run(standard("--agent", "--bogus"));
        CliHarness.Run notANumber = run(standard("--agent", "--timeout", "soon"));

        assertThat(unknown.exitCode()).isEqualTo(2);
        JsonNode error = AgentModeTest.onlyDocument(unknown.out()).path("error");
        assertThat(error.path("code").asText()).isEqualTo("WX-CONFIG");
        assertThat(error.path("message").asText()).isEqualTo("Unknown option: '--bogus'");
        assertThat(error.path("hint").asText()).isEqualTo("Run witnyx upload --help to see the options.");
        assertThat(unknown.err().lines().toList())
                .containsExactly("witnyx: error WX-CONFIG: Unknown option: '--bogus'");
        assertThat(notANumber.exitCode()).isEqualTo(2);
        assertThat(AgentModeTest.onlyDocument(notANumber.out()).path("error").path("code").asText())
                .isEqualTo("WX-CONFIG");
        assertThat(server.requests()).isEmpty();
        assertThat(cache()).doesNotExist();
    }

    @Test
    void aTimeoutBelowOneSecondIsBadInputNotAParseError() throws IOException {
        CliHarness.Run run = run(standard("--agent", "--timeout", "0"));

        JsonNode document = notUploaded(run, "bad_input", "WX-CONFIG", false);
        assertThat(document.path("failure").path("message").asText()).isEqualTo("--timeout must be at least 1 second.");
        assertThat(document.has("endpoint")).isFalse();
    }

    // ---- Remembered failures, through the command ----

    @Test
    void aRememberedFailureGoesWithTheNextUploadThatSucceedsAndIsThenForgotten() throws IOException {
        unavailable();
        answer(201, receipt(SERVICE, 1));
        answer(201, receipt(SERVICE, 0));

        CliHarness.Run failed = run(keyed("GITHUB_SHA", COMMIT), standard("--agent", "--event", "release"));
        List<Path> remembered = files("new");
        time.advance(Duration.ofMinutes(5));
        CliHarness.Run reported = run(standard("--agent"));
        CliHarness.Run after = run(standard("--agent"));

        assertThat(remembered).hasSize(1);
        assertThat(document(failed).path("gapsPending").asInt()).isEqualTo(1);
        JsonNode gaps = metadata(server.requests().get(1)).path("gaps");
        assertThat(gaps).hasSize(1);
        assertThat(gaps.get(0).toString()).isEqualTo("{\"failedAt\":\"2026-11-18T10:00:00.000Z\",\"environment\":"
                + "\"production\",\"event\":\"release\",\"commit\":\"" + COMMIT + "\",\"reason\":\"http_status\"}");
        assertThat(document(reported).path("gapsSent").asInt()).isEqualTo(1);
        assertThat(document(reported).path("gapsPending").asInt()).isZero();
        assertThat(document(reported).path("notes")).isEmpty();
        assertThat(metadata(server.requests().get(2)).has("gaps")).isFalse();
        assertThat(document(after).path("gapsSent").asInt()).isZero();
        assertThat(files("new")).isEmpty();
        assertThat(pending(KEY)).isEmpty();
    }

    @Test
    void aGapTheServiceRefusesIsSetAsideAndTheRunsOwnFailureIsRemembered() throws IOException {
        unavailable();
        answer(400, error("metadata_invalid", "A gap is not valid.", "gaps[0].reason"));
        recordedAnswer();

        run(standard());
        time.advance(Duration.ofMinutes(1));
        CliHarness.Run refused = run(standard("--agent"));
        CliHarness.Run next = run(standard());

        JsonNode document = notUploaded(refused, "rejected", "WX-UPLOAD", true);
        assertThat(document.path("failure").path("serviceCode").asText()).isEqualTo("metadata_invalid");
        assertThat(document.path("failure").path("serviceField").asText()).isEqualTo("gaps[0].reason");
        assertThat(document.path("gapsSent").asInt()).isEqualTo(1);
        assertThat(document.path("gapsPending").asInt()).isEqualTo(1);
        List<Path> aside = files("refused");
        assertThat(aside).hasSize(1);
        assertThat(document.path("notes").get(0).asText())
                .isEqualTo("Set aside 1 remembered failure that the service refused, in " + aside.getFirst() + ".");
        assertThat(MAPPER.readTree(aside.getFirst().toFile()).path("gaps").get(0).path("reason").asText())
                .isEqualTo("http_status");
        JsonNode sent = metadata(server.requests().get(2)).path("gaps");
        assertThat(sent).hasSize(1);
        assertThat(sent.get(0).path("reason").asText()).isEqualTo("rejected");
        assertThat(sent.get(0).path("failedAt").asText()).isEqualTo("2026-11-18T10:01:00.000Z");
        assertThat(next.out().lines().toList()).last().isEqualTo("Reported 1 earlier upload that failed.");
    }

    @ParameterizedTest
    @CsvSource({"gaps, 2, 0", "gaps[1].commit, 1, 1", "gaps[7].reason, 0, 2", "environment, 0, 2"})
    void aRefusalSetsAsideOnlyTheGapsItNames(String field, int setAside, int stillSent) throws IOException {
        store(KEY).remember(gap(START.minusSeconds(20), GapReason.NETWORK));
        store(KEY).remember(gap(START.minusSeconds(10), GapReason.TIMEOUT));
        answer(400, error("metadata_invalid", "Refused.", field));
        recordedAnswer();

        run(standard());
        run(standard());

        List<Path> aside = files("refused");
        assertThat(aside).hasSize(setAside == 0 ? 0 : 1);
        if (setAside > 0) {
            assertThat(MAPPER.readTree(aside.getFirst().toFile()).path("gaps")).hasSize(setAside);
        }
        JsonNode sent = metadata(server.requests().get(1)).path("gaps");
        assertThat(sent).hasSize(stillSent + 1);
        assertThat(sent.get(stillSent).path("reason").asText()).isEqualTo("rejected");
    }

    @Test
    void anotherKeyOfTheSameServiceTakesOverTheGapsAfterA201() throws IOException {
        answer(201, receipt(SERVICE, 0));
        unavailable();
        answer(201, receipt(OTHER_SERVICE, 0));
        answer(201, receipt(SERVICE, 0));
        answer(201, receipt(SERVICE, 1));
        Path first = uploads().resolve("gaps-" + GapStore.id(KEY) + ".json");

        run(standard());
        run(standard());
        CliHarness.Run otherService = run(with(THIRD_KEY), standard("--agent"));
        CliHarness.Run sameService = run(with(OTHER_KEY), standard("--agent"));
        CliHarness.Run reported = run(with(OTHER_KEY), standard("--agent"));

        assertThat(document(otherService).path("gapsPending").asInt()).isZero();
        assertThat(document(otherService).path("notes")).isEmpty();
        assertThat(document(sameService).path("gapsPending").asInt()).isEqualTo(1);
        assertThat(document(sameService).path("notes").get(0).asText()).isEqualTo("Took over 1 remembered failure of "
                + "another key of the same service, from " + first + ".");
        JsonNode sent = metadata(server.requests().get(4)).path("gaps");
        assertThat(sent).hasSize(1);
        assertThat(sent.get(0).path("reason").asText()).isEqualTo("http_status");
        assertThat(document(reported).path("gapsSent").asInt()).isEqualTo(1);
        assertThat(document(reported).path("gapsPending").asInt()).isZero();
        assertThat(pending(KEY)).isEmpty();
        assertThat(pending(THIRD_KEY)).isEmpty();
    }

    @Test
    void whileAnotherUploadHoldsTheLockThisOneGoesWithoutGapsAndStillRemembersItsFailure() throws IOException {
        store(KEY).remember(gap(START.minusSeconds(10), GapReason.NETWORK));
        unavailable();

        CliHarness.Run run;
        try (GapStore.Session held = store(KEY).open(Duration.ZERO).orElseThrow()) {
            assertThat(held.pending()).hasSize(1);
            run = run(standard("--agent"));
        }

        JsonNode document = notUploaded(run, "http_status", "WX-UPLOAD", true);
        assertThat(document.path("notes").get(0).asText()).isEqualTo("Another upload is using the remembered failures "
                + "in " + uploads() + ", so this upload reports none of them.");
        assertThat(document.has("gapsPending")).isFalse();
        assertThat(metadata(server.requests().getFirst()).has("gaps")).isFalse();
        assertThat(waits).hasSize(100).containsOnly(Duration.ofMillis(100));
        assertThat(pending(KEY)).hasSize(2);
    }

    @Test
    void aBusyLockWaitsAtMostHalfTheTimeLeftSoTheUploadIsStillSent() throws IOException {
        store(KEY).remember(gap(START.minusSeconds(10), GapReason.NETWORK));
        recordedAnswer();

        CliHarness.Run run;
        try (GapStore.Session held = store(KEY).open(Duration.ZERO).orElseThrow()) {
            assertThat(held.pending()).hasSize(1);
            run = run(standard("--agent", "--timeout", "3"));
        }

        JsonNode document = document(run);
        assertThat(run.exitCode()).isZero();
        assertThat(document.path("status").asText()).isEqualTo("uploaded");
        assertThat(server.requests()).hasSize(1);
        assertThat(metadata(server.requests().getFirst()).has("gaps")).isFalse();
        assertThat(waits).hasSize(15).containsOnly(Duration.ofMillis(100));
        assertThat(waits.stream().reduce(Duration.ZERO, Duration::plus)).isLessThanOrEqualTo(Duration.ofMillis(1500));
        assertThat(document.has("gapsPending")).isFalse();
        assertThat(pending(KEY)).hasSize(1);
    }

    @Test
    void gapsPendingIsLeftOutWhenTheMainFileWasLeftInPlace() throws IOException {
        Files.createDirectories(uploads());
        Path main = Files.writeString(uploads().resolve("gaps-" + GapStore.id(KEY) + ".json"),
                "{\"v\":2,\"gaps\":[{\"failedAt\":\"2026-11-17T10:00:00.000Z\",\"environment\":\"production\","
                        + "\"event\":\"deploy\",\"reason\":\"network\",\"retries\":3}]}");
        unavailable();

        CliHarness.Run run = run(standard("--agent"));

        JsonNode document = notUploaded(run, "http_status", "WX-UPLOAD", true);
        assertThat(document.has("gapsPending")).isFalse();
        assertThat(document.path("notes").get(0).asText()).isEqualTo("Left " + main + " in place: a newer version of "
                + "witnyx wrote it. This run reports none of the remembered failures and changes none of them.");
        assertThat(metadata(server.requests().getFirst()).has("gaps")).isFalse();
        assertThat(Files.readString(main)).contains("\"v\":2");
    }

    @Test
    void anInterruptedUploadIsStillRememberedAndTheInterruptIsKept() throws IOException {
        int closed;
        try (ServerSocket socket = new ServerSocket(0)) {
            closed = socket.getLocalPort();
        }
        sleeper = wait -> {
            throw new InterruptedException("stopped");
        };

        CliHarness.Run run = run(keyed(), "upload", "--cache-dir", cache().toString(), "--api-url",
                "http://127.0.0.1:" + closed, "--sbom", sbom().toString(), "--env", "production", "--agent");
        boolean interrupted = Thread.interrupted();

        JsonNode document = notUploaded(run, "network", "WX-UPLOAD", true);
        assertThat(interrupted).isTrue();
        assertThat(document.path("failure").path("message").asText())
                .isEqualTo("The upload to 127.0.0.1:" + closed + " was interrupted.");
        assertThat(document.path("notes")).hasSize(1);
        assertThat(pending(KEY)).extracting(Gap::reason).containsExactly(GapReason.NETWORK);
    }

    @Test
    void aMemoryStepRunsWithTheInterruptFlagClearedAndSetsItAgainAfterwards() {
        List<Boolean> during = new ArrayList<>();
        Thread.currentThread().interrupt();

        Exception problem = UploadCommand.memoryStep(() -> during.add(Thread.currentThread().isInterrupted()));
        boolean after = Thread.interrupted();

        assertThat(problem).isNull();
        assertThat(during).containsExactly(false);
        assertThat(after).isTrue();
    }

    @Test
    void aMemoryStepThatFailsReturnsWhatItThrew() {
        Exception io = UploadCommand.memoryStep(() -> {
            throw new IOException("the disk is full");
        });
        Exception runtime = UploadCommand.memoryStep(() -> {
            throw new IllegalArgumentException("the upload contract would refuse this gap");
        });

        assertThat(io).isInstanceOf(IOException.class).hasMessage("the disk is full");
        assertThat(runtime).isInstanceOf(IllegalArgumentException.class);
        assertThat(Thread.currentThread().isInterrupted()).isFalse();
    }

    // ---- The report and the commit ----

    @Test
    void aReportForThisSbomIsSentAsTheReportPart() throws IOException {
        String report = "{\"schema\":\"https://witnyx.dev/schemas/report/v1.json\",\"tool\":{\"name\":"
                + "\"witnyx\"},\"sbom\":{\"sha256\":\"" + sbomSha256() + "\"}}";
        Path file = Files.writeString(dir.resolve("report.json"), report);
        recordedAnswer();

        CliHarness.Run run = run(standard("--report", file.toString(), "--agent"));

        Map<String, String> parts = parts(server.requests().getFirst());
        assertThat(parts.keySet()).containsExactly("metadata", "sbom", "report");
        assertThat(parts.get("report")).isEqualTo(report);
        assertThat(server.requests().getFirst().body()).contains("name=\"report\"; filename=\"report.json\"");
        JsonNode document = document(run);
        assertThat(document.path("report").path("path").asText()).isEqualTo(file.toString());
        assertThat(document.path("report").path("sha256").asText()).hasSize(64);
        assertThat(document.has("reportLeftOut")).isFalse();
    }

    @Test
    void aReportTheServiceWouldRefuseIsLeftOutAndTheRunSucceedsEvenWithRequireUpload() throws IOException {
        Path file = Files.writeString(dir.resolve("report.json"), "{\"schema\":\"https://witnyx.dev/schemas/"
                + "report/v1.json\",\"tool\":{\"name\":\"witnyx\"},\"sbom\":{\"sha256\":\"" + "0".repeat(64)
                + "\"}}");
        recordedAnswer();

        CliHarness.Run person = run(standard("--report", file.toString(), "--require-upload"));
        CliHarness.Run agent = run(standard("--report", file.toString(), "--require-upload", "--agent"));

        String reason = file + " was written for a different SBOM: its sbom.sha256 differs";
        assertThat(person.exitCode()).isZero();
        assertThat(person.err().lines().toList()).containsExactly("note: The report was left out of the upload: "
                + reason + ". The SBOM is uploaded without it.");
        assertThat(person.out()).startsWith("Uploaded ");
        assertThat(parts(server.requests().getFirst()).keySet()).containsExactly("metadata", "sbom");
        JsonNode document = document(agent);
        assertThat(agent.exitCode()).isZero();
        assertThat(document.path("status").asText()).isEqualTo("uploaded");
        assertThat(document.path("reportLeftOut").path("path").asText()).isEqualTo(file.toString());
        assertThat(document.path("reportLeftOut").path("reason").asText()).isEqualTo(reason);
        assertThat(document.has("report")).isFalse();
    }

    @Test
    void aBadCommitIsANoteAndTheUploadGoesWithoutOne() throws IOException {
        recordedAnswer();

        CliHarness.Run run = run(keyed("GITHUB_SHA", COMMIT), standard("--commit", "not-a-commit"));

        assertThat(run.exitCode()).isZero();
        assertThat(run.err().lines().toList()).containsExactly(
                "note: --commit is not a commit (7 to 64 hexadecimal characters), so the upload goes without one.");
        assertThat(run.out()).isEqualTo("Uploaded " + sbom() + " (3 components) to " + host() + ": deploy " + DEPLOY
                + ", evidence entry 42." + System.lineSeparator());
        assertThat(lastMetadata().has("commit")).isFalse();
    }

    // ---- Blank values (ruling 1) ----

    @ParameterizedTest
    @ValueSource(strings = {"", "  "})
    void aBlankReportIsNoReportAndNoNote(String blank) throws IOException {
        recordedAnswer();

        CliHarness.Run run = run(standard("--report", blank, "--agent"));

        JsonNode document = document(run);
        assertThat(document.path("status").asText()).isEqualTo("uploaded");
        assertThat(document.has("report")).isFalse();
        assertThat(document.has("reportLeftOut")).isFalse();
        assertThat(document.path("notes")).isEmpty();
        assertThat(parts(server.requests().getFirst()).keySet()).containsExactly("metadata", "sbom");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " "})
    void aBlankSbomIsAMissingSbom(String blank) throws IOException {
        CliHarness.Run run = run(upload("--sbom", blank, "--env", "production", "--agent"));

        JsonNode document = notUploaded(run, "sbom", "WX-CONFIG", true);
        assertThat(document.path("failure").path("message").asText()).isEqualTo("--sbom is required");
        assertThat(server.requests()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "\t "})
    void aBlankEnvironmentIsAMissingOne(String blank) throws IOException {
        CliHarness.Run run = run(upload("--sbom", sbom().toString(), "--env", blank, "--agent"));

        JsonNode document = notUploaded(run, "bad_input", "WX-CONFIG", false);
        assertThat(document.path("failure").path("message").asText()).isEqualTo("--env is required");
        assertThat(server.requests()).isEmpty();
        assertThat(cache()).doesNotExist();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   "})
    void aBlankCommitIsNoCommitAndTheVariablesAreRead(String blank) throws IOException {
        recordedAnswer();

        CliHarness.Run run = run(keyed("GITHUB_SHA", COMMIT), standard("--commit", blank, "--agent"));

        JsonNode document = document(run);
        assertThat(document.path("commit").asText()).isEqualTo(COMMIT);
        assertThat(document.path("commitSource").asText()).isEqualTo("GITHUB_SHA");
        assertThat(document.path("notes")).isEmpty();
        assertThat(lastMetadata().path("commit").asText()).isEqualTo(COMMIT);
    }

    // ---- --api-url ----

    /** {@code upload} and the test's cache folder, with no address, then {@code more}. */
    private String[] withoutAnAddress(String... more) {
        List<String> args = new ArrayList<>(List.of("upload", "--cache-dir", cache().toString()));
        args.addAll(List.of(more));
        return args.toArray(String[]::new);
    }

    @Test
    void plainHttpToAServerThatIsNotThisMachineIsRefusedAndNothingIsSent() throws IOException { // review focus 1
        String[] args = withoutAnAddress("--api-url", "http://server.example.com", "--sbom", sbom().toString(),
                "--env", "production");
        CliHarness.Run run = run(args);
        CliHarness.Run blocking = run(withoutAnAddress("--api-url", "http://server.example.com", "--sbom",
                sbom().toString(), "--env", "production", "--require-upload"));

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).isEmpty();
        assertThat(run.err().lines().toList()).containsExactly(
                "warning WX-CONFIG: The upload was not recorded: --api-url uses http for a server that is not on this machine",
                "hint: Use https, so that the key and the SBOM never cross a network unencrypted. http is accepted only "
                        + "for an address on this machine, such as localhost, 127.0.0.1 or [::1].",
                "note: The deploy is not blocked. " + NOT_REMEMBERED + " Pass --require-upload to fail the build instead.");
        assertThat(blocking.exitCode()).isEqualTo(2);
        assertThat(blocking.err().lines().toList().getFirst()).startsWith("error WX-CONFIG: ");
        assertThat(blocking.err().lines().toList().getLast()).isEqualTo("note: " + NOT_REMEMBERED);
        assertThat(run.out() + run.err() + blocking.err()).doesNotContain("server.example.com");
        assertThat(server.requests()).isEmpty();
        assertThat(cache()).doesNotExist();
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://user:s3cret@server.example.com", "http://user:s3cret@127.0.0.1:PORT",
            "http://127.0.0.1:PORT/prefix", "http://127.0.0.1:PORT/?q=s3cret", "http://127.0.0.1:PORT/#s3cret",
            "http://127.0.0.1:PORT/api/v1/deploys", "ftp://127.0.0.1:PORT", "::not a url::",
            "http://server.example.com"})
    void anAddressThatBreaksTheRuleIsRefusedBeforeAnythingIsReadAndNeverPrinted(String given) throws IOException {
        String url = given.replace("PORT", String.valueOf(server.baseUri().getPort()));
        CliHarness.Run run = run(withoutAnAddress("--api-url", url, "--sbom", sbom().toString(), "--env",
                "production", "--agent"));

        JsonNode document = notUploaded(run, "bad_input", "WX-CONFIG", false);
        assertThat(document.path("failure").path("message").asText()).startsWith("--api-url ");
        assertThat(document.has("endpoint")).isFalse();
        assertThat(run.out() + run.err()).doesNotContain("s3cret", "server.example.com", "prefix");
        assertThat(server.requests()).isEmpty();
        assertThat(cache()).doesNotExist();
    }

    @Test
    void withoutAServerNothingIsReadOrSentOrRemembered() throws IOException {
        String[] args = withoutAnAddress("--sbom", dir.resolve("missing.json").toString(), "--env", "x");
        CliHarness.Run run = run(args);
        CliHarness.Run blocking = run(withoutAnAddress("--sbom", dir.resolve("missing.json").toString(), "--env",
                "x", "--require-upload"));
        CliHarness.Run github = run(keyed("GITHUB_ACTIONS", "true"), args);

        assertThat(run.exitCode()).isZero();
        assertThat(run.out()).isEmpty();
        assertThat(run.err().lines().toList()).containsExactly(
                "warning WX-CONFIG: The upload was not recorded: --api-url is not given and WITNYX_API_URL is not set",
                "hint: Give the address of your Witnyx server with --api-url or WITNYX_API_URL, for example "
                        + "https://witnyx.example.com. There is no default server, and nothing is sent without one.",
                "note: The deploy is not blocked. " + NOT_REMEMBERED + " Pass --require-upload to fail the build instead.");
        assertThat(server.requests()).isEmpty();
        assertThat(cache()).doesNotExist();
        assertThat(blocking.exitCode()).isEqualTo(2);
        assertThat(blocking.err().lines().toList().getFirst())
                .startsWith("error WX-CONFIG: The upload was not recorded: --api-url is not given");
        assertThat(github.out()).isEqualTo("::warning title=Witnyx upload::The upload was not recorded (no_server). "
                + "The deploy went ahead; see this step's log." + System.lineSeparator());
    }

    @Test
    void anAgentWithoutAServer() throws IOException {
        CliHarness.Run run = run(Map.of(), withoutAnAddress("--sbom", sbom().toString(), "--env", "production",
                "--agent"));

        JsonNode document = notUploaded(run, "no_server", "WX-CONFIG", false);
        assertThat(document.path("failure").path("message").asText())
                .isEqualTo("--api-url is not given and WITNYX_API_URL is not set");
        assertThat(document.path("failure").path("retryable").asBoolean()).isFalse();
        assertThat(document.has("endpoint")).isFalse();
        assertThat(document.has("environment")).isFalse();
        assertThat(document.has("sbom")).isFalse();
        assertThat(document.path("notes")).hasSize(1);
        assertThat(document.path("notes").get(0).asText()).isEqualTo(NOT_REMEMBERED);
        assertThat(run.err().lines()).hasSize(2);
        assertThat(server.requests()).isEmpty();
    }

    @Test
    void withoutTheOptionTheVariableNamesTheServer() throws IOException {
        recordedAnswer();

        CliHarness.Run run = run(keyed(ServerAddress.VARIABLE, server.baseUri() + "\n"),
                withoutAnAddress("--sbom", sbom().toString(), "--env", "production", "--agent"));

        JsonNode document = document(run);
        assertThat(document.path("status").asText()).isEqualTo("uploaded");
        assertThat(document.path("endpoint").asText()).isEqualTo(server.baseUri() + DEPLOYS);
        assertThat(server.requests()).hasSize(1);
    }

    @Test
    void aBlankApiUrlFallsBackToTheVariable() throws IOException {
        recordedAnswer();

        CliHarness.Run run = run(keyed(ServerAddress.VARIABLE, server.baseUri() + "\n"),
                withoutAnAddress("--api-url", "", "--sbom", sbom().toString(), "--env", "production", "--agent"));

        JsonNode document = document(run);
        assertThat(document.path("status").asText()).isEqualTo("uploaded");
        assertThat(document.path("endpoint").asText()).isEqualTo(server.baseUri() + DEPLOYS);
        assertThat(server.requests()).hasSize(1);
    }

    @Test
    void theOptionWinsOverTheVariable() throws IOException {
        recordedAnswer();

        CliHarness.Run run = run(keyed(ServerAddress.VARIABLE, "http://user:s3cret@b.example.com"),
                standard("--agent"));

        JsonNode document = document(run);
        assertThat(document.path("status").asText()).isEqualTo("uploaded");
        assertThat(server.requests()).hasSize(1);
        assertThat(run.out() + run.err()).doesNotContain("s3cret", "b.example.com");
    }

    @Test
    void apiUrlTakesALoopbackBaseWithOrWithoutASlash() throws IOException {
        recordedAnswer();

        CliHarness.Run slash = run(keyed(), "upload", "--api-url", server.baseUri() + "/", "--cache-dir",
                cache().toString(), "--sbom", sbom().toString(), "--env", "production", "--agent");

        assertThat(document(slash).path("endpoint").asText()).isEqualTo(server.baseUri() + DEPLOYS);
        assertThat(server.requests()).hasSize(1);
    }

    // ---- After a 201 ----

    @Test
    void aCacheFolderThatCannotBeUsedIsANoteAndTheUploadStillCounts() throws IOException {
        Files.createDirectories(cache());
        Files.writeString(uploads(), "a file where the folder should be");
        recordedAnswer();

        CliHarness.Run run = run(standard("--require-upload", "--agent"));

        JsonNode document = document(run);
        assertThat(run.exitCode()).isZero();
        assertThat(document.path("status").asText()).isEqualTo("uploaded");
        assertThat(document.has("gapsPending")).isFalse();
        assertThat(document.path("notes").get(0).asText()).isEqualTo("The remembered failures could not be read, so "
                + "this upload reports none of them: " + uploads() + " is not a folder.");
    }

    @Test
    void aMemoryStepThatFailsAfterA201IsANoteAndTheUploadStaysRecorded() throws IOException {
        Path probe = Files.createDirectory(dir.resolve("probe"));
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"), "no POSIX permissions");
        Files.setPosixFilePermissions(probe, PosixFilePermissions.fromString("r-x------"));
        boolean writable = Files.isWritable(probe);
        Files.delete(probe);
        assumeFalse(writable, "a read-only folder is still writable here (running as root?)");
        store(KEY).remember(gap(START.minusSeconds(10), GapReason.NETWORK));
        answer(201, receipt(SERVICE, 1));
        // The boundary is drawn after the store was opened and before the request: that is when the folder turns
        // read-only, so removing the sent gap after the 201 fails.
        SplittableRandom inner = new SplittableRandom(5);
        random = new RandomGenerator() {
            @Override
            public long nextLong() {
                try {
                    Files.setPosixFilePermissions(uploads(), PosixFilePermissions.fromString("r-x------"));
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
                return inner.nextLong();
            }
        };

        CliHarness.Run run;
        try {
            run = run(standard("--require-upload", "--agent"));
        } finally {
            Files.setPosixFilePermissions(uploads(), PosixFilePermissions.fromString("rwx------"));
        }

        JsonNode document = document(run);
        assertThat(run.exitCode()).isZero();
        assertThat(document.path("status").asText()).isEqualTo("uploaded");
        assertThat(document.path("gapsSent").asInt()).isEqualTo(1);
        assertThat(document.path("notes").get(0).asText()).startsWith("The remembered failures this upload reported "
                + "could not be removed, so they may be reported again: ");
        assertThat(run.err().lines().toList()).last().isEqualTo("witnyx: done: uploaded, exit code 0");
    }

    // ---- Outside text ----

    @Test
    void pathsWithControlCharactersPrintEscaped() throws IOException {
        String hostile = "bom" + (char) 0x1B + "[31m" + (char) 0x9B + (char) 0x202E + ".json";
        Path file = Files.copy(sbom(), dir.resolve(hostile));
        String escaped = "bom" + "\\" + "u001b[31m" + "\\" + "u009b" + "\\" + "u202e.json";
        recordedAnswer();

        CliHarness.Run recorded = run(upload("--sbom", file.toString(), "--env", "production"));
        CliHarness.Run agent = run(upload("--sbom", file.toString(), "--env", "production", "--agent"));
        CliHarness.Run missing = run(upload("--sbom", dir.resolve("x" + hostile).toString(), "--env", "production"));

        assertThat(recorded.out()).startsWith("Uploaded " + dir + "/" + escaped + " (3 components)");
        assertThat(agent.err().lines().toList()).first().isEqualTo("witnyx: uploading " + dir + "/" + escaped
                + " (3 components) to " + host());
        assertThat(document(agent).path("sbom").path("path").asText()).isEqualTo(file.toString());
        assertThat(missing.err().lines().toList()).first().isEqualTo("warning WX-SBOM-NOT-FOUND: The upload was not "
                + "recorded: SBOM file not found: " + dir + "/x" + escaped);
        for (CliHarness.Run run : List.of(recorded, agent, missing)) {
            assertThat(run.out() + run.err()).doesNotContain(String.valueOf((char) 0x1B))
                    .doesNotContain(String.valueOf((char) 0x9B)).doesNotContain(String.valueOf((char) 0x202E));
        }
    }

    @Test
    void aCacheFolderWithControlCharactersPrintsEscapedInTheMemorySentenceAndTheNotes() throws IOException {
        Path hostile = dir.resolve("cache" + (char) 0x1B + "[2J" + (char) 0x85 + (char) 0x202E);
        String escaped = dir + "/cache" + "\\" + "u001b[2J" + "\\" + "u0085" + "\\" + "u202e" + "/uploads";
        Files.createDirectories(hostile);
        Files.writeString(hostile.resolve("uploads"), "not a folder");
        unavailable();

        CliHarness.Run run = run(keyed(), "upload", "--cache-dir", hostile.toString(), "--api-url",
                server.baseUri().toString(), "--sbom", sbom().toString(), "--env", "production");

        assertThat(run.err().lines().toList()).first().isEqualTo("note: The remembered failures could not be read, so "
                + "this upload reports none of them: " + escaped + " is not a folder.");
        assertThat(run.err().lines().toList()).last().isEqualTo("note: The deploy is not blocked. The failure could "
                + "not be remembered: " + escaped + " is not a folder. Pass --require-upload to fail the build "
                + "instead.");
        assertThat(run.err()).doesNotContain(String.valueOf((char) 0x1B)).doesNotContain(String.valueOf((char) 0x85))
                .doesNotContain(String.valueOf((char) 0x202E));
    }
}
