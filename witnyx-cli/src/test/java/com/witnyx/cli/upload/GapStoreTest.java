package com.witnyx.cli.upload;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;
import java.util.random.RandomGenerator;
import java.util.stream.Stream;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** The memory of failed uploads: its files, its lock, and how it reads, merges and changes them (Plan U ruling 6). */
class GapStoreTest {

    private static final String KEY = "rlk_first";
    private static final String OTHER_KEY = "rlk_second";
    private static final String THIRD_KEY = "rlk_third";
    private static final String ID = "11e2e0246985e315";
    private static final String OTHER_ID = "059290dd3e08bf68";
    private static final Instant NOW = Instant.parse("2026-11-18T10:00:00Z");
    private static final long MILLIS = 1_794_996_000_000L;
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final String SERVICE = "0b0a0c0d-1e2f-4a5b-8c9d-0e1f2a3b4c5d";
    private static final String OTHER_SERVICE = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a";
    private static final Gap G1 = new Gap(Instant.parse("2026-11-17T09:00:00Z"), "production", "deploy", "abcdef1",
            GapReason.NETWORK);
    private static final Gap G2 = new Gap(Instant.parse("2026-11-17T09:30:00.5Z"), "staging", "release", null,
            GapReason.RATE_LIMITED);
    private static final Gap G3 = new Gap(Instant.parse("2026-11-17T10:00:00Z"), "production", "deploy", null,
            GapReason.TIMEOUT);
    private static final String G1_JSON = "{\"failedAt\":\"2026-11-17T09:00:00.000Z\",\"environment\":\"production\","
            + "\"event\":\"deploy\",\"commit\":\"abcdef1\",\"reason\":\"network\"}";
    private static final String G2_JSON = "{\"failedAt\":\"2026-11-17T09:30:00.500Z\",\"environment\":\"staging\","
            + "\"event\":\"release\",\"reason\":\"rate_limited\"}";
    private static final String G3_JSON = "{\"failedAt\":\"2026-11-17T10:00:00.000Z\",\"environment\":\"production\","
            + "\"event\":\"deploy\",\"reason\":\"timeout\"}";
    private static final UserPrincipal SOMEONE_ELSE = () -> "someone-else";
    private static final String UNTOUCHED =
            " This run reports none of the remembered failures and changes none of them.";
    /** The start of an entry whose instant, environment and event are valid, in single quotes (see {@link #json}). */
    private static final String VALID_START =
            "{'failedAt':'2026-11-17T09:00:00Z','environment':'prod','event':'deploy',";

    @TempDir
    Path cache;

    private final RecordingSleeper sleeper = new RecordingSleeper();
    private final RandomGenerator random = new SplittableRandom(7);

    /** Records each wait, then runs {@link #onWait}, instead of sleeping. */
    private static final class RecordingSleeper implements Sleeper {

        final List<Duration> waits = new ArrayList<>();
        Runnable onWait = () -> {
        };

        @Override
        public void sleep(Duration duration) {
            waits.add(duration);
            onWait.run();
        }
    }

    /** Hands out the given ints, in order; the store draws ints only. */
    private static final class ScriptedRandom implements RandomGenerator {

        private final int[] ints;
        private int next;

        ScriptedRandom(int... ints) {
            this.ints = ints;
        }

        @Override
        public int nextInt() {
            if (next == ints.length) {
                throw new AssertionError("the script has no more ints");
            }
            return ints[next++];
        }

        @Override
        public long nextLong() {
            throw new AssertionError("the store draws ints only");
        }

        int used() {
            return next;
        }
    }

    private GapStore store() {
        return store(KEY);
    }

    private GapStore store(String key) {
        return new GapStore(cache, key, CLOCK, sleeper, random);
    }

    private GapStore.Session open() throws IOException {
        return store().open(Duration.ZERO).orElseThrow();
    }

    private Path uploads() {
        return cache.resolve("uploads");
    }

    private Path main(String id) {
        return uploads().resolve("gaps-" + id + ".json");
    }

    private Path write(String name, String content) throws IOException {
        Files.createDirectories(uploads());
        return Files.writeString(uploads().resolve(name), content);
    }

    private List<String> names() throws IOException {
        try (Stream<Path> files = Files.list(uploads())) {
            return files.map(file -> file.getFileName().toString()).sorted().toList();
        }
    }

    private Path onlyNewFile() throws IOException {
        try (Stream<Path> files = Files.list(uploads())) {
            List<Path> found = files.filter(file -> file.getFileName().toString().contains(".new-")).toList();
            assertThat(found).hasSize(1);
            return found.getFirst();
        }
    }

    /** Opens the lock file of {@code id} through a channel of its own, as another session in this JVM would. */
    private FileChannel lockChannel(String id) throws IOException {
        Files.createDirectories(uploads());
        return FileChannel.open(uploads().resolve("gaps-" + id + ".lock"), StandardOpenOption.CREATE,
                StandardOpenOption.WRITE);
    }

    private static void release(FileLock lock) {
        try {
            lock.release();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** A version 1 file with these entries. */
    private static String file(String service, String... entries) {
        return "{\"v\":1," + (service == null ? "" : "\"service\":\"" + service + "\",") + "\"gaps\":["
                + String.join(",", entries) + "]}";
    }

    /** A gap as an entry of a file, written as the store writes it. */
    private static String entry(Gap gap) {
        return "{\"failedAt\":\"" + UploadRules.instant(gap.failedAt()) + "\",\"environment\":\"" + gap.environment()
                + "\",\"event\":\"" + gap.event() + "\","
                + (gap.commit() == null ? "" : "\"commit\":\"" + gap.commit() + "\",")
                + "\"reason\":\"" + gap.reason().wire() + "\"}";
    }

    /** JSON written with single quotes, for readable test data. */
    private static String json(String singleQuoted) {
        return singleQuoted.replace('\'', '"');
    }

    private static boolean posix(Path path) {
        return path.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    private static String mode(Path path) throws IOException {
        return PosixFilePermissions.toString(Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS));
    }

    /**
     * A store of {@link #KEY} that sees {@code foreign} as files of another user. A test cannot give a file another
     * owner without root, so it replaces how the store reads owners; every other file keeps its real owner.
     */
    private GapStore storeWhereAnotherUserOwns(Path... foreign) {
        List<Path> theirs = List.of(foreign);
        return new GapStore(cache, KEY, CLOCK, sleeper, random,
                path -> theirs.contains(path) ? SOMEONE_ELSE : Files.getOwner(path, LinkOption.NOFOLLOW_LINKS));
    }

    /** Makes a FIFO (a named pipe) at {@code path} with mkfifo; skips the test where that is not possible. */
    private static void mkfifo(Path path) throws IOException, InterruptedException {
        Process process;
        try {
            process = new ProcessBuilder("mkfifo", path.toString()).redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        } catch (IOException e) {
            assumeTrue(false, "mkfifo is not available");
            return;
        }
        assumeTrue(process.waitFor(10, TimeUnit.SECONDS) && process.exitValue() == 0, "mkfifo could not make a FIFO");
        assumeTrue(Files.exists(path, LinkOption.NOFOLLOW_LINKS), "mkfifo made no file");
    }

    private static String dropped(Path file, String count) {
        return "Dropped " + count + " of " + file
                + " that the upload contract would refuse or that could not be read.";
    }

    private static String renamed(Path file, Path to) {
        return "Renamed " + file + " to " + to
                + ": it is not a file of remembered failures that this version can read.";
    }

    // The names

    @Test
    void theIdIsTheFirst16HexCharactersOfTheSha256OfTheKey() {
        assertThat(GapStore.id("abc")).isEqualTo("ba7816bf8f01cfea");
        assertThat(GapStore.id(KEY)).isEqualTo(ID);
        assertThat(GapStore.id(OTHER_KEY)).isEqualTo(OTHER_ID);
    }

    @Test
    void theConstantsAreRuling6s() {
        assertThat(GapStore.MAX_PENDING).isEqualTo(1000);
        assertThat(GapStore.LOCK_WAIT).isEqualTo(Duration.ofSeconds(10));
    }

    @Test
    void theFolderIsUploadsInTheCacheFolderAndTheMainFileIsNamedAfterTheId() {
        GapStore store = store();

        assertThat(store.folder()).isEqualTo(cache.resolve("uploads"));
        assertThat(store.file()).isEqualTo(cache.resolve("uploads").resolve("gaps-11e2e0246985e315.json"));
    }

    @Test
    void folderExistedSaysWhetherTheFolderWasThereWhenTheStoreWasMade() throws IOException {
        GapStore first = store();
        assertThat(first.folderExisted()).isFalse();

        first.open(Duration.ZERO).orElseThrow().close();

        assertThat(uploads()).isDirectory();
        assertThat(first.folderExisted()).isFalse();
        assertThat(store().folderExisted()).isTrue();
    }

    // Remembering a failure

    @Test
    void rememberWritesTheGapToANewFileOfItsOwnAndTakesNoLock() throws IOException {
        new GapStore(cache, KEY, CLOCK, sleeper, new ScriptedRandom(42)).remember(G1);

        assertThat(names()).containsExactly("gaps-11e2e0246985e315.new-1794996000000-0000002a.json");
        assertThat(uploads().resolve("gaps-11e2e0246985e315.new-1794996000000-0000002a.json"))
                .hasContent("{\"v\":1,\"gaps\":[" + G1_JSON + "]}");
    }

    @Test
    void rememberLeavesOutACommitThatIsNull() throws IOException {
        new GapStore(cache, KEY, CLOCK, sleeper, new ScriptedRandom(-1)).remember(G2);

        assertThat(uploads().resolve("gaps-11e2e0246985e315.new-1794996000000-ffffffff.json"))
                .hasContent("{\"v\":1,\"gaps\":[" + G2_JSON + "]}");
    }

    @Test
    void aNameThatIsTakenDrawsNewHex() throws IOException {
        Path taken = write("gaps-" + ID + ".new-" + MILLIS + "-00000001.json", "taken");
        ScriptedRandom scripted = new ScriptedRandom(1, 2);

        new GapStore(cache, KEY, CLOCK, sleeper, scripted).remember(G1);

        assertThat(scripted.used()).isEqualTo(2);
        assertThat(taken).hasContent("taken");
        assertThat(uploads().resolve("gaps-" + ID + ".new-" + MILLIS + "-00000002.json"))
                .hasContent(file(null, G1_JSON));
    }

    @Test
    void rememberGivesUpWhenEveryOneOf8NamesIsTaken() throws IOException {
        for (int i = 1; i <= 8; i++) {
            write("gaps-" + ID + ".new-" + MILLIS + "-0000000" + i + ".json", "taken");
        }
        ScriptedRandom scripted = new ScriptedRandom(1, 2, 3, 4, 5, 6, 7, 8, 9);

        assertThatThrownBy(() -> new GapStore(cache, KEY, CLOCK, sleeper, scripted).remember(G1))
                .isInstanceOf(IOException.class)
                .hasMessage("every one of 8 names drawn for a new file in " + uploads() + " is taken");
        assertThat(scripted.used()).isEqualTo(8);
        assertThat(names()).hasSize(8);
    }

    @Test
    void rememberRefusesAGapTheContractWouldRefuseAndWritesNothing() {
        List<Gap> refused = List.of(
                new Gap(NOW, "Production", "deploy", null, GapReason.OTHER),
                new Gap(NOW, "production", "ship", null, GapReason.OTHER),
                new Gap(NOW, "production", "deploy", "ABCDEF1", GapReason.OTHER),
                new Gap(Instant.parse("+10000-01-01T00:00:00Z"), "production", "deploy", null, GapReason.OTHER));

        for (Gap gap : refused) {
            assertThatThrownBy(() -> store().remember(gap))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("the upload contract would refuse this gap");
        }
        assertThat(uploads()).doesNotExist();
    }

    @Test
    void rememberWorksWhileAnotherSessionHoldsTheLock() throws IOException {
        try (GapStore.Session first = open()) {
            store().remember(G1);

            assertThat(first.pending()).isEmpty();
        }

        try (GapStore.Session next = open()) {
            assertThat(next.pending()).containsExactly(G1);
        }
    }

    @Test
    void theFolderHasMode0700AndEveryFileTheStoreWritesMode0600() throws IOException {
        assumeTrue(posix(cache), "the file system has no POSIX permissions");

        store().remember(G1);
        Path newFile = onlyNewFile();
        assertThat(mode(uploads())).isEqualTo("rwx------");
        assertThat(mode(newFile)).isEqualTo("rw-------");

        Path refused;
        try (GapStore.Session session = open()) {
            session.recordService(SERVICE);
            store().remember(G2);
            refused = session.setAside(List.of(0));
        }

        assertThat(mode(uploads().resolve("gaps-" + ID + ".lock"))).isEqualTo("rw-------");
        assertThat(mode(main(ID))).isEqualTo("rw-------");
        assertThat(mode(refused)).isEqualTo("rw-------");
        assertThat(mode(onlyNewFile())).isEqualTo("rw-------");
    }

    // The folder

    @Test
    void openAndRememberRefuseAFolderThatIsASymbolicLink() throws IOException {
        Path elsewhere = Files.createDirectory(cache.resolve("elsewhere"));
        try {
            Files.createSymbolicLink(uploads(), elsewhere);
        } catch (UnsupportedOperationException | IOException e) {
            assumeTrue(false, "symbolic links cannot be made here");
        }

        assertThatThrownBy(() -> store().open(Duration.ZERO))
                .isInstanceOf(IOException.class)
                .hasMessage(uploads() + " is a symbolic link");
        assertThatThrownBy(() -> store().remember(G1))
                .isInstanceOf(IOException.class)
                .hasMessage(uploads() + " is a symbolic link");
        assertThat(elsewhere).isEmptyDirectory();
    }

    @Test
    void openAndRememberRefuseAFolderThatIsAFile() throws IOException {
        Files.writeString(uploads(), "not a folder");

        assertThatThrownBy(() -> store().open(Duration.ZERO))
                .isInstanceOf(IOException.class)
                .hasMessage(uploads() + " is not a folder");
        assertThatThrownBy(() -> store().remember(G1))
                .isInstanceOf(IOException.class)
                .hasMessage(uploads() + " is not a folder");
        assertThat(uploads()).hasContent("not a folder");
    }

    @Test
    void openAndRememberRefuseAFolderThatBelongsToAnotherUser() throws IOException {
        assumeTrue(posix(cache), "the file system has no POSIX owners");
        UserPrincipal someoneElse = () -> "someone-else";
        List<Path> asked = new ArrayList<>();
        GapStore store = new GapStore(cache, KEY, CLOCK, sleeper, random, path -> {
            asked.add(path);
            return path.equals(uploads()) ? someoneElse : Files.getOwner(path, LinkOption.NOFOLLOW_LINKS);
        });

        assertThatThrownBy(() -> store.open(Duration.ZERO))
                .isInstanceOf(IOException.class)
                .hasMessage(uploads() + " belongs to another user");
        assertThatThrownBy(() -> store.remember(G1))
                .isInstanceOf(IOException.class)
                .hasMessage(uploads() + " belongs to another user");

        // Each check compares the folder's owner with the owner of a file just created in it, then deletes that file.
        assertThat(asked).hasSize(4);
        assertThat(asked.get(0)).isEqualTo(uploads());
        assertThat(asked.get(1).getParent()).isEqualTo(uploads());
        assertThat(asked.get(1).getFileName().toString()).startsWith("gaps-" + ID + ".").endsWith(".tmp");
        assertThat(uploads()).isEmptyDirectory();
    }

    @Test
    void theOwnerCheckNeedsNoUserNameThatCanBeLookedUp() throws IOException {
        assumeTrue(posix(cache), "the file system has no POSIX owners");
        String userName = System.getProperty("user.name");
        System.setProperty("user.name", "no-such-user-for-witnyx-tests");
        try {
            store().remember(G1);
            try (GapStore.Session session = open()) {
                assertThat(session.pending()).containsExactly(G1);
            }
        } finally {
            System.setProperty("user.name", userName);
        }
        assertThat(names()).containsExactly("gaps-" + ID + ".json", "gaps-" + ID + ".lock");
    }

    @Test
    void openAndRememberRefuseAFolderInWhichTheStoreCannotCreateAFile() throws IOException {
        assumeTrue(posix(cache), "the file system has no POSIX permissions");
        Files.createDirectory(uploads());
        Files.setPosixFilePermissions(uploads(), PosixFilePermissions.fromString("r-x------"));
        try {
            assumeFalse(Files.isWritable(uploads()), "the folder is still writable (running as root?)");

            assertThatThrownBy(() -> store().open(Duration.ZERO))
                    .isInstanceOf(IOException.class)
                    .hasMessage("could not create a file in " + uploads());
            assertThatThrownBy(() -> store().remember(G1))
                    .isInstanceOf(IOException.class)
                    .hasMessage("could not create a file in " + uploads());
            assertThat(mode(uploads())).isEqualTo("r-x------");
        } finally {
            Files.setPosixFilePermissions(uploads(), PosixFilePermissions.fromString("rwx------"));
        }
        assertThat(uploads()).isEmptyDirectory();
    }

    @ParameterizedTest
    @ValueSource(strings = {"rwxrwxrwx", "rwxrwx---", "rwxr-xr-x", "rwx---r--", "rwx-----x"})
    void openAndRememberTakeAwayWhatTheFolderGrantsToGroupOrOthers(String wide) throws IOException {
        assumeTrue(posix(cache), "the file system has no POSIX permissions");
        Files.createDirectory(uploads());
        Files.setPosixFilePermissions(uploads(), PosixFilePermissions.fromString(wide));

        store().open(Duration.ZERO).orElseThrow().close();

        assertThat(mode(uploads())).isEqualTo("rwx------");

        Files.setPosixFilePermissions(uploads(), PosixFilePermissions.fromString(wide));

        store().remember(G1);

        assertThat(mode(uploads())).isEqualTo("rwx------");
        assertThat(onlyNewFile()).hasContent(file(null, G1_JSON));
    }

    // The lock

    @Test
    void aFreeLockIsTakenAtTheFirstTry() throws IOException {
        try (GapStore.Session session = store().open(GapStore.LOCK_WAIT).orElseThrow()) {
            assertThat(session.pending()).isEmpty();
        }
        assertThat(sleeper.waits).isEmpty();
    }

    @Test
    void aBusyLockIsTriedOnceThenAfterEach100MsWaitAndTheStoreGivesUp() throws IOException {
        try (FileChannel other = lockChannel(ID)) {
            other.lock();

            assertThat(store().open(Duration.ofMillis(300))).isEmpty();
        }
        assertThat(sleeper.waits).containsExactly(Duration.ofMillis(100), Duration.ofMillis(100),
                Duration.ofMillis(100));
    }

    @Test
    void theFourthTryOfA300MsWaitComesAfterTheThirdWait() throws IOException {
        try (FileChannel other = lockChannel(ID)) {
            FileLock held = other.lock();
            sleeper.onWait = () -> {
                if (sleeper.waits.size() == 3) {
                    release(held);
                }
            };

            try (GapStore.Session session = store().open(Duration.ofMillis(300)).orElseThrow()) {
                assertThat(session.pending()).isEmpty();
            }
        }
        assertThat(sleeper.waits).hasSize(3);
    }

    @Test
    void aWaitShorterThan100MsTriesOnceAndNeverSleeps() throws IOException {
        try (FileChannel other = lockChannel(ID)) {
            other.lock();

            assertThat(store().open(Duration.ZERO)).isEmpty();
            assertThat(store().open(Duration.ofMillis(99))).isEmpty();
            assertThat(store().open(Duration.ofMillis(-500))).isEmpty();
        }
        assertThat(sleeper.waits).isEmpty();
    }

    @Test
    void theTriesAreCountedInWhole100MsSteps() throws IOException {
        try (FileChannel other = lockChannel(ID)) {
            other.lock();

            assertThat(store().open(Duration.ofMillis(250))).isEmpty();
        }
        assertThat(sleeper.waits).hasSize(2);
    }

    @Test
    void anOpenSessionMakesTheLockBusyForAnotherStoreOfTheSameKey() throws IOException {
        try (GapStore.Session first = open()) {
            assertThat(store().open(Duration.ZERO)).isEmpty();
            assertThat(first.pending()).isEmpty();
        }
    }

    @Test
    void closeReleasesTheLockAndKeepsTheLockFile() throws IOException {
        GapStore.Session session = open();

        session.close();
        session.close();

        assertThat(uploads().resolve("gaps-" + ID + ".lock")).exists();
        try (GapStore.Session again = store().open(Duration.ZERO).orElseThrow()) {
            assertThat(again.pending()).isEmpty();
        }
    }

    @Test
    void aClosedSessionRefusesToWrite() throws IOException {
        GapStore.Session session = open();
        session.close();

        assertThatThrownBy(() -> session.removeFirst(0)).isInstanceOf(IllegalStateException.class)
                .hasMessage("the session is closed");
        assertThatThrownBy(() -> session.recordService(SERVICE)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> session.setAside(List.of())).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(session::adopt).isInstanceOf(IllegalStateException.class);
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void aLockHeldByAnotherProcessIsBusyUntilThatProcessLetsGo() throws IOException, InterruptedException {
        Files.createDirectories(uploads());
        Path lockFile = uploads().resolve("gaps-" + ID + ".lock");
        String java = ProcessHandle.current().info().command()
                .orElseGet(() -> Path.of(System.getProperty("java.home"), "bin", "java").toString());
        Process holder = new ProcessBuilder(java, "-cp", System.getProperty("java.class.path"),
                LockHolder.class.getName(), lockFile.toString())
                .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try {
            BufferedReader out = holder.inputReader();
            assertThat(out.readLine()).isEqualTo("locked");

            assertThat(store().open(Duration.ofMillis(300))).isEmpty();
            assertThat(sleeper.waits).containsExactly(Duration.ofMillis(100), Duration.ofMillis(100),
                    Duration.ofMillis(100));

            holder.getOutputStream().close();
            assertThat(holder.waitFor(30, TimeUnit.SECONDS)).isTrue();
            assertThat(holder.exitValue()).isZero();

            try (GapStore.Session session = store().open(Duration.ZERO).orElseThrow()) {
                assertThat(session.usable()).isTrue();
            }
        } finally {
            holder.destroyForcibly();
        }
    }

    @Test
    void aLockPathThatIsAFolderMakesOpenFail() throws IOException {
        Path lockFile = Files.createDirectories(uploads().resolve("gaps-" + ID + ".lock"));

        assertThatThrownBy(() -> store().open(Duration.ZERO))
                .isInstanceOf(IOException.class)
                .hasMessage(lockFile + " is not a regular file");
        assertThat(lockFile).isEmptyDirectory();
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void aLockPathThatIsAFifoMakesOpenFailAtOnceInsteadOfBlocking() throws IOException, InterruptedException {
        Files.createDirectories(uploads());
        Path lockFile = uploads().resolve("gaps-" + ID + ".lock");
        mkfifo(lockFile);

        // Opening a FIFO for writing waits for a reader; the store checks the lock file before it opens it.
        assertThatThrownBy(() -> store().open(Duration.ZERO))
                .isInstanceOf(IOException.class)
                .hasMessage(lockFile + " is not a regular file");
        assertThat(Files.isRegularFile(lockFile, LinkOption.NOFOLLOW_LINKS)).isFalse();
    }

    @Test
    void aLockFileOfAnotherUserMakesOpenFail() throws IOException {
        assumeTrue(posix(cache), "the file system has no POSIX owners");
        open().close();
        Path lockFile = uploads().resolve("gaps-" + ID + ".lock");

        assertThatThrownBy(() -> storeWhereAnotherUserOwns(lockFile).open(Duration.ZERO))
                .isInstanceOf(IOException.class)
                .hasMessage(lockFile + " belongs to another user");
    }

    // Opening: reading and merging

    @Test
    void withoutFilesASessionHasNoGapsNoServiceAndNoNotes() throws IOException {
        try (GapStore.Session session = open()) {
            assertThat(session.usable()).isTrue();
            assertThat(session.pending()).isEmpty();
            assertThat(session.service()).isNull();
            assertThat(session.notes()).isEmpty();
        }
        assertThat(names()).containsExactly("gaps-" + ID + ".lock");
    }

    @Test
    void openReadsTheServiceAndTheGapsOfTheMainFile() throws IOException {
        write("gaps-" + ID + ".json", file(SERVICE, G1_JSON, G2_JSON));

        try (GapStore.Session session = open()) {
            assertThat(session.service()).isEqualTo(SERVICE);
            assertThat(session.pending()).containsExactly(G1, G2);
            assertThat(session.notes()).isEmpty();
        }
    }

    @Test
    void openMergesTheNewFilesIntoTheMainFileOldestFirstAndDeletesThem() throws IOException {
        write("gaps-" + ID + ".json", file(null, G2_JSON));
        store().remember(G3);
        store().remember(G1);

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).containsExactly(G1, G2, G3);
            assertThat(session.notes()).isEmpty();
        }

        assertThat(main(ID)).hasContent(file(null, G1_JSON, G2_JSON, G3_JSON));
        assertThat(names()).containsExactly("gaps-" + ID + ".json", "gaps-" + ID + ".lock");
    }

    @Test
    void equalGapsAreKeptOnceAndGapsOfTheSameInstantKeepTheOrderTheyWereReadIn() throws IOException {
        Instant noon = Instant.parse("2026-11-17T12:00:00Z");
        Gap a = new Gap(noon, "production", "deploy", null, GapReason.NETWORK);
        Gap b = new Gap(noon, "staging", "deploy", null, GapReason.NETWORK);
        Gap c = new Gap(noon, "qa", "deploy", null, GapReason.NETWORK);
        write("gaps-" + ID + ".json", file(null, entry(b), entry(a), entry(b)));
        write("gaps-" + ID + ".new-1-x.json", file(null, entry(a), entry(c)));
        write("gaps-" + ID + ".new-2-x.json", file(null, G1_JSON));

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).containsExactly(G1, b, a, c);
        }
        assertThat(main(ID)).hasContent(file(null, G1_JSON, entry(b), entry(a), entry(c)));
    }

    @Test
    void openKeepsTheNewest1000GapsAndNotesHowManyOfTheOldestItDropped() throws IOException {
        List<Gap> gaps = new ArrayList<>();
        List<String> entries = new ArrayList<>();
        for (int i = 0; i < 1001; i++) {
            Gap gap = new Gap(Instant.parse("2026-01-01T00:00:00Z").plusSeconds(i), "production", "deploy", null,
                    GapReason.NETWORK);
            gaps.add(gap);
            entries.add(entry(gap));
        }
        write("gaps-" + ID + ".json", file(null, entries.toArray(String[]::new)));
        store().remember(G1);

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).hasSize(1000);
            assertThat(session.pending().getFirst()).isEqualTo(gaps.get(2));
            assertThat(session.pending().getLast()).isEqualTo(G1);
            assertThat(session.notes())
                    .containsExactly("Kept the newest 1000 remembered failures and dropped the 2 oldest.");
        }
        try (GapStore.Session again = open()) {
            assertThat(again.pending()).hasSize(1000);
            assertThat(again.notes()).isEmpty();
        }
    }

    @Test
    void aMainFileThatNeedsNoChangeIsNotWritten() throws IOException {
        String pretty = "{\n  \"v\": 1,\n  \"gaps\": [\n    " + G1_JSON + "\n  ]\n}\n";
        write("gaps-" + ID + ".json", pretty);

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).containsExactly(G1);
        }
        assertThat(main(ID)).hasContent(pretty);
    }

    @Test
    void anInstantIsReadAsTheContractAllowsAndKeptToTheMillisecond() throws IOException {
        write("gaps-" + ID + ".json", json("{'v':1,'gaps':["
                + "{'failedAt':'2026-11-17T09:00:00Z','environment':'production','event':'deploy','reason':'other'},"
                + "{'failedAt':'2026-11-17T09:00:01.5Z','environment':'production','event':'deploy','reason':'other'},"
                + "{'failedAt':'2026-11-17T09:00:02.123456789Z','environment':'production','event':'deploy',"
                + "'reason':'other'}]}"));

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).extracting(Gap::failedAt).containsExactly(
                    Instant.parse("2026-11-17T09:00:00Z"), Instant.parse("2026-11-17T09:00:01.500Z"),
                    Instant.parse("2026-11-17T09:00:02.123Z"));
            session.recordService(SERVICE);
        }
        assertThat(Files.readString(main(ID))).contains("\"2026-11-17T09:00:00.000Z\"", "\"2026-11-17T09:00:01.500Z\"",
                "\"2026-11-17T09:00:02.123Z\"");
    }

    // Opening: entries that are dropped

    @ParameterizedTest
    @ValueSource(strings = {
            "{'failedAt':'2026-02-30T10:00:00.000Z','environment':'prod','event':'deploy','reason':'other'}",
            "{'failedAt':'2026-11-17T24:30:00.000Z','environment':'prod','event':'deploy','reason':'other'}",
            "{'failedAt':'2026-11-17T09:00:00.000+00:00','environment':'prod','event':'deploy','reason':'other'}",
            "{'failedAt':'2026-11-17 09:00:00.000Z','environment':'prod','event':'deploy','reason':'other'}",
            "{'failedAt':'2026-11-17T09:00:00.0000000000Z','environment':'prod','event':'deploy','reason':'other'}",
            "{'failedAt':'9999-12-31T24:00:00Z','environment':'prod','event':'deploy','reason':'other'}",
            "{'failedAt':1,'environment':'prod','event':'deploy','reason':'other'}",
            "{'environment':'prod','event':'deploy','reason':'other'}",
            "{'failedAt':'2026-11-17T09:00:00Z','environment':'Prod','event':'deploy','reason':'other'}",
            "{'failedAt':'2026-11-17T09:00:00Z','environment':'','event':'deploy','reason':'other'}",
            "{'failedAt':'2026-11-17T09:00:00Z','environment':['prod'],'event':'deploy','reason':'other'}",
            "{'failedAt':'2026-11-17T09:00:00Z','environment':'prod','event':'ship','reason':'other'}",
            "{'failedAt':'2026-11-17T09:00:00Z','environment':'prod','reason':'other'}",
            VALID_START + "'commit':'ABCDEF1','reason':'other'}",
            VALID_START + "'commit':'abcdef','reason':'other'}",
            VALID_START + "'commit':null,'reason':'other'}",
            VALID_START + "'commit':1234567,'reason':'other'}",
            VALID_START + "'reason':'internal'}",
            VALID_START + "'reason':'NETWORK'}",
            VALID_START + "'reason':null}",
            VALID_START + "'reason':1}",
            "{'failedAt':'2026-11-17T09:00:00Z','environment':'prod','event':'deploy'}",
            VALID_START + "'reason':'other','note':'x'}",
            "{}",
            "1",
            "'gap'",
            "null",
            "[]",
            "true"})
    void anEntryThatCannotBeUsedIsDroppedWithANoteAndTheFileIsWrittenWithoutIt(String entry) throws IOException {
        write("gaps-" + ID + ".json", "{\"v\":1,\"gaps\":[" + G1_JSON + "," + json(entry) + "]}");

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).containsExactly(G1);
            assertThat(session.notes()).containsExactly(dropped(main(ID), "1 entry"));
        }
        assertThat(main(ID)).hasContent(file(null, G1_JSON));
    }

    @Test
    void eachFileWithEntriesThatAreDroppedGetsOneNoteWithItsCount() throws IOException {
        String bad = json("{'failedAt':'2026-02-30T10:00:00.000Z','environment':'production','event':'deploy',"
                + "'reason':'network'}");
        write("gaps-" + ID + ".json", file(SERVICE, G1_JSON, bad, "7"));
        Path newFile = write("gaps-" + ID + ".new-1-x.json", file(null, bad, G2_JSON));

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).containsExactly(G1, G2);
            assertThat(session.notes()).containsExactly(dropped(main(ID), "2 entries"), dropped(newFile, "1 entry"));
        }
        assertThat(main(ID)).hasContent(file(SERVICE, G1_JSON, G2_JSON));
    }

    @Test
    void aFileWhoseEntriesAreAllDroppedAndThatHasNoServiceIsDeleted() throws IOException {
        write("gaps-" + ID + ".json", file(null, "1", "2"));

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).isEmpty();
            assertThat(session.notes()).containsExactly(dropped(main(ID), "2 entries"));
        }
        assertThat(main(ID)).doesNotExist();
    }

    // Opening: files that are renamed or left in place

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "not json",
            "{'v':1,'gaps':[]",
            "{'v':1,'gaps':[]} {}",
            "{'v':1,'gaps':[]}x",
            "{'v':1,'v':1,'gaps':[]}",
            "{'v':1,'gaps':[{'failedAt':'2026-11-17T09:00:00Z','failedAt':'2026-11-17T09:00:00Z'}]}",
            "[]",
            "null",
            "1",
            "'v'",
            "{'gaps':[]}",
            "{'v':'1','gaps':[]}",
            "{'v':1.0,'gaps':[]}",
            "{'v':0,'gaps':[]}",
            "{'v':-1,'gaps':[]}",
            "{'v':null,'gaps':[]}",
            "{'v':1}",
            "{'v':1,'gaps':{}}",
            "{'v':1,'gaps':null}",
            "{'v':1,'service':'not-a-uuid','gaps':[]}",
            "{'v':1,'service':'0B0A0C0D-1E2F-4A5B-8C9D-0E1F2A3B4C5D','gaps':[]}",
            "{'v':1,'service':null,'gaps':[]}",
            "{'v':1,'service':1,'gaps':[]}",
            "{'v':1,'gaps':[],'note':'x'}"})
    void aMainFileThatIsNotVersion1sShapeIsRenamedAndTheRunGoesOnWithoutIt(String content) throws IOException {
        Path main = write("gaps-" + ID + ".json", json(content));
        byte[] before = Files.readAllBytes(main);
        store().remember(G1);
        Path renamed = uploads().resolve("gaps-" + ID + ".unreadable-" + MILLIS + ".json");

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).containsExactly(G1);
            assertThat(session.service()).isNull();
            assertThat(session.notes()).containsExactly(renamed(main, renamed));
        }
        assertThat(renamed).hasBinaryContent(before);
        assertThat(main).hasContent(file(null, G1_JSON));
    }

    @Test
    void aFileOfExactly1MiBIsReadAndALargerOneIsRenamed() throws IOException {
        String start = file(null, G1_JSON);
        String exact = start + " ".repeat(1024 * 1024 - start.length());
        write("gaps-" + ID + ".json", exact);

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).containsExactly(G1);
            assertThat(session.notes()).isEmpty();
        }

        write("gaps-" + ID + ".json", exact + " ");
        try (GapStore.Session session = open()) {
            assertThat(session.pending()).isEmpty();
            assertThat(session.notes()).containsExactly(
                    renamed(main(ID), uploads().resolve("gaps-" + ID + ".unreadable-" + MILLIS + ".json")));
        }
    }

    @Test
    void anUnreadableNewFileIsRenamedToAnUnreadableNameOfItsOwn() throws IOException {
        write("gaps-" + ID + ".json", "not json");
        Path bad = write("gaps-" + ID + ".new-1-x.json", "{");
        store().remember(G1);

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).containsExactly(G1);
            assertThat(session.notes()).containsExactly(
                    renamed(main(ID), uploads().resolve("gaps-" + ID + ".unreadable-" + MILLIS + ".json")),
                    renamed(bad, uploads().resolve("gaps-" + ID + ".unreadable-" + (MILLIS + 1) + ".json")));
        }
        assertThat(names()).containsExactly("gaps-" + ID + ".json", "gaps-" + ID + ".lock",
                "gaps-" + ID + ".unreadable-" + MILLIS + ".json",
                "gaps-" + ID + ".unreadable-" + (MILLIS + 1) + ".json");
        assertThat(uploads().resolve("gaps-" + ID + ".unreadable-" + (MILLIS + 1) + ".json")).hasContent("{");
    }

    @Test
    void anEmptyNewFileIsUnreadableBecauseRememberNeverShowsOneHalfWritten() throws IOException {
        Path empty = write("gaps-" + ID + ".new-1-x.json", "");
        Path renamed = uploads().resolve("gaps-" + ID + ".unreadable-" + MILLIS + ".json");

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).isEmpty();
            assertThat(session.notes()).containsExactly(renamed(empty, renamed));
        }
        assertThat(renamed).isEmptyFile();
        assertThat(empty).doesNotExist();
    }

    @Test
    void aNewFileFromANewerVersionOrThatIsNotARegularFileIsLeftInPlace() throws IOException {
        Path newer = write("gaps-" + ID + ".new-1-x.json", "{\"v\":2}");
        Path folder = Files.createDirectory(uploads().resolve("gaps-" + ID + ".new-2-x.json"));
        store().remember(G1);

        try (GapStore.Session session = open()) {
            assertThat(session.pending()).containsExactly(G1);
            assertThat(session.notes()).containsExactly(
                    "Left " + newer + " in place: a newer version of witnyx wrote it.",
                    "Left " + folder + " in place: it is not a regular file.");
        }
        assertThat(newer).hasContent("{\"v\":2}");
        assertThat(folder).isDirectory();
    }

    @Test
    void aMainFileFromANewerVersionIsLeftInPlaceAndTheSessionChangesNothing() throws IOException {
        String newer = "{\"v\":2,\"service\":\"" + SERVICE + "\",\"gaps\":\"kept as it is\"}";
        write("gaps-" + ID + ".json", newer);
        store().remember(G1);
        Path newFile = onlyNewFile();
        write("gaps-" + OTHER_ID + ".json", file(SERVICE, G2_JSON));

        try (GapStore.Session session = open()) {
            assertThat(session.usable()).isFalse();
            assertThat(session.pending()).isEmpty();
            assertThat(session.service()).isNull();
            assertThat(session.notes()).containsExactly(
                    "Left " + main(ID) + " in place: a newer version of witnyx wrote it." + UNTOUCHED);

            session.removeFirst(1);
            session.recordService(SERVICE);
            assertThat(session.setAside(List.of(0))).isNull();
            assertThat(session.adopt()).isZero();
        }

        assertThat(main(ID)).hasBinaryContent(newer.getBytes(UTF_8));
        assertThat(newFile).hasContent(file(null, G1_JSON));
        assertThat(main(OTHER_ID)).hasContent(file(SERVICE, G2_JSON));
        assertThat(names()).containsExactly("gaps-" + OTHER_ID + ".json", "gaps-" + ID + ".json",
                "gaps-" + ID + ".lock", newFile.getFileName().toString());
    }

    @Test
    void aMainFileThatIsNotARegularFileIsLeftInPlaceAndTheSessionChangesNothing() throws IOException {
        Files.createDirectories(main(ID));
        store().remember(G1);

        try (GapStore.Session session = open()) {
            assertThat(session.usable()).isFalse();
            assertThat(session.pending()).isEmpty();
            assertThat(session.notes())
                    .containsExactly("Left " + main(ID) + " in place: it is not a regular file." + UNTOUCHED);
            session.recordService(SERVICE);
        }
        assertThat(main(ID)).isEmptyDirectory();
        assertThat(onlyNewFile()).hasContent(file(null, G1_JSON));
    }

    @Test
    void aMainFileThatIsASymbolicLinkIsLeftInPlaceAndNotFollowed() throws IOException {
        Path target = Files.writeString(cache.resolve("elsewhere.json"), file(null, G1_JSON));
        Files.createDirectories(uploads());
        try {
            Files.createSymbolicLink(main(ID), target);
        } catch (UnsupportedOperationException | IOException e) {
            assumeTrue(false, "symbolic links cannot be made here");
        }

        try (GapStore.Session session = open()) {
            assertThat(session.usable()).isFalse();
            assertThat(session.pending()).isEmpty();
            assertThat(session.notes())
                    .containsExactly("Left " + main(ID) + " in place: it is not a regular file." + UNTOUCHED);
            session.recordService(SERVICE);
        }
        assertThat(Files.isSymbolicLink(main(ID))).isTrue();
        assertThat(target).hasContent(file(null, G1_JSON));
    }

    // Opening: files someone else put there

    @Test
    void aNewFileOfAnotherUserIsLeftInPlaceAndNeverRead() throws IOException {
        assumeTrue(posix(cache), "the file system has no POSIX owners");
        store().remember(G1);
        Path planted = write("gaps-" + ID + ".new-1-x.json", file(null, G2_JSON));

        try (GapStore.Session session = storeWhereAnotherUserOwns(planted).open(Duration.ZERO).orElseThrow()) {
            assertThat(session.usable()).isTrue();
            assertThat(session.pending()).containsExactly(G1);
            assertThat(session.notes()).containsExactly("Left " + planted + " in place: it belongs to another user.");
        }
        assertThat(planted).hasContent(file(null, G2_JSON));
        assertThat(main(ID)).hasContent(file(null, G1_JSON));
    }

    @Test
    void aMainFileOfAnotherUserIsLeftInPlaceAndTheSessionIsNotUsable() throws IOException {
        assumeTrue(posix(cache), "the file system has no POSIX owners");
        write("gaps-" + ID + ".json", file(SERVICE, G1_JSON));
        store().remember(G2);
        Path newFile = onlyNewFile();

        try (GapStore.Session session = storeWhereAnotherUserOwns(main(ID)).open(Duration.ZERO).orElseThrow()) {
            assertThat(session.usable()).isFalse();
            assertThat(session.pending()).isEmpty();
            assertThat(session.service()).isNull();
            assertThat(session.notes())
                    .containsExactly("Left " + main(ID) + " in place: it belongs to another user." + UNTOUCHED);

            session.recordService(SERVICE);
            session.removeFirst(1);
        }
        assertThat(main(ID)).hasContent(file(SERVICE, G1_JSON));
        assertThat(newFile).hasContent(file(null, G2_JSON));
    }

    // Writing

    @Test
    void theMainFileIsCompactWithItsMembersInTheFormatsOrder() throws IOException {
        store().remember(G2);
        store().remember(G1);

        try (GapStore.Session session = open()) {
            session.recordService(SERVICE);
        }

        assertThat(main(ID)).hasContent("{\"v\":1,\"service\":\"0b0a0c0d-1e2f-4a5b-8c9d-0e1f2a3b4c5d\",\"gaps\":["
                + "{\"failedAt\":\"2026-11-17T09:00:00.000Z\",\"environment\":\"production\",\"event\":\"deploy\","
                + "\"commit\":\"abcdef1\",\"reason\":\"network\"},"
                + "{\"failedAt\":\"2026-11-17T09:30:00.500Z\",\"environment\":\"staging\",\"event\":\"release\","
                + "\"reason\":\"rate_limited\"}]}");
        assertThat(names()).containsExactly("gaps-" + ID + ".json", "gaps-" + ID + ".lock");
    }

    @Test
    void removeFirstRemovesTheOldestGapsAndWritesTheRest() throws IOException {
        write("gaps-" + ID + ".json", file(SERVICE, G1_JSON, G2_JSON, G3_JSON));

        try (GapStore.Session session = open()) {
            session.removeFirst(0);
            assertThat(session.pending()).containsExactly(G1, G2, G3);

            session.removeFirst(2);

            assertThat(session.pending()).containsExactly(G3);
        }
        assertThat(main(ID)).hasContent(file(SERVICE, G3_JSON));
        assertThat(names()).containsExactly("gaps-" + ID + ".json", "gaps-" + ID + ".lock");
    }

    @Test
    void removeFirstRefusesACountOutsideThePendingGaps() throws IOException {
        write("gaps-" + ID + ".json", file(null, G1_JSON, G2_JSON, G3_JSON));

        try (GapStore.Session session = open()) {
            assertThatThrownBy(() -> session.removeFirst(-1)).isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("count is negative: -1");
            assertThatThrownBy(() -> session.removeFirst(4)).isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("count is more than the 3 pending failures: 4");
            assertThat(session.pending()).containsExactly(G1, G2, G3);
        }
        assertThat(main(ID)).hasContent(file(null, G1_JSON, G2_JSON, G3_JSON));
    }

    @Test
    void removingTheLastGapOfAKeyWithoutAServiceDeletesTheMainFile() throws IOException {
        write("gaps-" + ID + ".json", file(null, G1_JSON));

        try (GapStore.Session session = open()) {
            session.removeFirst(1);

            assertThat(session.pending()).isEmpty();
        }
        assertThat(names()).containsExactly("gaps-" + ID + ".lock");
    }

    @Test
    void removingTheLastGapOfAKeyWithAServiceKeepsTheService() throws IOException {
        write("gaps-" + ID + ".json", file(SERVICE, G1_JSON));

        try (GapStore.Session session = open()) {
            session.removeFirst(1);
        }
        assertThat(main(ID)).hasContent("{\"v\":1,\"service\":\"" + SERVICE + "\",\"gaps\":[]}");
        try (GapStore.Session session = open()) {
            assertThat(session.service()).isEqualTo(SERVICE);
            assertThat(session.pending()).isEmpty();
        }
    }

    @Test
    void recordServiceWritesTheServiceAndKeepsTheGaps() throws IOException {
        store().remember(G1);

        try (GapStore.Session session = open()) {
            session.recordService(SERVICE);

            assertThat(session.service()).isEqualTo(SERVICE);
            assertThat(session.pending()).containsExactly(G1);
        }
        assertThat(main(ID)).hasContent(file(SERVICE, G1_JSON));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "0B0A0C0D-1E2F-4A5B-8C9D-0E1F2A3B4C5D",
            "0b0a0c0d1e2f4a5b8c9d0e1f2a3b4c5d",
            "{0b0a0c0d-1e2f-4a5b-8c9d-0e1f2a3b4c5d}",
            "0b0a0c0d-1e2f-4a5b-8c9d-0e1f2a3b4c5d\n",
            " 0b0a0c0d-1e2f-4a5b-8c9d-0e1f2a3b4c5d",
            "0b0a0c0d-1e2f-4a5b-8c9d-0e1f2a3b4c5"})
    void recordServiceRefusesAnythingButAUuidInLowercaseHex(String service) throws IOException {
        try (GapStore.Session session = open()) {
            assertThatThrownBy(() -> session.recordService(service)).isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("service is not a UUID in lowercase hex");
            assertThat(session.service()).isNull();
        }
        assertThat(main(ID)).doesNotExist();
    }

    // Setting refused gaps aside

    @Test
    void setAsideMovesOnlyTheChosenEntriesToARefusedFile() throws IOException {
        write("gaps-" + ID + ".json", file(SERVICE, G1_JSON, G2_JSON, G3_JSON));
        Path expected = uploads().resolve("gaps-" + ID + ".refused-" + MILLIS + ".json");

        try (GapStore.Session session = open()) {
            assertThat(session.setAside(List.of(1))).isEqualTo(expected);

            assertThat(session.pending()).containsExactly(G1, G3);
            assertThat(session.notes())
                    .containsExactly("Set aside 1 remembered failure that the service refused, in " + expected + ".");
        }
        assertThat(expected).hasContent(file(null, G2_JSON));
        assertThat(main(ID)).hasContent(file(SERVICE, G1_JSON, G3_JSON));
        assertThat(names()).containsExactly("gaps-" + ID + ".json", "gaps-" + ID + ".lock",
                "gaps-" + ID + ".refused-" + MILLIS + ".json");
    }

    @Test
    void setAsideOfEveryIndexMovesTheWholeBatchAndARepeatedIndexCountsOnce() throws IOException {
        write("gaps-" + ID + ".json", file(null, G1_JSON, G2_JSON, G3_JSON));

        try (GapStore.Session session = open()) {
            Path aside = session.setAside(List.of(2, 0, 1, 0));

            assertThat(aside).hasContent(file(null, G1_JSON, G2_JSON, G3_JSON));
            assertThat(session.pending()).isEmpty();
            assertThat(session.notes())
                    .containsExactly("Set aside 3 remembered failures that the service refused, in " + aside + ".");
        }
        assertThat(main(ID)).doesNotExist();
    }

    @Test
    void aSecondSetAsideInTheSameMillisecondTakesTheNextName() throws IOException {
        write("gaps-" + ID + ".json", file(null, G1_JSON, G2_JSON, G3_JSON));

        try (GapStore.Session session = open()) {
            assertThat(session.setAside(List.of(0))).hasFileName("gaps-" + ID + ".refused-" + MILLIS + ".json");
            assertThat(session.setAside(List.of(0))).hasFileName("gaps-" + ID + ".refused-" + (MILLIS + 1) + ".json");

            assertThat(session.pending()).containsExactly(G3);
        }
    }

    @Test
    void setAsideRefusesAnIndexOutsideThePendingGapsAndChangesNothing() throws IOException {
        write("gaps-" + ID + ".json", file(null, G1_JSON, G2_JSON, G3_JSON));

        try (GapStore.Session session = open()) {
            assertThatThrownBy(() -> session.setAside(List.of(0, 3))).isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("no pending failure has the index 3");
            assertThatThrownBy(() -> session.setAside(List.of(-1))).isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("no pending failure has the index -1");
            assertThat(session.pending()).containsExactly(G1, G2, G3);
        }
        assertThat(names()).containsExactly("gaps-" + ID + ".json", "gaps-" + ID + ".lock");
    }

    @Test
    void setAsideOfNoIndexWritesNothingAndReturnsNull() throws IOException {
        write("gaps-" + ID + ".json", file(null, G1_JSON));

        try (GapStore.Session session = open()) {
            assertThat(session.setAside(List.of())).isNull();
            assertThat(session.notes()).isEmpty();
        }
        assertThat(names()).containsExactly("gaps-" + ID + ".json", "gaps-" + ID + ".lock");
    }

    // Taking over another key's gaps

    @Test
    void adoptTakesOverTheGapsOfAnotherKeyOfTheSameService() throws IOException {
        write("gaps-" + OTHER_ID + ".json", file(SERVICE, G1_JSON));
        store(OTHER_KEY).remember(G2);
        String thirdId = GapStore.id(THIRD_KEY);
        write("gaps-" + thirdId + ".json", file(OTHER_SERVICE, G1_JSON));
        store().remember(G3);

        try (GapStore.Session session = open()) {
            session.recordService(SERVICE);

            assertThat(session.adopt()).isEqualTo(2);

            assertThat(session.pending()).containsExactly(G1, G2, G3);
            assertThat(session.notes()).containsExactly("Took over 2 remembered failures of another key of the same "
                    + "service, from " + main(OTHER_ID) + ".");
        }
        assertThat(main(ID)).hasContent(file(SERVICE, G1_JSON, G2_JSON, G3_JSON));
        assertThat(main(OTHER_ID)).hasContent(file(SERVICE));
        assertThat(main(thirdId)).hasContent(file(OTHER_SERVICE, G1_JSON));
        assertThat(names()).containsExactlyInAnyOrder("gaps-" + ID + ".json", "gaps-" + ID + ".lock",
                "gaps-" + OTHER_ID + ".json", "gaps-" + OTHER_ID + ".lock", "gaps-" + thirdId + ".json");
        try (GapStore.Session other = store(OTHER_KEY).open(Duration.ZERO).orElseThrow()) {
            assertThat(other.service()).isEqualTo(SERVICE);
            assertThat(other.pending()).isEmpty();
        }
    }

    @Test
    void adoptSkipsAnotherKeyWhoseLockIsBusy() throws IOException {
        write("gaps-" + OTHER_ID + ".json", file(SERVICE, G1_JSON));

        try (FileChannel other = lockChannel(OTHER_ID)) {
            other.lock();
            try (GapStore.Session session = open()) {
                session.recordService(SERVICE);

                assertThat(session.adopt()).isZero();

                assertThat(session.pending()).isEmpty();
                assertThat(session.notes()).containsExactly(
                        "Skipped the remembered failures in " + main(OTHER_ID) + ": another upload is using them.");
            }
        }
        assertThat(main(OTHER_ID)).hasContent(file(SERVICE, G1_JSON));
        assertThat(sleeper.waits).isEmpty();
    }

    @Test
    void adoptLeavesGapFilesOfAnotherUserInPlace() throws IOException {
        assumeTrue(posix(cache), "the file system has no POSIX owners");
        write("gaps-" + OTHER_ID + ".json", file(SERVICE, G1_JSON));
        Path plantedNew = write("gaps-" + OTHER_ID + ".new-1-x.json", file(null, G2_JSON));
        String thirdId = GapStore.id(THIRD_KEY);
        Path plantedMain = write("gaps-" + thirdId + ".json", file(SERVICE, G3_JSON));

        try (GapStore.Session session = storeWhereAnotherUserOwns(plantedNew, plantedMain).open(Duration.ZERO)
                .orElseThrow()) {
            session.recordService(SERVICE);

            assertThat(session.adopt()).isEqualTo(1);

            assertThat(session.pending()).containsExactly(G1);
            assertThat(session.notes()).containsExactly(
                    "Left " + plantedNew + " in place: it belongs to another user.",
                    "Took over 1 remembered failure of another key of the same service, from " + main(OTHER_ID) + ".",
                    "Left " + plantedMain + " in place: it belongs to another user.");
        }
        assertThat(main(OTHER_ID)).hasContent(file(SERVICE));
        assertThat(plantedNew).hasContent(file(null, G2_JSON));
        assertThat(plantedMain).hasContent(file(SERVICE, G3_JSON));
    }

    @Test
    void adoptSkipsAnotherKeyWhoseLockPathIsNotARegularFile() throws IOException {
        write("gaps-" + OTHER_ID + ".json", file(SERVICE, G1_JSON));
        Path otherLock = Files.createDirectories(uploads().resolve("gaps-" + OTHER_ID + ".lock"));

        try (GapStore.Session session = open()) {
            session.recordService(SERVICE);

            assertThat(session.adopt()).isZero();

            assertThat(session.notes()).containsExactly("Skipped the remembered failures in " + main(OTHER_ID) + ": "
                    + otherLock + " is not a regular file.");
        }
        assertThat(main(OTHER_ID)).hasContent(file(SERVICE, G1_JSON));
    }

    @Test
    void adoptSkipsAnotherKeyWhoseLockFileBelongsToAnotherUser() throws IOException {
        assumeTrue(posix(cache), "the file system has no POSIX owners");
        write("gaps-" + OTHER_ID + ".json", file(SERVICE, G1_JSON));
        store(OTHER_KEY).open(Duration.ZERO).orElseThrow().close();
        Path otherLock = uploads().resolve("gaps-" + OTHER_ID + ".lock");

        try (GapStore.Session session = storeWhereAnotherUserOwns(otherLock).open(Duration.ZERO).orElseThrow()) {
            session.recordService(SERVICE);

            assertThat(session.adopt()).isZero();

            assertThat(session.notes()).containsExactly("Skipped the remembered failures in " + main(OTHER_ID) + ": "
                    + otherLock + " belongs to another user.");
        }
        assertThat(main(OTHER_ID)).hasContent(file(SERVICE, G1_JSON));
    }

    @Test
    void adoptDoesNothingWithoutAService() throws IOException {
        write("gaps-" + OTHER_ID + ".json", file(SERVICE, G1_JSON));

        try (GapStore.Session session = open()) {
            assertThat(session.adopt()).isZero();
            assertThat(session.notes()).isEmpty();
        }
        assertThat(main(OTHER_ID)).hasContent(file(SERVICE, G1_JSON));
        assertThat(names()).containsExactly("gaps-" + OTHER_ID + ".json", "gaps-" + ID + ".lock");
    }
}
