package com.witnyx.cli.upload;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.math.BigInteger;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.random.RandomGenerator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The memory of uploads the service did not record, the "gaps" (spec §9; Plan U ruling 6). Each key has a main file,
 * {@code gaps-<id>.json} in {@code <cache folder>/uploads}, which is read and changed only under the lock on
 * {@code gaps-<id>.lock}. A failure is added without the lock, in a new file of its own, so adding never waits for
 * another upload and is never lost because another upload holds the lock; the next {@link #open} merges those files
 * into the main file.
 *
 * <p>The folder must not be a symbolic link and, on a POSIX file system, must belong to the user this process creates
 * files as: anyone who can write it can make this CLI report failures that never happened, and can read the
 * environments and commits it holds. The store creates the folder with mode 0700 and every file with mode 0600, and
 * sets an existing folder that grants anything to group or others to 0700 (POSIX only). Every file it writes is
 * complete before it gets its name, so no reader sees one half-written.
 *
 * <p>Files someone else put in the folder while it was still open are not trusted (POSIX only). A gap file that
 * belongs to another user is left in place, with a note, and never read. A lock file that is not a regular file of
 * this process's user is never opened: opening a FIFO for writing would wait for a reader, past any deadline.
 *
 * <p>A store and its sessions are for one thread: the command opens one session, uses it and closes it. The lock keeps
 * two processes apart. Two sessions of one key in one JVM count as busy too, but on some systems closing a channel of
 * the lock file releases every lock this process holds on it (see {@link FileLock}), so a second {@link #open} of a key
 * whose session is still open would end that session's protection against other processes. The command never does
 * that; only tests do.
 */
public final class GapStore {

    public static final int MAX_PENDING = 1000;
    public static final Duration LOCK_WAIT = Duration.ofSeconds(10);

    /** At most this much of a gap file is read; 1,000 gaps of the longest values take about 200 KB. */
    static final int READ_CAP = 1024 * 1024;
    /** The wait between two tries of the lock. */
    static final Duration LOCK_STEP = Duration.ofMillis(100);
    /**
     * How many names a new file tries: new random hex for a remembered failure, the next millisecond for a file that is
     * renamed or set aside.
     */
    static final int NAME_TRIES = 8;
    /** A service UUID as the receipt gives it (Plan U ruling 8). */
    static final Pattern SERVICE = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    /**
     * The contract's instant. {@link Instant#parse} then refuses what this pattern lets through, such as 30 February.
     */
    private static final Pattern INSTANT =
            Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z");
    private static final Pattern MAIN_FILE = Pattern.compile("gaps-([0-9a-f]{16})\\.json");
    private static final Set<String> FILE_MEMBERS = Set.of("v", "service", "gaps");
    private static final Set<String> GAP_MEMBERS = Set.of("failedAt", "environment", "event", "commit", "reason");
    private static final Set<OpenOption> LOCK_OPTIONS =
            Set.of(StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
    private static final String FILE_MODE = "rw-------";
    private static final String FOLDER_MODE = "rwx------";
    private static final Set<PosixFilePermission> OWNER_ONLY = Set.of(PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE);
    private static final String FOREIGN = "it belongs to another user";
    private static final String UNTOUCHED =
            " This run reports none of the remembered failures and changes none of them.";
    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private final Path folder;
    private final String id;
    private final Clock clock;
    private final Sleeper sleeper;
    private final RandomGenerator random;
    private final Owners owners;
    private final boolean posix;
    private final boolean folderExisted;
    /** The user this process creates files as: the owner of the folder check's probe file. Null until then. */
    private UserPrincipal self;

    /**
     * A store for the failures of {@code key} below {@code cacheDir}. It keeps only the key's {@link #id}, never the
     * key. It touches no file until {@link #remember} or {@link #open}.
     */
    public GapStore(Path cacheDir, String key, Clock clock, Sleeper sleeper, RandomGenerator random) {
        this(cacheDir, key, clock, sleeper, random, path -> Files.getOwner(path, LinkOption.NOFOLLOW_LINKS));
    }

    /**
     * As the public constructor, with the way a file's owner is read. The public constructor reads it from the file
     * system; a test reports another user as the folder's owner.
     */
    GapStore(Path cacheDir, String key, Clock clock, Sleeper sleeper, RandomGenerator random, Owners owners) {
        this.folder = Objects.requireNonNull(cacheDir, "cacheDir").resolve("uploads");
        this.id = id(Objects.requireNonNull(key, "key"));
        this.clock = Objects.requireNonNull(clock, "clock");
        this.sleeper = Objects.requireNonNull(sleeper, "sleeper");
        this.random = Objects.requireNonNull(random, "random");
        this.owners = Objects.requireNonNull(owners, "owners");
        this.posix = folder.getFileSystem().supportedFileAttributeViews().contains("posix");
        this.folderExisted = Files.exists(folder, LinkOption.NOFOLLOW_LINKS);
    }

    /** The first 16 hex characters of the SHA-256 of {@code key} in UTF-8: the key's files are named after it. */
    public static String id(String key) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash, 0, 8);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is part of every Java runtime", e);
        }
    }

    /** {@code <cacheDir>/uploads}. */
    public Path folder() {
        return folder;
    }

    /** The key's main file, {@code <folder>/gaps-<id>.json}. */
    public Path file() {
        return folder.resolve(name(id, "json"));
    }

    /**
     * Whether anything was at {@link #folder} when this store was made. A runner whose folder is new in each run keeps
     * a failure only if the folder is kept between runs (ruling 11's memory sentence).
     */
    public boolean folderExisted() {
        return folderExisted;
    }

    /**
     * Remembers {@code gap} in a new file of its own, {@code gaps-<id>.new-<epoch millis>-<8 random hex>.json}, without
     * the lock, so it never waits for another upload. The gap is written to a temporary file in the folder, whose name
     * a reader skips, and then moved to that name in one step ({@link #publish}), so no reader sees it half-written and
     * it never replaces another failure. A name that is taken draws new hex, up to {@link #NAME_TRIES} names in all.
     * The next {@link #open} merges the file into the main file.
     *
     * @throws IllegalArgumentException when the contract would refuse {@code gap}: a refused gap fails every upload
     *                                  that carries it
     * @throws IOException              when the folder is refused, or the file cannot be written
     */
    public void remember(Gap gap) throws IOException {
        Objects.requireNonNull(gap, "gap");
        if (!UploadRules.validGap(gap)) {
            throw new IllegalArgumentException("the upload contract would refuse this gap");
        }
        ensureFolder();
        Path tmp = temporary(json(null, List.of(gap)));
        try {
            long millis = clock.millis();
            for (int i = 0; i < NAME_TRIES; i++) {
                String hex = HexFormat.of().toHexDigits(random.nextInt());
                if (publish(tmp, folder.resolve(name(id, "new-" + millis + "-" + hex + ".json")))) {
                    return;
                }
            }
            throw new IOException("every one of " + NAME_TRIES + " names drawn for a new file in " + folder
                    + " is taken");
        } catch (IOException | RuntimeException e) {
            deleteAfter(tmp, e);
            throw e;
        }
    }

    /**
     * Takes the key's lock and reads its gaps under it (ruling 6, "Opening the store"). The lock is tried once, then
     * once more after each wait of 100 ms, at most {@code wait / 100 ms} more times: the tries are counted, not timed.
     * A lock held by another process, or by another channel in this JVM ({@link OverlappingFileLockException}), is
     * busy. A negative {@code wait} counts as zero.
     *
     * @return the session, which holds the lock until it is closed; empty when the lock stayed busy
     * @throws IOException when the folder is refused, the lock file is not a regular file of this process's user or
     *                     cannot be opened, the folder cannot be listed, or a file that cannot be read cannot be
     *                     renamed either
     */
    public Optional<Session> open(Duration wait) throws IOException {
        Objects.requireNonNull(wait, "wait");
        ensureFolder();
        long moreTries = wait.isNegative() ? 0 : wait.toMillis() / LOCK_STEP.toMillis();
        Path lockFile = folder.resolve(name(id, "lock"));
        String problem = lockProblem(lockFile);
        if (problem != null) {
            throw new IOException(problem);
        }
        FileChannel channel = FileChannel.open(lockFile, LOCK_OPTIONS, mode(FILE_MODE));
        try {
            FileLock lock = tryLock(channel);
            for (long i = 0; lock == null && i < moreTries; i++) {
                pause();
                lock = tryLock(channel);
            }
            if (lock == null) {
                channel.close();
                return Optional.empty();
            }
            return Optional.of(load(channel, lock));
        } catch (IOException | RuntimeException | Error e) {
            try {
                channel.close();
            } catch (IOException suppressed) {
                e.addSuppressed(suppressed);
            }
            throw e;
        }
    }

    /**
     * The gaps of one key, read under its lock (interface 4). It holds the lock until {@link #close}. A session whose
     * main file was left in place (a newer {@code v}; a file that is not a regular file, belongs to another user or
     * could not be read) is not {@link #usable}: it has no pending gaps, and its write methods do nothing, so that file
     * is never changed. The notes it collects are fixed text with counts and paths; they cover the whole session, so
     * read them last.
     */
    public interface Session extends AutoCloseable {

        /** The gaps waiting to be reported, oldest first: valid, distinct, at most {@link #MAX_PENDING}. */
        List<Gap> pending();

        /** The service UUID recorded in the main file, or null. */
        String service();

        /**
         * Removes the {@code count} oldest pending gaps: the ones an upload carried that the service recorded.
         *
         * @throws IllegalArgumentException when {@code count} is negative or more than {@link #pending} holds
         */
        void removeFirst(int count) throws IOException;

        /**
         * Moves the pending gaps at {@code indexes} (a repeated index counts once) to a new file,
         * {@code gaps-<id>.refused-<epoch millis>.json}, a version 1 file without a service, and keeps the others.
         *
         * @return that file; null when {@code indexes} is empty or the session writes nothing
         * @throws IllegalArgumentException when an index is outside {@link #pending}
         */
        Path setAside(List<Integer> indexes) throws IOException;

        /**
         * Records the service's UUID in the main file, so that other keys of the service can find these gaps, and this
         * key can take over theirs ({@link #adopt}).
         *
         * @throws IllegalArgumentException when {@code service} is not a UUID in lowercase hex
         */
        void recordService(String service) throws IOException;

        /**
         * Takes over the gaps of every other key whose main file names {@link #service}: its gaps and its {@code .new-}
         * files join this key's pending gaps, merged as at {@link GapStore#open}; its main file keeps its service and
         * no gap. Each other key's lock is tried once; a busy one is skipped, with a note.
         *
         * @return how many gaps were taken from other keys' files; 0 when there is no service
         */
        int adopt() throws IOException;

        /** What the session found and did that the person should know, in order. */
        List<String> notes();

        /**
         * Whether the session read the main file and may change it. False when that file was left in place: then
         * {@link #pending} does not show what the file holds, and the upload document leaves out {@code gapsPending}.
         */
        boolean usable();

        /** Releases the lock and closes its channel. The lock file stays. */
        @Override
        void close() throws IOException;
    }

    /** What reading one gap file found. */
    private sealed interface Found {
    }

    /** There is no such file. */
    private record Missing() implements Found {
    }

    /** A file of version 1: its service or null, its usable gaps in file order, and how many entries were dropped. */
    private record Contents(String service, List<Gap> gaps, int dropped) implements Found {
    }

    /** Not JSON, not version 1's shape, or larger than {@link #READ_CAP}: renamed, and kept for a person to read. */
    private record Unreadable() implements Found {
    }

    /** A higher {@code v}, from a newer CLI: left in place for it. */
    private record Newer() implements Found {
    }

    /** Not a regular file, or an I/O error: left in place. {@code why} completes "Left FILE in place: ". */
    private record Failed(String why) implements Found {
    }

    /** A regular file of another user, on POSIX: left in place and never read. */
    private record Foreign() implements Found {
    }

    /** The gaps of one key's {@code .new-} files, and the files they came from, to delete once they are merged. */
    private record NewFiles(List<Gap> gaps, List<Path> files) {
    }

    private final class Opened implements Session {

        private final FileChannel channel;
        private final FileLock lock;
        private final boolean writes;
        private final List<String> notes;
        private String service;
        private List<Gap> pending;

        Opened(FileChannel channel, FileLock lock, boolean writes, String service, List<Gap> pending,
               List<String> notes) {
            this.channel = channel;
            this.lock = lock;
            this.writes = writes;
            this.service = service;
            this.pending = pending;
            this.notes = notes;
        }

        @Override
        public List<Gap> pending() {
            return pending;
        }

        @Override
        public String service() {
            return service;
        }

        @Override
        public void removeFirst(int count) throws IOException {
            if (count < 0) {
                throw new IllegalArgumentException("count is negative: " + count);
            }
            ensureOpen();
            if (!writes) {
                return;
            }
            if (count > pending.size()) {
                throw new IllegalArgumentException(
                        "count is more than the " + pending.size() + " pending failures: " + count);
            }
            if (count == 0) {
                return;
            }
            List<Gap> rest = List.copyOf(pending.subList(count, pending.size()));
            writeMain(file(), service, rest);
            pending = rest;
        }

        @Override
        public Path setAside(List<Integer> indexes) throws IOException {
            Objects.requireNonNull(indexes, "indexes");
            ensureOpen();
            if (!writes) {
                return null;
            }
            TreeSet<Integer> chosen = new TreeSet<>();
            for (Integer index : indexes) {
                if (index == null || index < 0 || index >= pending.size()) {
                    throw new IllegalArgumentException("no pending failure has the index " + index);
                }
                chosen.add(index);
            }
            if (chosen.isEmpty()) {
                return null;
            }
            List<Gap> refused = new ArrayList<>();
            List<Gap> rest = new ArrayList<>();
            for (int i = 0; i < pending.size(); i++) {
                (chosen.contains(i) ? refused : rest).add(pending.get(i));
            }
            // The refused file first: if writing the main file then fails, the gaps are in both, never in neither.
            Path tmp = temporary(json(null, refused));
            Path aside;
            try {
                aside = moveAside(tmp, id, "refused");
            } catch (IOException | RuntimeException e) {
                deleteAfter(tmp, e);
                throw e;
            }
            writeMain(file(), service, rest);
            pending = List.copyOf(rest);
            notes.add("Set aside " + plural(refused.size(), "remembered failure", "remembered failures")
                    + " that the service refused, in " + aside + ".");
            return aside;
        }

        @Override
        public void recordService(String service) throws IOException {
            Objects.requireNonNull(service, "service");
            if (!SERVICE.matcher(service).matches()) {
                throw new IllegalArgumentException("service is not a UUID in lowercase hex");
            }
            ensureOpen();
            if (!writes || service.equals(this.service)) {
                return;
            }
            writeMain(file(), service, pending);
            this.service = service;
        }

        @Override
        public int adopt() throws IOException {
            ensureOpen();
            if (!writes || service == null) {
                return 0;
            }
            Map<String, Path> others = new TreeMap<>();
            try (DirectoryStream<Path> files = Files.newDirectoryStream(folder, "gaps-*.json")) {
                for (Path file : files) {
                    Matcher main = MAIN_FILE.matcher(file.getFileName().toString());
                    if (main.matches() && !main.group(1).equals(id)) {
                        others.put(main.group(1), file);
                    }
                }
            }
            int taken = 0;
            for (Map.Entry<String, Path> other : others.entrySet()) {
                // A first look without the lock, so that only another key of this service is locked.
                Found look = read(other.getValue());
                if (look instanceof Foreign) {
                    notes.add(left(other.getValue(), FOREIGN));
                } else if (look instanceof Contents contents && service.equals(contents.service())) {
                    taken += takeOver(other.getKey(), other.getValue());
                }
            }
            return taken;
        }

        /** Moves the gaps of one other key of this service into this session, under that key's lock. */
        private int takeOver(String otherId, Path other) throws IOException {
            Path otherLock = folder.resolve(name(otherId, "lock"));
            String problem = lockProblem(otherLock);
            if (problem != null) {
                notes.add("Skipped the remembered failures in " + other + ": " + problem + ".");
                return 0;
            }
            try (FileChannel otherChannel = FileChannel.open(otherLock, LOCK_OPTIONS, mode(FILE_MODE))) {
                if (tryLock(otherChannel) == null) {
                    notes.add("Skipped the remembered failures in " + other + ": another upload is using them.");
                    return 0;
                }
                // Read it again under its lock: it may have changed since the first look.
                if (!(read(other) instanceof Contents theirs) || !service.equals(theirs.service())) {
                    return 0;
                }
                NewFiles found = newFiles(otherId, notes);
                List<Gap> taken = new ArrayList<>(theirs.gaps());
                taken.addAll(found.gaps());
                if (taken.isEmpty() && found.files().isEmpty() && theirs.dropped() == 0) {
                    return 0;
                }
                if (theirs.dropped() > 0) {
                    notes.add(dropped(other, theirs.dropped()));
                }
                List<Gap> all = new ArrayList<>(pending);
                all.addAll(taken);
                List<Gap> merged = merge(all, notes);
                // This key's file first: if what follows fails, the gaps are in both files, never in neither.
                writeMain(file(), service, merged);
                pending = merged;
                writeMain(other, theirs.service(), List.of());
                deleteMerged(found.files(), notes);
                if (!taken.isEmpty()) {
                    notes.add("Took over " + plural(taken.size(), "remembered failure", "remembered failures")
                            + " of another key of the same service, from " + other + ".");
                }
                return taken.size();
            }
        }

        @Override
        public List<String> notes() {
            return List.copyOf(notes);
        }

        @Override
        public boolean usable() {
            return writes;
        }

        @Override
        public void close() throws IOException {
            try {
                if (lock.isValid()) {
                    lock.release();
                }
            } finally {
                channel.close();
            }
        }

        private void ensureOpen() {
            if (!channel.isOpen()) {
                throw new IllegalStateException("the session is closed");
            }
        }
    }

    /**
     * Reads the main file and merges the key's {@code .new-} files into it, under the lock: equal gaps are kept once,
     * the gaps are sorted oldest first, and at most {@link #MAX_PENDING} are kept. The main file is written only when
     * that changed it, and the merged {@code .new-} files are deleted only after it was written.
     */
    private Opened load(FileChannel channel, FileLock lock) throws IOException {
        List<String> notes = new ArrayList<>();
        Path file = file();
        String service = null;
        List<Gap> gaps = List.of();
        boolean rewrite = false;
        switch (read(file)) {
            case Contents contents -> {
                service = contents.service();
                gaps = contents.gaps();
                if (contents.dropped() > 0) {
                    notes.add(dropped(file, contents.dropped()));
                    rewrite = true;
                }
            }
            case Missing missing -> {
                // Nothing remembered yet.
            }
            case Unreadable unreadable -> notes.add(renamed(file, moveAside(file, id, "unreadable")));
            case Newer newer -> {
                notes.add(newer(file) + UNTOUCHED);
                return new Opened(channel, lock, false, null, List.of(), notes);
            }
            case Failed failed -> {
                notes.add(left(file, failed.why()) + UNTOUCHED);
                return new Opened(channel, lock, false, null, List.of(), notes);
            }
            case Foreign foreign -> {
                notes.add(left(file, FOREIGN) + UNTOUCHED);
                return new Opened(channel, lock, false, null, List.of(), notes);
            }
        }
        NewFiles found = newFiles(id, notes);
        List<Gap> all = new ArrayList<>(gaps);
        all.addAll(found.gaps());
        List<Gap> merged = merge(all, notes);
        if (rewrite || !merged.equals(gaps)) {
            writeMain(file, service, merged);
        }
        deleteMerged(found.files(), notes);
        return new Opened(channel, lock, true, service, merged, notes);
    }

    /**
     * Reads the {@code .new-} files of {@code ofId} in name order. One that cannot be read is renamed, and one from a
     * newer CLI or one that is not a regular file is left in place, each with a note. A file another upload is still
     * writing has a temporary name, which does not match.
     */
    private NewFiles newFiles(String ofId, List<String> notes) throws IOException {
        List<Path> listed = new ArrayList<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(folder, name(ofId, "new-*.json"))) {
            files.forEach(listed::add);
        }
        listed.sort(Comparator.comparing(Path::toString));
        List<Gap> gaps = new ArrayList<>();
        List<Path> merged = new ArrayList<>();
        for (Path file : listed) {
            switch (read(file)) {
                case Contents contents -> {
                    gaps.addAll(contents.gaps());
                    merged.add(file);
                    if (contents.dropped() > 0) {
                        notes.add(dropped(file, contents.dropped()));
                    }
                }
                case Missing missing -> {
                    // Removed by hand since the listing: nothing to merge.
                }
                case Unreadable unreadable -> notes.add(renamed(file, moveAside(file, ofId, "unreadable")));
                case Newer newer -> notes.add(newer(file));
                case Failed failed -> notes.add(left(file, failed.why()));
                case Foreign foreign -> notes.add(left(file, FOREIGN));
            }
        }
        return new NewFiles(List.copyOf(gaps), List.copyOf(merged));
    }

    /**
     * The gaps without repeats, oldest first, at most {@link #MAX_PENDING}. Equal gaps are kept once. The sort is
     * stable, so gaps of the same instant keep the order they were read in: the main file's first, then each
     * {@code .new-} file's, by file name. When there are too many, the oldest are dropped, with a note.
     */
    private static List<Gap> merge(List<Gap> gaps, List<String> notes) {
        List<Gap> merged = new ArrayList<>(new LinkedHashSet<>(gaps));
        merged.sort(Comparator.comparing(Gap::failedAt));
        int over = merged.size() - MAX_PENDING;
        if (over > 0) {
            notes.add("Kept the newest " + MAX_PENDING + " remembered failures and dropped the " + over + " oldest.");
            merged = merged.subList(over, merged.size());
        }
        return List.copyOf(merged);
    }

    /**
     * Reads one gap file: at most {@link #READ_CAP} bytes, without following a symbolic link, as strict JSON (no
     * duplicate member, nothing after the root value). The size the file system reports is not trusted.
     */
    private Found read(Path file) {
        try {
            BasicFileAttributes attributes =
                    Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!attributes.isRegularFile()) {
                return new Failed("it is not a regular file");
            }
            if (posix && !owners.of(file).equals(self)) {
                return new Foreign();
            }
            byte[] bytes;
            try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
                bytes = in.readNBytes(READ_CAP + 1);
            }
            return bytes.length > READ_CAP ? new Unreadable() : parse(bytes);
        } catch (NoSuchFileException e) {
            return new Missing();
        } catch (IOException e) {
            return new Failed("it could not be read (" + e.getClass().getSimpleName()
                    + (e.getMessage() == null ? "" : ": " + e.getMessage()) + ")");
        }
    }

    /**
     * Version 1's shape: an object with exactly the members {@code v} (the integer 1), {@code service} (optional, a
     * UUID in lowercase hex) and {@code gaps} (an array). Each entry of {@code gaps} is checked on its own
     * ({@link #gap}); an entry that cannot be used is dropped and counted, and the file is still read.
     */
    private static Found parse(byte[] bytes) {
        JsonNode root;
        try {
            root = MAPPER.readTree(bytes);
        } catch (IOException e) {
            return new Unreadable();
        }
        if (!(root instanceof ObjectNode file)) {
            return new Unreadable();
        }
        JsonNode v = file.get("v");
        if (v == null || !v.isIntegralNumber()) {
            return new Unreadable();
        }
        int version = v.bigIntegerValue().compareTo(BigInteger.ONE);
        if (version > 0) {
            return new Newer();
        }
        if (version < 0) {
            return new Unreadable();
        }
        for (Map.Entry<String, JsonNode> member : file.properties()) {
            if (!FILE_MEMBERS.contains(member.getKey())) {
                return new Unreadable();
            }
        }
        JsonNode service = file.get("service");
        if (service != null && !(service.isTextual() && SERVICE.matcher(service.textValue()).matches())) {
            return new Unreadable();
        }
        JsonNode entries = file.get("gaps");
        if (entries == null || !entries.isArray()) {
            return new Unreadable();
        }
        List<Gap> gaps = new ArrayList<>();
        for (JsonNode entry : entries) {
            Gap gap = gap(entry);
            if (gap != null) {
                gaps.add(gap);
            }
        }
        return new Contents(service == null ? null : service.textValue(), List.copyOf(gaps),
                entries.size() - gaps.size());
    }

    /**
     * One entry as a gap, or null when it cannot be used: not an object; a member the format does not have; a missing
     * or mistyped member; an instant that the contract's pattern or {@link Instant#parse} refuses; a reason the
     * contract does not name; or a value {@link UploadRules#validGap} refuses. The instant is cut to whole
     * milliseconds, as {@link UploadRules#instant} writes it.
     */
    private static Gap gap(JsonNode entry) {
        if (!(entry instanceof ObjectNode object)) {
            return null;
        }
        for (Map.Entry<String, JsonNode> member : object.properties()) {
            if (!GAP_MEMBERS.contains(member.getKey())) {
                return null;
            }
        }
        String failedAt = text(object, "failedAt");
        String environment = text(object, "environment");
        String event = text(object, "event");
        String reason = text(object, "reason");
        JsonNode commit = object.get("commit");
        if (failedAt == null || environment == null || event == null || reason == null
                || (commit != null && !commit.isTextual()) || !INSTANT.matcher(failedAt).matches()) {
            return null;
        }
        Optional<GapReason> gapReason = GapReason.fromWire(reason);
        if (gapReason.isEmpty()) {
            return null;
        }
        Instant at;
        try {
            at = Instant.parse(failedAt).truncatedTo(ChronoUnit.MILLIS);
        } catch (DateTimeParseException e) {
            return null;
        }
        Gap gap = new Gap(at, environment, event, commit == null ? null : commit.textValue(), gapReason.get());
        return UploadRules.validGap(gap) ? gap : null;
    }

    private static String text(ObjectNode object, String member) {
        JsonNode node = object.get(member);
        return node != null && node.isTextual() ? node.textValue() : null;
    }

    /**
     * A gap file in version 1's format, compact: {@code v}, {@code service} when there is one, then {@code gaps}; each
     * gap's members in the contract's order, with {@code commit} left out when there is none.
     */
    private static byte[] json(String service, List<Gap> gaps) throws IOException {
        ObjectNode root = MAPPER.createObjectNode();
        root.put("v", 1);
        if (service != null) {
            root.put("service", service);
        }
        ArrayNode list = root.putArray("gaps");
        for (Gap gap : gaps) {
            UploadMetadata.addGap(list, gap);
        }
        return MAPPER.writeValueAsBytes(root);
    }

    /**
     * Writes a main file. With no service and no gap there is nothing to keep, so the file is deleted: a missing main
     * file reads as an empty one. With a service and no gap, the file keeps the service, which other keys of the
     * service need to find it.
     */
    private void writeMain(Path file, String service, List<Gap> gaps) throws IOException {
        if (service == null && gaps.isEmpty()) {
            Files.deleteIfExists(file);
        } else {
            replace(file, json(service, gaps));
        }
    }

    /**
     * Writes {@code content} to {@code target} through a temporary file in the folder and a move over the old file, as
     * {@code FileCache.store} does. When anything fails, the old file is unchanged and no temporary file is left.
     */
    private void replace(Path target, byte[] content) throws IOException {
        Path tmp = temporary(content);
        try {
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException | RuntimeException e) {
            deleteAfter(tmp, e);
            throw e;
        }
    }

    /** A new temporary file in the folder holding {@code content}, mode 0600; its name matches no gap file. */
    private Path temporary(byte[] content) throws IOException {
        Path tmp = Files.createTempFile(folder, name(id, ""), ".tmp", mode(FILE_MODE));
        try {
            Files.write(tmp, content);
            return tmp;
        } catch (IOException | RuntimeException e) {
            deleteAfter(tmp, e);
            throw e;
        }
    }

    /**
     * Moves {@code source} to {@code gaps-<ofId>.<kind>-<epoch millis>.json} ({@link #publish}). When that name is
     * taken, for example by another file moved in the same millisecond, the next millisecond is tried, up to
     * {@link #NAME_TRIES} names.
     */
    private Path moveAside(Path source, String ofId, String kind) throws IOException {
        long millis = clock.millis();
        for (int i = 0; i < NAME_TRIES; i++) {
            Path target = folder.resolve(name(ofId, kind + "-" + (millis + i) + ".json"));
            if (publish(source, target)) {
                return target;
            }
        }
        throw new IOException("every one of " + NAME_TRIES + " names tried for " + source + " is taken");
    }

    /**
     * Moves {@code source} to {@code target} in one step ({@code ATOMIC_MOVE}), never over another file: false when
     * {@code target} is taken. On POSIX an atomic move replaces an existing file without a word, so the name is
     * checked first. Between the check and the move, only another file drawing the same name could slip in: for a
     * remembered failure, the same millisecond and the same 32 random bits.
     */
    private static boolean publish(Path source, Path target) throws IOException {
        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
            return true;
        } catch (FileAlreadyExistsException e) {
            return false; // a file system whose atomic move refuses an existing file
        }
    }

    /**
     * Deletes the merged {@code .new-} files, after the file they were merged into was written. One that cannot be
     * deleted is merged again next time, where it is a repeat unless its gaps were reported in between, so it is
     * noted.
     */
    private static void deleteMerged(List<Path> files, List<String> notes) {
        for (Path file : files) {
            try {
                Files.deleteIfExists(file);
            } catch (IOException e) {
                notes.add("Could not delete " + file + " after merging it; its failures may be reported again.");
            }
        }
    }

    /**
     * Creates the folder when it is missing, with mode 0700 (its parent, the cache folder, as {@code FileCache} creates
     * it), then refuses it when it is a symbolic link, not a folder, or, on POSIX, owned by another user
     * ({@link #checkOwner}). On POSIX it then takes away whatever the folder grants to group or others
     * ({@link #makePrivate}). All this happens before any file in the folder is read.
     */
    private void ensureFolder() throws IOException {
        Path parent = folder.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        try {
            Files.createDirectory(folder, mode(FOLDER_MODE));
        } catch (FileAlreadyExistsException e) {
            // Something is at that name already; the checks below say whether it may be used.
        }
        BasicFileAttributes attributes =
                Files.readAttributes(folder, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (attributes.isSymbolicLink()) {
            throw new IOException(folder + " is a symbolic link");
        }
        if (!attributes.isDirectory()) {
            throw new IOException(folder + " is not a folder");
        }
        if (posix) {
            checkOwner();
            makePrivate();
        }
    }

    /**
     * Sets the folder's mode to 0700 when it grants anything to group or others, for example a folder made with a wide
     * umask or by hand. The folder belongs to this process's user at this point, so the change is allowed; when it
     * still fails, the folder is refused.
     */
    private void makePrivate() throws IOException {
        if (OWNER_ONLY.containsAll(Files.getPosixFilePermissions(folder, LinkOption.NOFOLLOW_LINKS))) {
            return;
        }
        try {
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString(FOLDER_MODE));
        } catch (IOException e) {
            throw new IOException("could not set the mode of " + folder + " to 0700", e);
        }
    }

    /**
     * Refuses the folder unless its owner is the owner of a file the store has just created in it, which is then
     * deleted. That owner is the user this process creates files as; no user name is looked up, so this also works
     * for a process whose user has no entry in the user database.
     */
    private void checkOwner() throws IOException {
        Path probe;
        try {
            probe = Files.createTempFile(folder, name(id, ""), ".tmp", mode(FILE_MODE));
        } catch (IOException e) {
            throw new IOException("could not create a file in " + folder, e);
        }
        try {
            UserPrincipal owner = owners.of(folder);
            UserPrincipal user = owners.of(probe);
            if (!owner.equals(user)) {
                throw new IOException(folder + " belongs to another user");
            }
            self = user;
        } catch (IOException | RuntimeException e) {
            deleteAfter(probe, e);
            throw e;
        }
        Files.deleteIfExists(probe);
    }

    /**
     * Why the lock file {@code lock} must not be opened, or null when it may: when it is missing (opening creates it),
     * or a regular file that belongs to this process's user (POSIX). It is checked without following a link, before
     * it is opened, because opening a FIFO for writing waits for a reader, past any deadline.
     */
    private String lockProblem(Path lock) throws IOException {
        BasicFileAttributes attributes;
        try {
            attributes = Files.readAttributes(lock, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException e) {
            return null;
        }
        if (!attributes.isRegularFile()) {
            return lock + " is not a regular file";
        }
        if (posix && !owners.of(lock).equals(self)) {
            return lock + " belongs to another user";
        }
        return null;
    }

    /** How the store reads a file's owner, without following a symbolic link. */
    @FunctionalInterface
    interface Owners {

        UserPrincipal of(Path path) throws IOException;
    }

    /** The POSIX mode for a file or folder the store creates; none on a file system without POSIX permissions. */
    private FileAttribute<?>[] mode(String permissions) {
        if (!posix) {
            return new FileAttribute<?>[0];
        }
        FileAttribute<?> attribute = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(permissions));
        return new FileAttribute<?>[] {attribute};
    }

    private void pause() throws InterruptedIOException {
        try {
            sleeper.sleep(LOCK_STEP);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException(
                    "interrupted while waiting for the lock on " + folder.resolve(name(id, "lock")));
        }
    }

    /** One try of the lock: null when another process holds it, or another channel in this JVM. */
    private static FileLock tryLock(FileChannel channel) throws IOException {
        try {
            return channel.tryLock();
        } catch (OverlappingFileLockException e) {
            return null;
        }
    }

    private static void deleteAfter(Path file, Exception failure) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            failure.addSuppressed(e);
        }
    }

    /** {@code gaps-<id>.<rest>}. */
    private static String name(String id, String rest) {
        return "gaps-" + id + "." + rest;
    }

    private static String dropped(Path file, int count) {
        return "Dropped " + plural(count, "entry", "entries") + " of " + file
                + " that the upload contract would refuse or that could not be read.";
    }

    private static String renamed(Path file, Path to) {
        return "Renamed " + file + " to " + to
                + ": it is not a file of remembered failures that this version can read.";
    }

    private static String left(Path file, String why) {
        return "Left " + file + " in place: " + why + ".";
    }

    private static String newer(Path file) {
        return "Left " + file + " in place: a newer version of witnyx wrote it.";
    }

    private static String plural(int count, String one, String many) {
        return count + " " + (count == 1 ? one : many);
    }
}
