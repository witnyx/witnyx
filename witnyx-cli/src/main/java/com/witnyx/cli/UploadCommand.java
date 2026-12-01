package com.witnyx.cli;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.witnyx.cli.upload.Gap;
import com.witnyx.cli.upload.GapReason;
import com.witnyx.cli.upload.GapStore;
import com.witnyx.cli.upload.MultipartBody;
import com.witnyx.cli.upload.Sleeper;
import com.witnyx.cli.upload.UploadClient;
import com.witnyx.cli.upload.UploadDocument;
import com.witnyx.cli.upload.UploadException;
import com.witnyx.cli.upload.UploadFailure;
import com.witnyx.cli.upload.UploadFailure.Reason;
import com.witnyx.cli.upload.UploadInputs;
import com.witnyx.cli.upload.UploadMetadata;
import com.witnyx.cli.upload.UploadPayload;
import com.witnyx.cli.upload.UploadRules;
import com.witnyx.cli.upload.UploadTarget;
import com.witnyx.core.WitnyxVersion;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.feeds.Deadline;
import com.witnyx.core.feeds.FileCache;
import com.witnyx.core.json.JsonOutput;
import com.witnyx.core.report.Caller;
import com.witnyx.core.report.TerminalText;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

import java.io.IOException;
import java.io.PrintWriter;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.random.RandomGenerator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.IntStream;

/**
 * {@code witnyx upload} (spec §9; Plan U): sends an SBOM, and the report {@code check} wrote for it, to the
 * hosted service, and remembers an upload that was not recorded until one succeeds.
 *
 * <p>{@link #call()} follows interface 6's order of work, one private method per step. Once picocli has parsed the
 * arguments, nothing that stops the upload is a usage error: it is a failure, which prints a warning and exits 0, or
 * exits 2 with {@code --require-upload} (ruling 2). The steps on the remembered failures never change the outcome,
 * and after a 201 nothing does. The key is never printed, written or put in the document.
 */
@Command(name = "upload", mixinStandardHelpOptions = true,
        description = "Send an SBOM, and the report that check wrote for it, to the hosted Witnyx service, which "
                + "records the deploy. The key is read from WITNYX_API_KEY. A failed upload prints a warning "
                + "and exits 0, unless --require-upload is given, and is reported with the next upload that "
                + "succeeds.")
final class UploadCommand implements Callable<Integer> {

    /** Ruling 8's note for a 201 whose answer could not be read. */
    static final String UNREADABLE = "The service recorded the upload, but its answer could not be read.";

    /** Ruling 11's memory sentence for a failure that is not remembered: no_key and bad_input. */
    static final String NOT_REMEMBERED = "This failure is not remembered: it was found before the key, --env and "
            + "--event it would be filed under were all accepted.";

    private static final String API_URL = "--api-url";
    /** A service field that names one of the gaps sent, such as {@code gaps[3].reason} (ruling 6). */
    private static final Pattern GAP_FIELD = Pattern.compile("gaps\\[([0-9]{1,3})\\].*");

    private final Environment environment;

    /** Who runs the upload. {@link #call()} decides it first; agent mode follows from it. */
    private Caller caller = Caller.unknown();

    /** The clock of the run: the deadline, {@code reportedAt} and {@code failedAt}. Package-private for tests. */
    Clock clock = Clock.systemUTC();

    /** The waits between attempts and between tries of the gap file's lock. Package-private for tests. */
    Sleeper sleeper = Thread::sleep;

    /** The multipart boundary and the names of new gap files. Package-private for tests. */
    RandomGenerator random = new SecureRandom();

    @Spec
    CommandSpec spec;

    @Option(names = "--sbom", paramLabel = "FILE",
            description = "The SBOM to send: CycloneDX (JSON or XML) or SPDX 2.2/2.3 JSON, at most 50 MiB. Required.")
    Path sbom;

    @Option(names = "--report", paramLabel = "FILE",
            description = "The report that witnyx check wrote for this SBOM (--output json=FILE), at most 8 MiB. "
                    + "A report the service would refuse is left out, with a note, and the SBOM is sent without it.")
    Path report;

    @Option(names = "--env", paramLabel = "NAME",
            description = "The environment of the deploy, for example production: lower-case letters, digits and "
                    + "hyphens, at most 32 characters. Required.")
    String env;

    @Option(names = "--event", paramLabel = "EVENT", defaultValue = "deploy",
            description = "deploy or release (default: ${DEFAULT-VALUE}).")
    String event;

    @Option(names = "--commit", paramLabel = "SHA",
            description = "The commit, 7 to 64 hexadecimal characters (default: the first CI variable that holds "
                    + "one, such as GITHUB_SHA or CI_COMMIT_SHA).")
    String commit;

    @Option(names = "--require-upload",
            description = "Exit with code 2 when the service does not record the upload. Without it, the run "
                    + "prints a warning and exits 0, and the failure is reported with the next upload that succeeds.")
    boolean requireUpload;

    @Option(names = "--agent", negatable = true,
            description = "Agent mode: exactly one JSON document on standard output (the upload document) and short "
                    + "progress lines on standard error. On by default when the environment shows an AI coding "
                    + "agent; --no-agent turns it off.")
    Boolean agent;

    @Mixin
    TimeoutOption timeout = new TimeoutOption();

    @Mixin
    CacheDirOption cacheDir = new CacheDirOption();

    /** The hidden test option: the service's address, loopback only (ruling 4). */
    @Option(names = "--api-url", hidden = true)
    String apiUrl;

    // What the run learned, step by step. Null, or 0, until the step that sets it.
    private final List<String> notes = new ArrayList<>();
    private Deadline deadline;
    private URI endpoint;
    private UploadTarget target;
    private GapStore store;
    private String storeProblem = "the folder of remembered failures was not opened";
    private GapStore.Session session;
    private UploadPayload payload;
    private int carried;
    private int gapsSent;
    private Integer gapsPending;
    private boolean recorded;
    private UploadClient.Receipt receipt;
    private UploadFailure failure;
    private boolean remembered;
    private String memory;

    UploadCommand(Environment environment) {
        this.environment = environment;
    }

    @Override
    public Integer call() {
        try {
            caller = environment.caller(agent); // step 1: every message below is in the caller's mode
            upload();
        } catch (UploadException e) {
            failed(e.failure());
        } catch (RuntimeException | VirtualMachineError | LinkageError e) {
            // As in check: picocli wraps only Exception, so an Error would skip every handler (ruling 2).
            unexpected(e);
        }
        closeSession();
        return finish();
    }

    /**
     * Steps 2 to 8 of interface 6, in order. A failure found before the request is thrown as UploadException. A blank
     * {@code --sbom}, {@code --report}, {@code --env} or {@code --commit} counts as not given (ruling 1).
     */
    private void upload() {
        deadline = Deadline.after(budget(), clock);
        endpoint = endpoint();
        target = UploadInputs.target(environment.variables(), given(env), event, given(commit), notes);
        openStore();
        payload = UploadInputs.payload(given(sbom), given(report), notes);
        MultipartBody body = body();
        progress("uploading " + TerminalText.safe(payload.sbomPath()) + " (" + components(payload.componentCount())
                + ") to " + TerminalText.safe(UploadClient.host(endpoint)));
        // The outcome is handled inside the try: once send returned Recorded, a failure to close the client
        // cannot turn the run into a failure (ruling 2).
        try (UploadClient client = UploadClient.create(WitnyxVersion.get(), sleeper, endpoint)) {
            switch (client.send(endpoint, target.key(), body, deadline)) {
                case UploadClient.Recorded done -> recorded(done);
                case UploadClient.NotRecorded refused -> notRecorded(refused);
            }
        }
    }

    /**
     * A value that is blank, as a quoted variable that is not set gives, counts as not given (ruling 1): the
     * documentation quotes every value, so a missing variable must not become a path or a name.
     */
    private static String given(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    private static Path given(Path value) {
        return value == null || value.toString().isBlank() ? null : value;
    }

    /** Step 2: the time budget of {@code --timeout}. A value below 1 second is bad_input (ruling 9, step 1). */
    private Duration budget() {
        try {
            return timeout.budget();
        } catch (WitnyxException e) {
            throw new UploadException(UploadFailure.local(Reason.BAD_INPUT, e));
        }
    }

    /**
     * Step 2: the endpoint. Without {@code --api-url} it is the public service's. {@code --api-url} accepts only what
     * ruling 4 allows, because any other host would receive the key and the SBOM: a loopback host, {@code http} or
     * {@code https}, no user information, query or fragment, and an empty path or {@code /}. Its value is never shown,
     * since user information may hold a password.
     */
    private URI endpoint() {
        if (apiUrl == null) {
            return UploadClient.endpoint(UploadClient.DEFAULT_BASE);
        }
        URI base;
        try {
            base = new URI(apiUrl);
        } catch (URISyntaxException e) {
            throw badApiUrl();
        }
        try {
            TestUrls.requireLoopback(API_URL, base);
        } catch (WitnyxException e) {
            throw new UploadException(UploadFailure.local(Reason.BAD_INPUT, e));
        }
        String path = base.getRawPath();
        boolean plain = ("http".equals(base.getScheme()) || "https".equals(base.getScheme()))
                && base.getRawUserInfo() == null && base.getRawQuery() == null && base.getRawFragment() == null
                && (path == null || path.isEmpty() || path.equals("/"));
        if (!plain) {
            throw badApiUrl();
        }
        return UploadClient.endpoint(base);
    }

    private static UploadException badApiUrl() {
        return new UploadException(new UploadFailure(Reason.BAD_INPUT, ErrorCode.CONFIG,
                API_URL + " accepts only an http or https address with no user information, path, query or "
                        + "fragment; it exists for tests.",
                "Leave out " + API_URL + "; without it Witnyx uses the public service.", false, null, null,
                null));
    }

    /**
     * Step 4: the key's gap store and its session, which holds the lock until step 9. The lock is waited for at most
     * {@link GapStore#LOCK_WAIT} and at most half the time left before the deadline, so a busy lock never leaves the
     * upload itself without time (ruling 6). Nothing here stops the upload: a store that cannot be made or opened, or
     * a lock that stays busy, is a note, and the upload goes without the remembered failures.
     */
    private void openStore() {
        // Half of the time left, capped at twice LOCK_WAIT, is the smaller of LOCK_WAIT and half the time left.
        Duration wait = deadline.remaining(GapStore.LOCK_WAIT.multipliedBy(2)).dividedBy(2);
        Exception problem = memoryStep(() -> {
            store = new GapStore(cacheDirectory(), target.key(), clock, sleeper, random);
            session = store.open(wait).orElse(null);
            if (session == null) {
                notes.add("Another upload is using the remembered failures in " + store.folder()
                        + ", so this upload reports none of them.");
            }
        });
        if (problem != null) {
            if (store == null) {
                storeProblem = describe(problem);
            }
            notes.add("The remembered failures could not be read, so this upload reports none of them: "
                    + describe(problem) + ".");
        }
    }

    /**
     * Step 6: the metadata, with this run's clock as {@code reportedAt} and the oldest pending gaps, at most
     * {@link UploadRules#MAX_GAPS}, then the multipart body.
     */
    private MultipartBody body() {
        List<Gap> pending = session == null ? List.of() : session.pending();
        List<Gap> gaps = pending.subList(0, Math.min(UploadRules.MAX_GAPS, pending.size()));
        UploadMetadata metadata = new UploadMetadata(target.environment(), target.event(), target.commit(),
                clock.instant(), WitnyxVersion.get(), gaps);
        carried = gaps.size();
        return MultipartBody.of(metadata.toJson(), payload.sbom(), payload.report(), random);
    }

    /**
     * Step 8, recorded. From here on nothing turns the run into a failure, or a person or an agent would upload the
     * same deploy again (ruling 2). The gaps sent are removed, because the service recorded them with the deploy,
     * whether or not its answer could be read; with a receipt, its service is recorded and the gaps of other keys of
     * that service are taken over (ruling 6). An answer that could not be read is a note (ruling 8).
     */
    private void recorded(UploadClient.Recorded outcome) {
        recorded = true;
        receipt = outcome.receipt();
        gapsSent = carried;
        if (receipt == null) {
            notes.add(UNREADABLE);
        } else {
            checkReceipt();
        }
        if (session == null) {
            return;
        }
        note(memoryStep(() -> session.removeFirst(gapsSent)),
                "The remembered failures this upload reported could not be removed, so they may be reported again");
        if (receipt != null) {
            note(memoryStep(() -> session.recordService(receipt.service())),
                    "The service could not be written to the remembered failures");
            note(memoryStep(session::adopt),
                    "The remembered failures of other keys of this service could not be taken over");
        }
    }

    /** Ruling 8's mismatches in a readable receipt. Each is a note; nothing else changes. */
    private void checkReceipt() {
        if (!receipt.sbomSha256().equals(payload.sbomSha256())) {
            notes.add("The service recorded the SBOM with SHA-256 " + receipt.sbomSha256() + ", but the file sent has "
                    + payload.sbomSha256() + ".");
        }
        if (receipt.gapsRecorded() != gapsSent) {
            notes.add("The service says it recorded " + receipt.gapsRecorded() + " earlier "
                    + (receipt.gapsRecorded() == 1 ? "failure" : "failures") + "; this upload reported " + gapsSent
                    + ".");
        }
    }

    /**
     * Step 8, not recorded. When the service refused the metadata because of a gap it carried, that gap
     * ({@code gaps[<i>]...}) or all the gaps sent ({@code gaps}) are set aside, so they cannot fail every later
     * upload (ruling 6). Then the failure is remembered.
     */
    private void notRecorded(UploadClient.NotRecorded outcome) {
        gapsSent = outcome.attempts() == 0 ? 0 : carried;
        List<Integer> refused = refusedGaps(outcome.failure());
        if (session != null && !refused.isEmpty()) {
            note(memoryStep(() -> session.setAside(refused)),
                    "The remembered failures that the service refused could not be set aside");
        }
        failed(outcome.failure());
    }

    /** The indexes of the gaps sent that a {@code metadata_invalid} answer names; empty for any other answer. */
    private List<Integer> refusedGaps(UploadFailure refusal) {
        String field = refusal.serviceField();
        if (!"metadata_invalid".equals(refusal.serviceCode()) || field == null || gapsSent == 0) {
            return List.of();
        }
        if (field.equals("gaps")) {
            return IntStream.range(0, gapsSent).boxed().toList();
        }
        Matcher one = GAP_FIELD.matcher(field);
        if (one.matches() && Integer.parseInt(one.group(1)) < gapsSent) {
            return List.of(Integer.parseInt(one.group(1)));
        }
        return List.of();
    }

    /** The run's failure, remembered when ruling 6 allows it. */
    private void failed(UploadFailure found) {
        failure = found;
        // A default, so that whatever remember() throws (even an Error), the run still ends with a sentence.
        memory = couldNotRemember("something failed while it was being saved");
        remember();
    }

    /**
     * An exception nothing expected (ruling 2). Before the outcome is known it is the failure {@code internal},
     * remembered like any other. After a 201 it is a note, and the upload stays recorded.
     */
    private void unexpected(Throwable e) {
        if (recorded || failure != null) {
            notes.add("Something failed after the outcome of the upload was known: " + e + ".");
            return;
        }
        failed(UploadFailure.local(Reason.INTERNAL, ErrorOutput.internal(e)));
    }

    /**
     * Remembers the failure (ruling 6) and sets ruling 11's memory sentence. A failure is remembered only when it
     * leaves a gap reason, and only under a key, {@code --env} and {@code --event} that were valid, because a gap the
     * contract refuses would fail every later upload. {@code failedAt} is this run's clock.
     */
    private void remember() {
        GapReason reason = failure.reason().gapReason();
        if (reason == null) {
            memory = NOT_REMEMBERED;
            return;
        }
        if (target == null) {
            memory = couldNotRemember("it happened before the key, --env and --event were checked");
            return;
        }
        if (store == null) {
            memory = couldNotRemember(storeProblem);
            return;
        }
        Exception problem = memoryStep(() -> store.remember(
                new Gap(clock.instant(), target.environment(), target.event(), target.commit(), reason)));
        if (problem != null) {
            memory = couldNotRemember(describe(problem));
            return;
        }
        remembered = true;
        memory = "The failure is remembered in " + store.folder() + " and reported with the next upload from this "
                + "machine that succeeds, if the folder is kept."
                + (store.folderExisted() ? "" : " The folder did not exist before this run, so this runner may start "
                + "empty each time: keep the folder between runs, for example with your CI's cache, or this failure "
                + "is lost.");
    }

    private static String couldNotRemember(String why) {
        return "The failure could not be remembered: " + why + ".";
    }

    /**
     * Step 9's start: the count of pending gaps, the lock released, and the session's notes, read last. A session
     * that left the main file in place cannot count what that file holds, so the count is left out (ruling 12).
     */
    private void closeSession() {
        if (session == null) {
            return;
        }
        gapsPending = session.usable() ? session.pending().size() + (remembered ? 1 : 0) : null;
        Exception problem = memoryStep(session::close);
        notes.addAll(session.notes());
        note(problem, "The lock on the remembered failures could not be released");
    }

    /** Step 9: the notes and the outcome in the caller's mode (ruling 11), and the exit code (ruling 2). */
    private int finish() {
        int exitCode = recorded || !requireUpload ? 0 : 2;
        if (caller.isAgent()) {
            printForAgent(exitCode);
        } else {
            printForPerson();
        }
        return exitCode;
    }

    /**
     * A person's output. The notes go to standard error first. Recorded: one line on standard output, and one more
     * when gaps were sent. Not recorded: the warning (an error with {@code --require-upload}), its hint and the
     * memory sentence on standard error, and on GitHub Actions one fixed workflow command on standard output.
     */
    private void printForPerson() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        for (String note : notes) {
            err.println("note: " + TerminalText.safe(note));
        }
        if (recorded) {
            out.println(uploadedLine());
            if (gapsSent > 0) {
                out.println(gapsSent == 1 ? "Reported 1 earlier upload that failed."
                        : "Reported " + gapsSent + " earlier uploads that failed.");
            }
        } else {
            err.println((requireUpload ? "error " : "warning ") + failure.code().id()
                    + ": The upload was not recorded: " + TerminalText.safe(failure.message()));
            if (failure.hint() != null) {
                err.println("hint: " + TerminalText.safe(failure.hint()));
            }
            err.println("note: " + TerminalText.safe(requireUpload ? memory
                    : "The deploy is not blocked. " + memory + " Pass --require-upload to fail the build instead."));
            if (!requireUpload && "true".equals(environment.variables().get("GITHUB_ACTIONS"))) {
                // Fixed text and the reason's wire name only: nothing from outside reaches a workflow command.
                out.println("::warning title=Witnyx upload::The upload was not recorded ("
                        + failure.reason().wire() + "). The deploy went ahead; see this step's log.");
            }
        }
        out.flush();
        err.flush();
    }

    private String uploadedLine() {
        String uploaded = "Uploaded " + TerminalText.safe(payload.sbomPath()) + " ("
                + components(payload.componentCount()) + ") to " + TerminalText.safe(UploadClient.host(endpoint));
        if (receipt == null) {
            return uploaded + "; the service's answer could not be read.";
        }
        return uploaded + ": deploy " + TerminalText.safe(receipt.deploy()) + ", evidence entry "
                + receipt.evidenceSeq() + (target.commit() == null ? ""
                : ", commit " + target.commit() + " (from " + target.commitSource() + ")") + ".";
    }

    /**
     * An agent's output: the notes on standard error, this run's memory sentence last when it was not recorded, then
     * the upload document on standard output, ASCII only, then the outcome as the last line on standard error.
     */
    private void printForAgent(int exitCode) {
        List<String> all = new ArrayList<>(notes);
        if (!recorded) {
            all.add(memory);
        }
        PrintWriter err = spec.commandLine().getErr();
        for (String note : all) {
            err.println(ErrorOutput.PREFIX + "note: " + TerminalText.safe(note));
        }
        err.flush();
        PrintWriter out = spec.commandLine().getOut();
        out.print(JsonOutput.write(document(exitCode, all), true));
        out.flush();
        err.println(ErrorOutput.PREFIX + (recorded ? "done: uploaded, exit code 0"
                : (requireUpload ? "error " : "warning ") + failure.code().id() + ": "
                + TerminalText.safe(failure.message())));
        err.flush();
    }

    private ObjectNode document(int exitCode, List<String> documentNotes) {
        UploadDocument document = new UploadDocument().endpoint(endpoint).target(target).payload(payload)
                .gaps(gapsSent, gapsPending).notes(documentNotes);
        return (recorded ? document.uploaded(receipt) : document.notUploaded(failure, exitCode, remembered)).toJson();
    }

    /** A progress line on standard error, in agent mode only. */
    private void progress(String line) {
        if (caller.isAgent()) {
            PrintWriter err = spec.commandLine().getErr();
            err.println(ErrorOutput.PREFIX + line);
            err.flush();
        }
    }

    private Path cacheDirectory() {
        return cacheDir.cacheDir != null ? cacheDir.cacheDir : FileCache.defaultDir();
    }

    private static String components(int count) {
        return count == 1 ? "1 component" : count + " components";
    }

    /** A note for a memory step that failed: {@code lead}, then why. Nothing when {@code problem} is null. */
    private void note(Exception problem, String lead) {
        if (problem != null) {
            notes.add(lead + ": " + describe(problem) + ".");
        }
    }

    /**
     * Why something failed, for a note. The gap store's own messages are fixed text with a path and read as they
     * are; any other exception is named by its class, because a JDK message is often only a path.
     */
    private static String describe(Throwable e) {
        return e.getClass() == IOException.class ? e.getMessage()
                : e.getClass().getSimpleName() + ": " + e.getMessage();
    }

    /** One step on the remembered failures (interface 6, steps 4, 5 and 8). */
    @FunctionalInterface
    interface MemoryStep {
        void run() throws IOException;
    }

    /**
     * Runs {@code step} and returns what it threw, or null: a step on the remembered failures never changes the
     * outcome or the exit code. The thread's interrupt flag is cleared for the step and set again after it, because
     * a file channel refuses to work on an interrupted thread, and an upload that was interrupted must still be
     * remembered. Package-private for its test: through the command, no lock is taken after an interrupt.
     */
    static Exception memoryStep(MemoryStep step) {
        boolean interrupted = Thread.interrupted();
        try {
            step.run();
            return null;
        } catch (IOException | RuntimeException e) {
            return e;
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
