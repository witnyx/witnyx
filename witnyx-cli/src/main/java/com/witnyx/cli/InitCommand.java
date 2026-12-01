package com.witnyx.cli;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.json.JsonOutput;
import com.witnyx.core.repo.RepositoryPaths;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;

/**
 * {@code witnyx init} (spec §9 and §12.3, Plan 3B ruling 16). It creates .witnyx.yml, a SECURITY.md
 * template and a GitHub workflow in --repo-dir, and never overwrites anything: a path that exists in any form, a
 * link included, is kept, and so is a path below a folder that is a link. Files are created with CREATE_NEW. In
 * agent mode it prints its plan as one ASCII JSON document (init-v1.json) and writes only with --write.
 */
@Command(name = "init", mixinStandardHelpOptions = true,
        description = "Create .witnyx.yml, a SECURITY.md template and a GitHub workflow in the repository. "
                + "Existing files are never changed.")
final class InitCommand implements Callable<Integer> {

    static final String SCHEMA = "https://witnyx.dev/schemas/init/v1.json";
    static final String PLANNED = "planned";
    static final String CREATED = "created";
    static final String KEPT = "kept";
    static final String WRITE_ACTION = "Run witnyx init again with --write to create the planned files";
    static final String CONTACT_ACTION = "Add a security contact (email address or URL) to SECURITY.md";

    /** A file that init manages: its path in the repository, its template below {@code init/}, and its purpose. */
    record Template(String path, String resource, String purpose) {
    }

    static final List<Template> TEMPLATES = List.of(
            new Template(".witnyx.yml", "witnyx.yml",
                    "Witnyx settings: when to fail the build, and vulnerabilities assessed as not affected"),
            new Template("SECURITY.md", "SECURITY.md",
                    "Security policy template; it names no contact until the owner adds one"),
            new Template(".github/workflows/release-security-check.yml", "release-security-check.yml",
                    "GitHub workflow that runs the release security check on every push and pull request"));

    /** One file of the plan. {@code reason} is set only when the file is kept. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    record PlannedFile(String path, String purpose, String status, String reason) {
    }

    /** The JSON document of agent mode, described by init-v1.json. */
    record InitPlan(String schema, List<PlannedFile> files, List<String> nextActions) {
    }

    private final Environment environment;

    @Spec
    CommandSpec spec;

    @Mixin
    RepoDirOption repo = new RepoDirOption();

    @Option(names = "--write",
            description = "In agent mode, create the files; without it init only prints its plan. "
                    + "When a person runs init, it creates the files without this flag.")
    boolean write;

    @Option(names = "--agent", negatable = true,
            description = "Agent mode: print the plan as one JSON document and write only with --write "
                    + "(default: detected from the environment).")
    Boolean agent;

    InitCommand(Environment environment) {
        this.environment = environment;
    }

    @Override
    public Integer call() {
        boolean agentMode = environment.caller(agent).isAgent();
        try {
            Path root = realPath(repo.directory());
            boolean writing = !agentMode || write;
            List<PlannedFile> files = new ArrayList<>();
            for (Template template : TEMPLATES) {
                files.add(apply(root, template, writing, files));
            }
            List<String> nextActions = nextActions(files);
            if (agentMode) {
                printPlan(new InitPlan(SCHEMA, files, nextActions));
            } else {
                printLines(files, nextActions);
            }
            return 0;
        } catch (WitnyxException e) {
            return ErrorOutput.fail(e, spec.commandLine(), agentMode, List.of());
        }
    }

    /** A template's text, exactly as bundled below {@code com/witnyx/cli/init/}. */
    static String template(String resource) {
        String name = "init/" + resource;
        try (InputStream in = InitCommand.class.getResourceAsStream(name)) {
            if (in == null) {
                throw new IllegalStateException("The bundled template " + name + " is missing.");
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read the bundled template " + name, e);
        }
    }

    /**
     * Why the file must be kept as it is; null when it can be created. {@code relative} uses / separators. A link
     * anywhere on the way is reported first (RepositoryPaths, Plan 4A ruling 3). The answer is the same as one walk
     * gave before: nothing exists below a path that is not a folder, so a link and a non-folder are never both on
     * the way.
     */
    static String blocker(Path root, String relative) {
        Path file = root.resolve(relative);
        Optional<Path> link = RepositoryPaths.firstLink(root, relative);
        if (link.isPresent()) {
            return link.get().equals(file) ? "it is a symbolic link"
                    : shown(root, link.get()) + " is a symbolic link";
        }
        Path folders = root.relativize(file).getParent();
        if (folders != null) {
            Path current = root;
            for (Path name : folders) {
                current = current.resolve(name);
                if (Files.exists(current, LinkOption.NOFOLLOW_LINKS)
                        && !Files.isDirectory(current, LinkOption.NOFOLLOW_LINKS)) {
                    return shown(root, current) + " is not a folder";
                }
            }
        }
        if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return "it already exists";
        }
        return null;
    }

    /** How a message names a path below {@code root}: relative, with / separators. */
    private static String shown(Path root, Path path) {
        return root.relativize(path).toString().replace('\\', '/');
    }

    private static PlannedFile apply(Path root, Template template, boolean writing, List<PlannedFile> done) {
        String reason = blocker(root, template.path());
        if (reason != null) {
            return new PlannedFile(template.path(), template.purpose(), KEPT, reason);
        }
        if (!writing) {
            return new PlannedFile(template.path(), template.purpose(), PLANNED, null);
        }
        Path file = root.resolve(template.path());
        try {
            if (!file.getParent().equals(root)) {
                createFolders(root, file.getParent());
            }
            // CREATE_NEW fails when anything, a link included, appeared at the path since the check above.
            Files.writeString(file, template(template.resource()), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        } catch (FileAlreadyExistsException e) {
            return new PlannedFile(template.path(), template.purpose(), KEPT, "it already exists");
        } catch (IOException e) {
            List<String> created = done.stream().filter(f -> f.status().equals(CREATED)).map(PlannedFile::path).toList();
            String message = "Could not create " + template.path() + ": " + e.getMessage();
            String hint = "Check that the repository folder is writable.";
            if (!created.isEmpty()) {
                message += " Created before the failure: " + String.join(", ", created) + ".";
                hint += " The created files are kept; run witnyx init again once the problem is fixed.";
            }
            throw new WitnyxException(ErrorCode.CONFIG, message, hint, false, e);
        }
        return new PlannedFile(template.path(), template.purpose(), CREATED, null);
    }

    /** Creates the missing folders from the repository down to {@code folder}; {@link #blocker} checked the rest. */
    private static void createFolders(Path root, Path folder) throws IOException {
        Path current = root;
        for (Path name : root.relativize(folder)) {
            current = current.resolve(name);
            if (!Files.exists(current, LinkOption.NOFOLLOW_LINKS)) {
                Files.createDirectory(current);
            }
        }
    }

    private static Path realPath(Path repoDir) {
        try {
            return repoDir.toRealPath();
        } catch (IOException e) {
            throw new WitnyxException(ErrorCode.CONFIG, "Could not read --repo-dir " + repoDir + ": "
                    + e.getMessage(), "Check that the folder exists and is readable.", false, e);
        }
    }

    private static List<String> nextActions(List<PlannedFile> files) {
        List<String> actions = new ArrayList<>();
        if (files.stream().anyMatch(f -> f.status().equals(PLANNED))) {
            actions.add(WRITE_ACTION);
        }
        if (files.stream().anyMatch(f -> f.path().equals("SECURITY.md") && !f.status().equals(KEPT))) {
            actions.add(CONTACT_ACTION);
        }
        return actions;
    }

    private void printPlan(InitPlan plan) {
        PrintWriter out = spec.commandLine().getOut();
        out.print(JsonOutput.write(plan, true));
        out.flush();
        if (plan.files().stream().noneMatch(f -> f.status().equals(CREATED))) {
            boolean planned = plan.files().stream().anyMatch(f -> f.status().equals(PLANNED));
            PrintWriter err = spec.commandLine().getErr();
            err.println("witnyx: nothing was written; "
                    + (planned ? "without --write init only prints its plan" : "every file was kept"));
            err.flush();
        }
    }

    private void printLines(List<PlannedFile> files, List<String> nextActions) {
        PrintWriter out = spec.commandLine().getOut();
        for (PlannedFile file : files) {
            out.println(file.status().equals(KEPT) ? "kept " + file.path() + ": " + file.reason()
                    : "created " + file.path());
        }
        for (String action : nextActions) {
            out.println("next: " + action);
        }
        out.flush();
    }
}
