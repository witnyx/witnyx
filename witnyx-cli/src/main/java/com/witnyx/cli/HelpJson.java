package com.witnyx.cli;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.witnyx.core.json.JsonOutput;
import picocli.CommandLine;
import picocli.CommandLine.Help;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.Model.PositionalParamSpec;
import picocli.CommandLine.ParseResult;

import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * {@code --help --format json} (spec §9 and §12.4, Plan 3B rulings 17 and 18). {@link #install} adds
 * {@code --format} to every command and sets an execution strategy that answers {@code --help --format json} with a
 * reference of the deepest command on the command line. The reference is built from picocli's own model, so it
 * cannot drift from what the parser accepts; hidden options are left out. {@code --format text}, or no
 * {@code --format}, leaves picocli's usual help and execution unchanged. A misused {@code --format} is a
 * {@link CommandLine.ParameterException}, so the parameter exception handler reports it like any other bad argument.
 */
final class HelpJson {

    static final String SCHEMA = "https://witnyx.dev/schemas/help/v1.json";
    private static final String FORMAT = "--format";

    /** The reference document, described by help-v1.json. */
    record Reference(String schema, String command, String description, String usage,
                     List<ParameterEntry> parameters, List<OptionEntry> options, List<SubcommandEntry> subcommands,
                     List<ExitCodeEntry> exitCodes) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    record ParameterEntry(String label, String description, boolean required, String defaultValue) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    record OptionEntry(List<String> names, String label, String description, String defaultValue,
                       boolean repeatable, boolean negatable) {
    }

    record SubcommandEntry(String name, String description) {
    }

    record ExitCodeEntry(int code, String meaning) {
    }

    private HelpJson() {
    }

    /** Adds --format to every command of {@code commandLine} and answers --help --format json (ruling 18). */
    static void install(CommandLine commandLine) {
        addFormatOption(commandLine);
        commandLine.setExecutionStrategy(HelpJson::execute);
    }

    private static void addFormatOption(CommandLine commandLine) {
        commandLine.getCommandSpec().addOption(OptionSpec.builder(FORMAT)
                .paramLabel("FORMAT")
                .type(String.class)
                .description("With --help: text (the default) or json, a machine-readable reference.")
                .build());
        for (CommandLine sub : new LinkedHashSet<>(commandLine.getSubcommands().values())) {
            addFormatOption(sub);
        }
    }

    /**
     * --help --format json prints the reference of the deepest command. A --format value other than text or json,
     * or --format without --help, throws a ParameterException for the deepest command: picocli's execute hands it
     * to the parameter exception handler (ParseErrorHandler), which reports WX-CONFIG with exit code 2, and in agent
     * mode prints the error document. Everything else runs as picocli's RunLast would.
     */
    static int execute(ParseResult parseResult) {
        ParseResult deepest = parseResult;
        boolean help = parseResult.isUsageHelpRequested();
        String format = parseResult.matchedOptionValue(FORMAT, (String) null);
        while (deepest.hasSubcommand()) {
            deepest = deepest.subcommand();
            help |= deepest.isUsageHelpRequested();
            String inner = deepest.matchedOptionValue(FORMAT, (String) null);
            if (inner != null) {
                format = inner;
            }
        }
        if (format == null) {
            return new CommandLine.RunLast().execute(parseResult);
        }
        CommandLine command = deepest.commandSpec().commandLine();
        String value = format.strip().toLowerCase(Locale.ROOT);
        if (!value.equals("text") && !value.equals("json")) {
            throw new CommandLine.ParameterException(command, "--format must be text or json, not '" + format + "'.");
        }
        if (!help) {
            throw new CommandLine.ParameterException(command, "--format works only together with --help.");
        }
        if (value.equals("text")) {
            return new CommandLine.RunLast().execute(parseResult);
        }
        PrintWriter out = command.getOut();
        out.print(JsonOutput.write(reference(deepest.commandSpec()), true));
        out.flush();
        return 0;
    }

    /** The reference of one command, from its picocli model. */
    static Reference reference(CommandSpec spec) {
        List<ParameterEntry> parameters = new ArrayList<>();
        for (PositionalParamSpec parameter : spec.positionalParameters()) {
            if (!parameter.hidden()) {
                parameters.add(new ParameterEntry(parameter.paramLabel(), text(parameter.description()),
                        parameter.arity().min() > 0, parameter.defaultValue()));
            }
        }
        List<OptionEntry> options = new ArrayList<>();
        for (OptionSpec option : spec.options()) {
            if (!option.hidden()) {
                options.add(new OptionEntry(List.of(option.names()),
                        option.arity().max() > 0 ? option.paramLabel() : null, text(option.description()),
                        option.defaultValue(), option.isMultiValue(), option.negatable()));
            }
        }
        List<SubcommandEntry> subcommands = new ArrayList<>();
        for (Map.Entry<String, CommandLine> entry : spec.subcommands().entrySet()) {
            CommandSpec sub = entry.getValue().getCommandSpec();
            if (entry.getKey().equals(sub.name()) && !sub.usageMessage().hidden()) {
                subcommands.add(new SubcommandEntry(sub.name(), text(sub.usageMessage().description())));
            }
        }
        String usage = new Help(spec, new Help.ColorScheme.Builder(Help.Ansi.OFF).build()).synopsis(0);
        return new Reference(SCHEMA, spec.qualifiedName(), text(spec.usageMessage().description()),
                text(new String[] {usage}), parameters, options, subcommands, exitCodes(spec));
    }

    /**
     * Exit codes 0, 1 and 2 for check (spec §8.2); 0 and 2 for upload, with the meanings of Plan U ruling 14, since
     * a failed upload exits 0 unless --require-upload is given; 0 and 2 for diff (Plan X1, decision 4) and for every
     * other command.
     */
    private static List<ExitCodeEntry> exitCodes(CommandSpec spec) {
        if (spec.userObject() instanceof UploadCommand) {
            return List.of(
                    new ExitCodeEntry(0, "The service recorded the upload; or it did not, and --require-upload was "
                            + "not given: a warning, and the failure is remembered and reported with the next upload "
                            + "that succeeds."),
                    new ExitCodeEntry(2, "The arguments could not be parsed, or the service did not record the "
                            + "upload and --require-upload was given."));
        }
        if (spec.userObject() instanceof CheckCommand) {
            return List.of(
                    new ExitCodeEntry(0, "Ran; the failure rule did not trigger. The report says when the check "
                            + "was incomplete."),
                    new ExitCodeEntry(1, "Ran; the failure rule triggered. This is a result, not a tool failure."),
                    new ExitCodeEntry(2, "Could not run, or the check was incomplete and --strict was set."));
        }
        if (spec.userObject() instanceof DiffCommand) {
            return List.of(
                    new ExitCodeEntry(0, "Compared the two sides, whatever changed."),
                    new ExitCodeEntry(2, "Could not compare: a usage error, a file that could not be read, or "
                            + "nothing that both sides have."));
        }
        return List.of(
                new ExitCodeEntry(0, "Done."),
                new ExitCodeEntry(2, "Could not run: a usage error, an input error or a failed download."));
    }

    /** picocli's description lines as one line of text. */
    private static String text(String[] lines) {
        return String.join(" ", lines).replaceAll("\\s+", " ").strip();
    }
}
