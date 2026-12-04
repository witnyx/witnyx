package com.witnyx.cli;

import com.witnyx.core.error.ErrorCode;
import com.witnyx.core.error.WitnyxException;
import com.witnyx.core.report.Schemas;
import com.witnyx.core.report.TerminalText;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

import java.io.PrintWriter;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;

/**
 * {@code witnyx schema [report|error|config|init|help|upload|diff|vex]}: prints a bundled JSON Schema unchanged (spec
 * §9, §12.4).
 */
@Command(name = "schema", mixinStandardHelpOptions = true,
        description = "Print the JSON Schema of the report, the error document, .witnyx.yml, the init plan, "
                + "the command reference, the upload document, the diff document or the VEX summary.")
final class SchemaCommand implements Callable<Integer> {

    @Spec
    CommandSpec spec;

    @Parameters(index = "0", arity = "0..1", paramLabel = "NAME", defaultValue = "report",
            description = "report, error, config, init, help, upload, diff or vex (default: ${DEFAULT-VALUE}).")
    String name;

    @Override
    public Integer call() {
        String key = name.strip().toLowerCase(Locale.ROOT);
        if (!Schemas.NAMES.contains(key)) {
            // The name is made safe on its own, as before, so a leading :: in it is escaped too.
            return ErrorOutput.fail(new WitnyxException(ErrorCode.CONFIG,
                    "Unknown schema '" + TerminalText.safe(name) + "'.",
                    "Use one of: " + String.join(", ", Schemas.NAMES) + ".", false), spec.commandLine(), false,
                    List.of());
        }
        PrintWriter out = spec.commandLine().getOut();
        out.print(Schemas.get(key));
        out.flush();
        return 0;
    }
}
