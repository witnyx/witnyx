# AGENTS.md

Witnyx is a release security check for software sold in the EU. It reads an SBOM and reports actively exploited vulnerabilities, end-of-life components, SBOM quality and vulnerability-disclosure readiness. It records evidence and points to gaps. It never makes a product compliant with the EU Cyber Resilience Act or any other law, and nothing you write should say so.

This file has two parts: how an agent runs Witnyx, and how to work on this repository.

## Running Witnyx from an agent

### Agent mode

Witnyx detects an agent caller. The first match wins:

1. `--agent` or `--no-agent` on the command line.
2. `WITNYX_AGENT`: `1` or `true` means an agent, `0` or `false` means not an agent.
3. `AGENT` or `AI_AGENT` set to a value that is not empty, `0` or `false`.
4. `CLAUDECODE`, `CURSOR_AGENT`, `GEMINI_CLI` or `CODEX_SANDBOX` set to a value that is not empty.

`CURSOR_AGENT` is also set in Cursor's editor terminals. A person there gets agent mode and can pass `--no-agent`. An agent that sets none of these variables passes `--agent`.

```bash
witnyx check --agent                  # finds the SBOM in the current folder
witnyx check <sbom-file> --agent
witnyx check - --agent < bom.json     # the SBOM on standard input
witnyx check --agent --output json=witnyx-report.json
```

Without a path, `check` looks in `--repo-dir` (default: the current folder) for `bom.json`, `bom.xml`, `*.cdx.json`, `*.cdx.xml`, `*.spdx.json`, `target/bom.json` and `build/reports/bom.json`, in that order.

To see which version is installed, run `witnyx version` (or `witnyx --version`).

In agent mode:

- Standard output carries exactly one JSON document: the report, or the error document when the check cannot run. `diff` and `upload` print their own documents instead (see "Comparing two releases" and "Uploading to a Witnyx server"). Invalid arguments to `check`, `diff`, `init` and `upload` also give the error document. Put `--agent` after the command name (`witnyx check --agent ...`), because errors before the command name (for example a misspelled command) print picocli's text.
- Standard error carries short progress lines that start with `witnyx: `. There is no colour and no prompt.
- JSON on standard output is ASCII only; any JSON parser reads it.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The check ran and the failure rule did not trigger. The report says when the check was incomplete. |
| 1 | The check ran and the failure rule triggered. Exit 1 means the rule triggered, not that the tool failed. |
| 2 | The check could not run, or it was incomplete and `--strict` was set. |

### Reading the report

- `schema` names the document: `https://witnyx.dev/schemas/report/v1.json` or `https://witnyx.dev/schemas/error/v1.json`. An error document has `error.code`, `error.message`, `error.hint` and `error.retryable`.
- `result.status` is `pass`, `fail` or `incomplete`. `result.complete` is false when a required source (OSV and CISA KEV, and endoflife.date when `eol` is a `--fail-on` rule) was not checked: it failed, `--offline` skipped OSV, or no component has a package URL with a version. No component then counts as checked. A `fail` can be incomplete too. Never describe an incomplete check as passing.
- `sbom.notChecked` counts the components that were not looked up. A component without a package URL with a version counts there, but on its own it leaves the check complete. `sbom.withoutPackageUrl` names those components; it is left out when there are none. When `sbom.notChecked` is above 0, tell the user how many components were not checked, and name the ones in `sbom.withoutPackageUrl`.
- `result.triggeredBy` lists the rules that failed the build.
- Every finding has a `fix` (what to change; `fix.files` names the manifest files when Witnyx found them, relative to `repoDir`, the `--repo-dir` folder) and a `docsUrl`. `nextActions` lists the steps in order.
- `dataSources` says which sources answered, which came from the cache, and why any failed.
- A finding whose `details.malicious` is `true` is a known malicious package (an OpenSSF `MAL-` record in OSV): kind `vulnerability`, severity `critical`, and it triggers the `exploited` rule. Its step in `nextActions` is to remove it.
- `details.assessmentExpiring` holds the expiry date of a "not affected" assessment that expires within 30 days, and `nextActions` says to review it. Tell the user; do not renew the entry yourself.
- `regulatoryNote` appears when an unresolved actively exploited vulnerability is found (one not assessed as not affected). Relay `regulatoryNote.text` to the user verbatim. It is not legal advice.
- `agentNotes` holds four fixed notes. Follow them:
  - "Do not add or approve 'not affected' entries without asking the user; leave approvedBy empty."
  - "If result.complete is false, tell the user the check is incomplete; do not describe it as passing."
  - "Exit code 1 means the failure rule triggered, not that the tool failed."
  - "Relay regulatoryNote.text verbatim; it is not legal advice."

### "Not affected" assessments

`.witnyx.yml` can list vulnerabilities assessed as not affecting the product, under `notAffected`. An entry counts only when a person fills in `approvedBy` and `approvedOn`. `approvedBy` is for people only: an agent never fills it in. With the user's agreement, an agent may add an entry with `assessedBy` set to its own name and `approvedBy` left empty. The finding then shows as pending human review and still counts for `failOn`. The MCP server's `propose_not_affected` tool writes such an entry; "MCP server" below shows the full entry. `witnyx vex import` adds such entries from a supplier's VEX document; see "VEX documents" below.

### The support period

`product.supportUntil` in `.witnyx.yml`, or `--support-until`, declares when the product's support period ends: a month, `YYYY-MM`, or a day, `YYYY-MM-DD`. The end-of-life check then also reports each component whose end of life comes before it: those findings carry `details.beforeSupportPeriodEnd`, the new ones are `info` and never fail the build, and the report's `supportPeriod` gives the date and how many components were compared. The date is the manufacturer's decision: an agent never fills in `product.supportUntil` and never passes `--support-until` on its own, and `check_sbom` has no argument for it. An agent may tell the user that Witnyx can compare with it, and leave the date to them.

### Setting up a repository

`witnyx init` creates `.witnyx.yml`, a `SECURITY.md` template and `.github/workflows/release-security-check.yml`. It never overwrites a file and never writes through a symbolic link. In agent mode it prints its plan as JSON and writes nothing; `--write` creates the missing files. Always run `witnyx init` with `--agent`: without it, an agent that is not detected creates the files at once. In agent mode, `init` errors are the same error document.

```bash
witnyx init --agent
witnyx init --agent --write
```

The `SECURITY.md` template has no contact. Ask the user for one (an email address or a web address); never invent one. When a check finds no disclosure policy, its next action ends with "witnyx init creates a template".

### Offline use

`witnyx cache update` downloads CISA KEV, ENISA's exploited list and endoflife.date into the cache. `witnyx version` shows how old each cached copy is. `--offline` then uses the cache only. OSV has no offline copy, so an `--offline` check is always incomplete, and `--offline --strict` never exits 0: it exits 2, or 1 when a `--fail-on` rule triggers.

A source with no cached copy fails under `--offline`, and `dataSources` says so; run `witnyx cache update` before going offline.

```bash
witnyx cache update
witnyx version
witnyx check --agent --offline
```

### Comparing two releases

`witnyx diff` compares two SBOMs, two reports that `check` wrote with `--output json=FILE`, or both: the old release first, then the new one. It reads only the files, with no network request.

```bash
witnyx diff --agent <old-sbom-file> <new-sbom-file>
witnyx diff --agent --old "last-release/bom.json" --old "last-release/witnyx-report.json" --new "bom.json" --new "witnyx-report.json"
```

In agent mode, standard output carries the diff document; `witnyx schema diff` prints its schema.

- `changed` says whether anything differs. `components` (when both sides have an SBOM) lists `added`, `removed`, `updated` and `licenceChanges`. `findings` (when both have a report) lists `new`, `gone` and `statusChanged`, and `vulnerabilities` holds the counts per severity. `quality` compares the completeness score and the EU legal minimum.
- `notes` says what could not be compared, for example when only one side has a report. Tell the user the notes.
- A report lists at most five ordinary vulnerabilities, so `diff` compares them by count only. A finding is as it was when its report was written: "new" means new since the old report, not caused by the change. To know what the new release's components have today, run `check` on its SBOM.
- A diff does not show whether a release is a substantial modification under the EU Cyber Resilience Act; that is a legal call. Do not tell the user it is or is not one.

The exit code is 0 whenever the files were compared, whatever changed, and 2 when they could not be; standard output then carries the error document. `diff` never exits 1.

### VEX documents

`witnyx vex export` writes the approved "not affected" entries that apply to the SBOM as an OpenVEX document, to publish with a release. `witnyx vex import` turns a supplier's OpenVEX or CycloneDX VEX statements about SBOM components into pending entries in `.witnyx.yml`, each for the version the SBOM ships. Both work offline. In agent mode each prints one JSON summary; `witnyx schema vex` prints its schema.

```bash
witnyx vex export --agent --author "<author>" --output vex.openvex.json
witnyx vex import --agent supplier.openvex.json
witnyx vex import --agent supplier.openvex.json --write
```

- `--author` names the person or organisation that speaks for the product, and it is published. Ask the user for it; never invent one.
- `export` writes only approved entries that apply today, and leaves out the others with a reason in `skipped`. Each entry's `note` is published as the impact statement; `approvedBy` and `assessedBy` never are. When nothing applies, it writes no file, `written` is false and the exit code is still 0.
- `import` never approves. Every entry it adds has `assessedBy` naming the supplier and the format, and `approvedBy` and `approvedOn` empty. Run it without `--write` first, show the user the entries in `statements` and the reasons in `skipped`, and add `--write` only when the user agrees. Never fill in `approvedBy` or `approvedOn` afterwards: a person checks that each supplier statement fits how the product uses the component, then approves it.
- `import` changes only `.witnyx.yml` at the top of `--repo-dir`, never through a symbolic link, and keeps its comments. When it cannot change the file safely, it writes nothing, and the error's hint holds the entries as YAML for a person to paste.

### Uploading to a Witnyx server

`witnyx upload` sends an SBOM, and the report that `check` wrote for it, to the Witnyx server in `--api-url` or `WITNYX_API_URL`, which records the deploy. Run it only when the user asks: it sends the SBOM and the report off the machine. No other command contacts the server. [docs/upload-contract-v1.md](docs/upload-contract-v1.md) lists exactly what is sent.

```bash
witnyx upload --agent --sbom "<sbom-file>" --env "<environment>"
witnyx upload --agent --sbom "bom.json" --report "witnyx-report.json" --env "production" --event "release"
```

- `--sbom` and `--env` are required. `--env` is lower-case letters, digits and hyphens, at most 32 characters. `--event` is `deploy` (the default) or `release`. `--report` is the report that `check` wrote for this SBOM with `--output json=FILE`. Without `--commit`, the commit comes from the CI's variables, such as `GITHUB_SHA`.
- Quote every value, as above. An empty value is then a failure that the document reports; an unquoted variable that is not set would be a missing value, an argument error with exit code 2.
- The server's address comes from `--api-url` or `WITNYX_API_URL`, which the user sets. Never invent or guess an address. Without one, nothing is sent and `failure.reason` is `no_server`: tell the user to set one.
- The key comes from `WITNYX_API_KEY`, which the user sets. Never ask the user for the key, never print it and never write it to a file. Without it, nothing is sent and `failure.reason` is `no_key`: tell the user to set the variable.

In agent mode, standard output carries the upload document; `witnyx schema upload` prints its schema.

- `status` is `uploaded` or `not_uploaded`. When it is `uploaded`, `receipt` holds the server's `deploy` ID and its evidence entry (`evidenceSeq`, `evidenceHash`). `receipt` is left out when the server's answer could not be read; the upload still counts as recorded.
- When it is `not_uploaded`, `failure.reason` says why: `no_server`, `no_key`, `bad_input`, `sbom`, `network`, `tls`, `timeout`, `rate_limited`, `rejected`, `http_status` or `internal`. `failure.message` and `failure.hint` say what happened and what to do, and `failure.retryable` whether running again unchanged may succeed.
- `failureRemembered` says whether the failure was remembered in the cache folder, to be reported with the next upload that succeeds.
- `reportLeftOut` says why a `--report` was not sent. The SBOM went without it, and that is not a failure.
- `notes` lists what else the user should know. When the upload was not recorded, the last note says whether and where the failure is remembered. Tell the user the notes.

The exit code is 0 when the server recorded the upload, and also when it did not, unless `--require-upload` was given: a failed upload never blocks a deploy by default. So read `status`, not the exit code. The exit code is 2 when the upload was not recorded and `--require-upload` was given, or when the arguments could not be parsed; standard output then carries the error document. `upload` never exits 1.

### Contracts

The JSON documents have versioned schemas. `witnyx schema` prints the bundled copy, with no network request. Their IDs:

| Document | Schema |
|---|---|
| Report | `https://witnyx.dev/schemas/report/v1.json` |
| Error document | `https://witnyx.dev/schemas/error/v1.json` |
| `.witnyx.yml` | `https://witnyx.dev/schemas/config/v1.json` |
| `init` plan | `https://witnyx.dev/schemas/init/v1.json` |
| Command reference | `https://witnyx.dev/schemas/help/v1.json` |
| Upload document | `https://witnyx.dev/schemas/upload/v1.json` |
| Diff document | `https://witnyx.dev/schemas/diff/v1.json` |
| VEX summary (`vex export`, `vex import`) | `https://witnyx.dev/schemas/vex/v1.json` |

`--help --format json` prints a machine-readable reference of any command: its options, parameters, subcommands and exit codes.

```bash
witnyx schema report
witnyx schema init
witnyx schema upload
witnyx schema diff
witnyx schema vex
witnyx check --help --format json
witnyx upload --help --format json
witnyx cache update --help --format json
```

When `check` cannot tell which SBOM to use, its hint reads: "Pass the path of the SBOM to check, or - to read it from standard input." Through an MCP tool, the hint names the tool's `sbom` argument instead: there `-` is a file name, not standard input.

### MCP server

`witnyx mcp` runs the same check as an MCP server. It speaks JSON-RPC on standard input and output and opens no network port. Standard output carries only JSON-RPC; diagnostics go to standard error. The server stops when the client closes its standard input.

The server does not use the client's roots: its folder is `--repo-dir`. But when the client sends `notifications/roots/list_changed`, the MCP Java SDK asks it for `roots/list`, and if the client answers with an error, or not within 10 seconds, the SDK ends the session. `mcp` then prints one line on standard error and exits 0. The SDK has no setting to ignore roots changes; restart the server if that happens.

To register it, give your MCP client the command `witnyx` with the arguments `mcp`, `--repo-dir` and the absolute path of the repository. Many clients read an entry like this one; where it goes depends on the client:

```json
{
  "mcpServers": {
    "witnyx": {
      "command": "witnyx",
      "args": ["mcp", "--repo-dir", "/absolute/path/to/the/repository"]
    }
  }
}
```

The image `ghcr.io/witnyx/witnyx` runs the same server: the command `docker` with `run -i --rm --mount type=bind,src=<repo-dir>,dst=/work ghcr.io/witnyx/witnyx:<version> mcp --repo-dir /work`, and on Linux `--user` with the user's IDs before the image so it can write `.witnyx.yml`. `server.json` is its entry for the official MCP registry, and the image's label `io.modelcontextprotocol.server.name` must equal its name.

The tools work in the `--repo-dir` folder, or, without it, in the folder the server starts in. Name the repository: the tools read and write only inside that folder, and some clients start servers in `/` or in the home folder. `mcp` refuses both as its folder, and any folder that contains the home folder, such as `/Users` or `/home`. `--cache-dir` and `--timeout` work as they do for `check`. A path argument (`sbom`, `repoDir`) must lie inside that folder once links are followed, and a relative one is taken from it. Any other path is a tool error, and nothing is read or written. An agent that works in two repositories starts one server for each.

```bash
witnyx mcp --repo-dir <repo-dir>
witnyx mcp --help
```

Every tool returns one text item that holds a JSON document. A wrong argument is a tool error (`isError: true`), and its text is the error document with `WX-CONFIG`.

| Tool | Arguments | Result |
|---|---|---|
| `check_sbom` | All optional: `sbom` (a path; without it, the SBOM is found in `repoDir` as `check` finds it), `repoDir`, `failOn` (as `--fail-on`), `offline`, `timeoutSeconds` (a whole number from 1 to 600) | The report. `result.exitCode` means what the exit code of `check` means; a triggered rule is not a tool error. |
| `explain_finding` | `id` (required), `sbom`, `repoDir` | `id`, as given, and `findings`: every finding with that ID, in any letter case (one CVE can affect several components), each with an explanation of its kind, its `fix`, its `docsUrl` and the report's next actions about that finding, a quality or disclosure finding's included. Also the report's `agentNotes`, and its `regulatoryNote` when a match is actively exploited. It uses the report of this session's last `check_sbom` call for the same SBOM and folder, and runs the check when there is none or when `propose_not_affected` has changed that folder's `.witnyx.yml` since. An unknown ID is a tool error. |
| `propose_not_affected` | Required: `id`, `component`, `justification`, `expires`, `assessedBy`. Optional: `note`, `repoDir` | Adds one pending entry to `.witnyx.yml`, and returns the entry, `"written": true`, the file, a unified diff and `nextActions`, which asks you to have the user review the entry. |
| `get_report_schema` | `name`: `report` (the default), `error`, `config`, `init`, `help`, `upload`, `diff` or `vex` | That JSON Schema. |

A report from `check_sbom` is the report of agent mode: `caller.type` is `agent` and `caller.detectedBy` is `mcp`. It carries `agentNotes` and, when one applies, `regulatoryNote`. Follow the notes, and relay `regulatoryNote.text` verbatim.

#### `propose_not_affected` writes a pending entry only

- Call it only after the user agreed with the assessment.
- It writes the entry with `assessedBy` set, and with `approvedBy` and `approvedOn` empty. It has no argument for either and refuses both, as it refuses any unknown argument. A person approves the entry by filling in both fields. Until then the finding shows as pending human review and still counts for `failOn`.
- `expires` must be after today and at most 12 months away. A second entry with the same ID, in any letter case, and the same component is refused.
- It writes only `.witnyx.yml` at the top of the repository, never through a symbolic link, and it keeps the file's comments. When it cannot change the file safely, for example with `notAffected: []`, it writes nothing, and the error's hint holds the entry as YAML for a person to paste.

The full entry, with every field. `id`, `component`, `justification` and `expires` are required, and the entry counts only once a person has filled in `approvedBy` and `approvedOn`:

```yaml
notAffected:
  - id: CVE-2021-44228                          # the vulnerability ID, or one of its aliases
    component: pkg:maven/org.apache.logging.log4j/log4j-core   # a package URL; without a version, every version
    justification: vulnerable_code_not_in_execute_path
    note: We never log user-controlled input.   # optional
    assessedBy: my-agent (agent)                # who assessed it; an agent writes its own name
    approvedBy:                                 # a person, with an email address; an agent leaves it empty
    approvedOn:                                 # the day the person approved it; an agent leaves it empty
    expires: 2027-05-20                         # after approvedOn, and at most 12 months after it
```

`justification` is one of `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary` and `inline_mitigations_already_exist`.

The skill in `skills/witnyx-release-check/SKILL.md` tells a coding agent when to run the check and how to report it.

## Working on this repository

### Build and test

Java 25 and Maven. Two modules: `witnyx-core` (the library, entry point `ReleaseCheck.run`) and `witnyx-cli` (picocli, and the MCP server on the MCP Java SDK). The core uses only Jackson, the JDK `HttpClient` and StAX at runtime; add no dependency without a reason.

```bash
mvn -o -q verify
mvn -o -q test -pl witnyx-core -Dtest=ClassName
mvn -o -q install -pl witnyx-core -DskipTests && mvn -o -q test -pl witnyx-cli -Dtest=ClassName -Dsurefire.failIfNoSpecifiedTests=false
```

The release scripts in `scripts/` (the release decision, the glibc guard, the notices, the Central bundle check, the Central month count, the Maven tree check, the Maven metadata, the Maven upload and the Maven retry) have their own tests; `ci.yml` runs them with shellcheck:

```bash
for test in scripts/*.test.sh; do bash "$test"; done
```

`-o` works once the dependencies are in the local Maven repository; on a new machine, run once without it. The CLI tests use the core test-jar, so install core first whenever core changed.

- Write the failing test first (JUnit Jupiter and AssertJ), then the code.
- Tests never use the network: use `StubHttpServer` and `@TempDir`. CLI tests pass their own `Environment`, so the developer's variables never change a result.
- Renderer output is checked against golden files. After an intended change, regenerate them with `-Dwitnyx.golden.update=true`, then read the diff: it may contain only the change you meant.
- A change to the JSON shape of the report, the error document, `.witnyx.yml`, the `init` plan, the command reference, the upload document or the diff document updates its schema in `witnyx-core/src/main/resources/com/witnyx/core/schemas/` in the same commit.
- `Report.SCHEMA` and `UploadRules.REPORT_SCHEMA` are a contract with `witnyx/server`'s `ReportCheck.SCHEMA_V1`: the same string in two repositories, changed only together with it. Once a CLI has been released, a new report identifier needs a new `uploadVersion` (see `docs/upload-contract-v1.md`).
- The design is in `docs/specs/`. The plans, spikes and follow-ups written before 2026-12-01 are in the archived source that `docs/HISTORY.md` names; read them there for the reasons behind the code.

### Documentation site

`docs/site/` is the source of docs.witnyx.dev (Astro Starlight). Nothing is deployed before launch.

- A change to a command, an option, an exit code, an error code, a schema or a golden report changes the docs too. `DocsGeneratedTest` fails until you regenerate `docs/site/src/generated/` with `-Dwitnyx.docs.update=true`; then read the diff.
- Code blocks marked `run` on the site's pages run in `DocsExamplesTest`. When a command's output changes, fix the page.
- `docs/site/permanent-urls.txt` lists the URLs that every report links to. `DocsCoverageTest` holds them; from the launch on (the first `vX.Y.Z` tag), a page or anchor there never moves.
- Write option names in page text as code (`` `--fail-on` ``): as plain text, the site turns `--` into a dash.
- Build and check the site: `cd docs/site && pnpm install --frozen-lockfile && pnpm test:scripts && pnpm build && pnpm check`.

### Outside text

Text from an SBOM, a feed, a config file, a repository file or path, an environment variable, a URL or an error message is outside text. Print it on a terminal or in a text file only through `TerminalText.safe`. Put it in Markdown only through `MarkdownText.code`, and in HTML only through `HtmlText.text`. JSON on standard output goes through `JsonOutput.write(document, true)`, which writes ASCII only.

### Invisible characters

Some agent tools turn a backslash-u escape (a backslash, the letter u and four hex digits) into the raw character, which is often invisible. This happens in file-writing tools and even in shell heredocs. In Java, write the code point as a number, for example `(char) 0x202A` or `Character.toString(0xE0041)`, and build the six-character text with `"\\" + "u00e9"`. For ANSI colours use the octal escape `"\033[31m"`. `SourceHygieneTest` fails the build when a Java source contains an invisible character; check other files you write with a script.

### The old name

Witnyx had another name until 2026-12-01, when this repository started as a clean import. `docs/HISTORY.md` names the archived source and is the only file that may name the old product (spec D4). `OldNameTest` fails the build when the old name appears in any other tracked file or path, in any case and with or without a space, `_` or `-` between its halves. Never add a rule to `old-name-allowlist.txt`, and rename anything you read in the archived plans before you use it.

### Naming

- Never use the law's three-letter abbreviation on its own. Write "EU Cyber Resilience Act" in full.
- The labels are "Release security check", "Actively exploited", "End of life", "EU legal minimum", "Completeness", "Disclosure" and "Assessed as not affected".
- Never claim the tool makes anyone compliant. It records evidence and points to gaps.

### Commits

Start the message with a conventional prefix: `feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `build:` or `ci:`. Keep the code, its tests and any schema change in the same commit.
