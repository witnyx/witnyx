---
name: witnyx-release-check
description: Run the Witnyx release security check on the project's SBOM and report the result to the user accurately. Use it after adding, removing or upgrading a dependency, and before a release.
---

# Witnyx release security check

Witnyx checks an SBOM for actively exploited vulnerabilities, known malicious packages, end-of-life components, SBOM quality and vulnerability-disclosure readiness. It records evidence and points to gaps. It does not make a product compliant with the EU Cyber Resilience Act or any other law.

## When to run it

- After you add, remove or upgrade a dependency.
- Before a release, a release tag or a release pull request.

## How to run it

1. Build the project, then create or refresh its SBOM. An SBOM made before the build often misses dependencies. If the project has no SBOM tool, ask the user which one to use; syft is one option:

   ```bash
   syft dir:. -o cyclonedx-json@1.6=bom.json
   ```

2. Run the check in agent mode from the repository root:

   ```bash
   witnyx check --agent
   witnyx check <sbom-file> --agent
   ```

   Without a path, Witnyx looks for `bom.json`, `bom.xml`, `*.cdx.json`, `*.cdx.xml`, `*.spdx.json`, `target/bom.json` and `build/reports/bom.json`. To see which version is installed, run `witnyx version`.

3. Read standard output. It is exactly one JSON document. Progress lines on standard error start with `witnyx: `.

## With the MCP server

If the user has registered `witnyx mcp` with your client, you can call its `check_sbom` tool instead of running `witnyx check --agent`. It returns the same JSON report, and everything below applies to it. `explain_finding` explains one finding, and `get_report_schema` returns a JSON Schema. `propose_not_affected` writes a pending "not affected" entry: call it only after the user agreed, and tell them that a person must still fill in `approvedBy` and `approvedOn`.

Register the server with the absolute path of the repository. Its tools read and write only inside that folder, and some clients start servers in `/` or in the home folder, which `mcp` refuses:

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

## How to read the result

- Exit code 0: the check ran and the failure rule did not trigger. Exit code 1: the check ran and the rule triggered; the tool did not fail. Exit code 2: the check could not run, or it was incomplete with `--strict`.
- If `schema` is `https://witnyx.dev/schemas/error/v1.json`, the check could not run. Tell the user `error.message` and `error.hint`.
- `result.status` is `pass`, `fail` or `incomplete`. If `result.complete` is false, say that the check is incomplete and which sources in `dataSources` failed. If `sbom.notChecked` is above 0, say how many components were not checked, and name the ones in `sbom.withoutPackageUrl`: they have no package URL with a version.
- Each finding has a `fix` and a `docsUrl`. `nextActions` lists the steps in order.
- A finding with `details.malicious: true` is a known malicious package: tell the user to remove it and to check the machines that installed it. `details.assessmentExpiring` means a "not affected" assessment expires within 30 days: tell the user, and don't renew it yourself.
- Follow every note in `agentNotes`.
- If `regulatoryNote` is present, give the user `regulatoryNote.text` word for word. It is not legal advice.

## What to tell the user

- What failed, why, and the next actions. Offer to make the upgrades that `fix` names.
- A pass means only that the failure rule did not trigger for this SBOM. Say exactly that.
- Before a release, if the last release's SBOM and report are at hand, `witnyx diff --agent --old <old-sbom-file> --old <old-report-file> --new <sbom-file> --new <report-file>` shows what changed since then. A diff never shows whether a release is a substantial modification: do not say it does.

## Never

- Never fill in `approvedBy` or `approvedOn` in `.witnyx.yml`, and never add or approve a "not affected" entry without asking the user. If the user agrees to record an assessment, set `assessedBy` to your own name and leave `approvedBy` empty: a person approves it.
- Never run `witnyx vex import` with `--write` before the user agreed with the entries that it showed without `--write`, and never approve an imported entry: a person does.
- Never invent the `--author` of `witnyx vex export`: it is published. Ask the user who speaks for the product.
- Never fill in `product.supportUntil` in `.witnyx.yml` or pass `--support-until` on your own: when the product's support period ends is the manufacturer's decision. You may tell the user that Witnyx can compare each component's end of life with that date, and leave the date to them.
- Never call a pass compliance, and never say the product complies with the EU Cyber Resilience Act or any other law.
- Never describe an incomplete check as passing.
- Never treat exit code 1 as a tool failure, and never change the failure rule to make it pass.
- Never invent a security contact for `SECURITY.md`. Ask the user for one.
- Run `witnyx init --agent` and show the plan to the user. Never run `init` without `--agent`, and add `--write` only when the user asked for the files.
- Never run `witnyx upload` unless the user asks for it: it sends the SBOM to the Witnyx server in `--api-url` or `WITNYX_API_URL`. Never invent or guess a server address. Never ask for the key in `WITNYX_API_KEY`, and never print it.
