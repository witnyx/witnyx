## Usage

```text
witnyx check [-hV] [--[no-]agent] [--no-color] [--offline] [--strict] [--cache-dir=DIR] [--config=FILE] [--fail-on=RULES] [--format=FORMAT] [--product-name=NAME] [--product-version=VERSION] [--repo-dir=DIR] [--security-md-url=URL] [--security-txt-url=URL] [--support-until=MONTH] [--timeout=SECONDS] [--output=FORMAT=PATH]... [SBOM]
```

## Arguments

| Argument | Required | Default | Description |
|---|---|---|---|
| `SBOM` | no |  | Path to a CycloneDX (JSON or XML) or SPDX 2.2/2.3 JSON SBOM, or - to read it from standard input, which must arrive within the `--timeout` budget. Without it, the first match in `--repo-dir` of bom.json, bom.xml, \*.cdx.json, \*.cdx.xml, \*.spdx.json, target/bom.json and build/reports/bom.json is checked. |

## Options

| Option | Value | Default | Description |
|---|---|---|---|
| `--fail-on` | `RULES` |  | When to fail the build, comma-separated: exploited, critical, high, eol, quality:&lt;min %&gt; or none (default: failOn in .witnyx.yml, else exploited). |
| `--repo-dir` | `DIR` | `.` | The repository root (default: the current directory). |
| `--config` | `FILE` |  | Config file (default: .witnyx.yml in `--repo-dir`, when it exists). |
| `--security-txt-url` | `URL` |  | Fetch security.txt from this https URL instead of reading .well-known/security.txt in `--repo-dir` (default: securityTxtUrl in .witnyx.yml). |
| `--security-md-url` | `URL` |  | Fetch SECURITY.md from this https URL when `--repo-dir` has none of its own in .github/, the root or docs/, for example the owner's default in its public .github repository. |
| `--output` | `FORMAT=PATH` (repeatable) |  | Also write the report to a file. FORMAT is text, markdown, html, sarif or json, for example `--output` sarif=witnyx.sarif or `--output` html=report.html. Repeatable; a format may name several files. When the check cannot run, json files get the error document instead. |
| `--product-name` | `NAME` |  | Product name for the report (default: product.name in .witnyx.yml, else the SBOM's). |
| `--product-version` | `VERSION` |  | Product version for the report (default: product.version in .witnyx.yml, else the SBOM's). |
| `--support-until` | `MONTH` |  | When the product's support period ends, YYYY-MM or YYYY-MM-DD; the end-of-life check also reports each component whose end of life comes before it (default: product.supportUntil in .witnyx.yml). |
| `--no-color` |  |  | Plain ASCII text without colours on the terminal (also when NO\_COLOR is set). |
| `--agent`, `--no-agent` |  |  | Agent mode: exactly one JSON document on standard output (the report, or the error document when the check cannot run) and short progress lines on standard error. On by default when the environment shows an AI coding agent; `--no-agent` turns it off. |
| `--strict` |  |  | Exit with code 2 when the check is incomplete, unless a `--fail-on` rule triggered (exit code 1). The normal report is still written, with exitCode 2, not the error document. Offline runs are always incomplete, because OSV has no offline copy, so `--offline` `--strict` never exits 0. |
| `--offline` |  |  | Use cached data only; the live vulnerability lookup and the security.txt URL are skipped. |
| `--timeout` | `SECONDS` | `120` | Time budget in seconds (default: 120). |
| `--cache-dir` | `DIR` |  | Cache directory for public data (default: the platform's cache folder). |
| `-h`, `--help` |  |  | Show this help message and exit. |
| `-V`, `--version` |  |  | Print version information and exit. |
| `--format` | `FORMAT` |  | With `--help`: text (the default) or json, a machine-readable reference. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Ran; the failure rule did not trigger. The report says when the check was incomplete. |
| 1 | Ran; the failure rule triggered. This is a result, not a tool failure. |
| 2 | Could not run, or the check was incomplete and `--strict` was set. |
