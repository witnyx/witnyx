## Usage

```text
witnyx diff [-hV] [--[no-]agent] [--no-color] [--format=FORMAT] [--new=FILE]... [--old=FILE]... [--output=FORMAT=PATH]... [FILE...]
```

## Arguments

| Argument | Required | Default | Description |
|---|---|---|---|
| `FILE` | no |  | The old file, then the new one: each an SBOM (CycloneDX JSON or XML, SPDX 2.2/2.3 JSON) or a report that witnyx check wrote with `--output` json=FILE. Short for `--old` FILE `--new` FILE. |

## Options

| Option | Value | Default | Description |
|---|---|---|---|
| `--old` | `FILE` (repeatable) |  | A file of the old side: an SBOM or a report. Give it twice for an SBOM and a report. |
| `--new` | `FILE` (repeatable) |  | A file of the new side: an SBOM or a report. Give it twice for an SBOM and a report. |
| `--output` | `FORMAT=PATH` (repeatable) |  | Also write the diff to a file. FORMAT is text, markdown or json, for example `--output` markdown=diff.md for a pull-request comment. Repeatable; a format may name several files. When the files cannot be compared, json files get the error document instead. |
| `--no-color` |  |  | Plain ASCII text on the terminal (also when NO\_COLOR is set). |
| `--agent`, `--no-agent` |  |  | Agent mode: exactly one JSON document on standard output (the diff, or the error document when the files cannot be compared) and short progress lines on standard error. On by default when the environment shows an AI coding agent; `--no-agent` turns it off. |
| `-h`, `--help` |  |  | Show this help message and exit. |
| `-V`, `--version` |  |  | Print version information and exit. |
| `--format` | `FORMAT` |  | With `--help`: text (the default) or json, a machine-readable reference. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Compared the two sides, whatever changed. |
| 2 | Could not compare: a usage error, a file that could not be read, or nothing that both sides have. |
