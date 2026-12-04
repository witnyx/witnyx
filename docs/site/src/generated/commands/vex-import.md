## Usage

```text
witnyx vex import [-hV] [--[no-]agent] [--write] [--expires=DATE] [--format=FORMAT] [--repo-dir=DIR] [--sbom=SBOM] VEX
```

## Arguments

| Argument | Required | Default | Description |
|---|---|---|---|
| `VEX` | yes |  | The supplier's VEX document: OpenVEX, or a CycloneDX BOM in JSON with a vulnerabilities list. |

## Options

| Option | Value | Default | Description |
|---|---|---|---|
| `--sbom` | `SBOM` |  | Path to a CycloneDX (JSON or XML) or SPDX 2.2/2.3 JSON SBOM (default: found in `--repo-dir` as witnyx check finds it). |
| `--expires` | `DATE` |  | When the new entries must be reviewed again: a date written YYYY-MM-DD, after today and at most 12 months away (default: 12 months from today). |
| `--write` |  |  | Add the entries to .witnyx.yml in `--repo-dir`; without it, import only shows what it would add. |
| `--repo-dir` | `DIR` | `.` | The repository root (default: the current directory). |
| `--agent`, `--no-agent` |  |  | Agent mode: print the summary as one JSON document (vex-v1.json) and short notes on standard error (default: detected from the environment). |
| `-h`, `--help` |  |  | Show this help message and exit. |
| `-V`, `--version` |  |  | Print version information and exit. |
| `--format` | `FORMAT` |  | With `--help`: text (the default) or json, a machine-readable reference. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. |
| 2 | Could not run: a usage error, an input error or a failed download. |
