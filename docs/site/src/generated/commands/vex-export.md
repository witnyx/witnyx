## Usage

```text
witnyx vex export [-hV] [--[no-]agent] --author=NAME [--config=FILE] [--format=FORMAT] --output=FILE [--product=PURL_OR_IRI] [--repo-dir=DIR] [--sbom=SBOM]
```

## Options

| Option | Value | Default | Description |
|---|---|---|---|
| `--author` | `NAME` |  | Who issues the document: the person or organisation that speaks for the product, for example "Example Corp PSIRT". It is published. |
| `--output` | `FILE` |  | The OpenVEX file to write, for example vex.openvex.json. Nothing is written when no approved entry applies. |
| `--product` | `PURL_OR_IRI` |  | The product the statements are about: a package URL or another absolute IRI (default: the package URL the SBOM gives the product). |
| `--sbom` | `SBOM` |  | Path to a CycloneDX (JSON or XML) or SPDX 2.2/2.3 JSON SBOM (default: found in `--repo-dir` as witnyx check finds it). |
| `--config` | `FILE` |  | Config file (default: .witnyx.yml in `--repo-dir`, when it exists). |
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
