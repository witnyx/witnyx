## Usage

```text
witnyx upload [-hV] [--[no-]agent] [--require-upload] [--api-url=URL] [--cache-dir=DIR] [--commit=SHA] [--env=NAME] [--event=EVENT] [--format=FORMAT] [--report=FILE] [--sbom=FILE] [--timeout=SECONDS]
```

## Options

| Option | Value | Default | Description |
|---|---|---|---|
| `--api-url` | `URL` |  | Your Witnyx server's address, for example https://witnyx.example.com: https, or http only for an address on this machine such as localhost or 127.0.0.1; no path, query, user name or password. Default: the variable WITNYX\_API\_URL. Without either, nothing is sent. |
| `--sbom` | `FILE` |  | The SBOM to send: CycloneDX (JSON or XML) or SPDX 2.2/2.3 JSON, at most 50 MiB. Required. |
| `--report` | `FILE` |  | The report that witnyx check wrote for this SBOM (`--output` json=FILE), at most 8 MiB. A report the service would refuse is left out, with a note, and the SBOM is sent without it. |
| `--env` | `NAME` |  | The environment of the deploy, for example production: lower-case letters, digits and hyphens, at most 32 characters. Required. |
| `--event` | `EVENT` | `deploy` | deploy or release (default: deploy). |
| `--commit` | `SHA` |  | The commit, 7 to 64 hexadecimal characters (default: the first CI variable that holds one, such as GITHUB\_SHA or CI\_COMMIT\_SHA). |
| `--require-upload` |  |  | Exit with code 2 when the service does not record the upload. Without it, the run prints a warning and exits 0, and the failure is reported with the next upload that succeeds. |
| `--agent`, `--no-agent` |  |  | Agent mode: exactly one JSON document on standard output (the upload document) and short progress lines on standard error. On by default when the environment shows an AI coding agent; `--no-agent` turns it off. |
| `--timeout` | `SECONDS` | `120` | Time budget in seconds (default: 120). |
| `--cache-dir` | `DIR` |  | Cache directory for public data (default: the platform's cache folder). |
| `-h`, `--help` |  |  | Show this help message and exit. |
| `-V`, `--version` |  |  | Print version information and exit. |
| `--format` | `FORMAT` |  | With `--help`: text (the default) or json, a machine-readable reference. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The service recorded the upload; or it did not, and `--require-upload` was not given: a warning, and the failure is remembered and reported with the next upload that succeeds. |
| 2 | The arguments could not be parsed, or the service did not record the upload and `--require-upload` was given. |
