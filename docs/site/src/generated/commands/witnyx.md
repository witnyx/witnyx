## Usage

```text
witnyx [-hV] [--format=FORMAT] [COMMAND]
```

## Options

| Option | Value | Default | Description |
|---|---|---|---|
| `-h`, `--help` |  |  | Show this help message and exit. |
| `-V`, `--version` |  |  | Print version information and exit. |
| `--format` | `FORMAT` |  | With `--help`: text (the default) or json, a machine-readable reference. |

## Subcommands

| Command | Description |
|---|---|
| `check` | Run the release security check on an SBOM. |
| `diff` | Compare two SBOMs, two reports that witnyx check wrote, or both: the components added, removed and updated, licence changes, the findings new and gone, and the change in SBOM quality. It reads only the files, with no network request, and exits 0 whatever changed. |
| `upload` | Send an SBOM, and the report that check wrote for it, to your Witnyx server, which records the deploy. The server's address is `--api-url` or WITNYX\_API\_URL, and the key is read from WITNYX\_API\_KEY. A failed upload prints a warning and exits 0, unless `--require-upload` is given, and is reported with the next upload that succeeds. |
| `init` | Create .witnyx.yml, a SECURITY.md template and a GitHub workflow in the repository. Existing files are never changed. |
| `mcp` | Start an MCP server for coding agents on standard input and output. It runs until the client closes standard input. |
| `cache` | Manage the cache of public data. |
| `vex` | Export approved "not affected" assessments as OpenVEX, or import a supplier's VEX statements as entries pending human review. |
| `schema` | Print the JSON Schema of the report, the error document, .witnyx.yml, the init plan, the command reference, the upload document, the diff document or the VEX summary. |
| `version` | Print the version, the cache folder and the age of each cached data source. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. |
| 2 | Could not run: a usage error, an input error or a failed download. |
