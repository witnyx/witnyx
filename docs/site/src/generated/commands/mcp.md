## Usage

```text
witnyx mcp [-hV] [--cache-dir=DIR] [--format=FORMAT] [--repo-dir=DIR] [--timeout=SECONDS]
```

## Options

| Option | Value | Default | Description |
|---|---|---|---|
| `--repo-dir` | `DIR` | `.` | The repository root (default: the current directory). |
| `--cache-dir` | `DIR` |  | Cache directory for public data (default: the platform's cache folder). |
| `--timeout` | `SECONDS` | `120` | Time budget in seconds (default: 120). |
| `-h`, `--help` |  |  | Show this help message and exit. |
| `-V`, `--version` |  |  | Print version information and exit. |
| `--format` | `FORMAT` |  | With `--help`: text (the default) or json, a machine-readable reference. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. |
| 2 | Could not run: a usage error, an input error or a failed download. |
