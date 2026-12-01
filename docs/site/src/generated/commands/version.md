## Usage

```text
witnyx version [-hV] [--cache-dir=DIR] [--format=FORMAT]
```

## Options

| Option | Value | Default | Description |
|---|---|---|---|
| `--cache-dir` | `DIR` |  | Cache directory for public data (default: the platform's cache folder). |
| `-h`, `--help` |  |  | Show this help message and exit. |
| `-V`, `--version` |  |  | Print version information and exit. |
| `--format` | `FORMAT` |  | With `--help`: text (the default) or json, a machine-readable reference. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. |
| 2 | Could not run: a usage error, an input error or a failed download. |
