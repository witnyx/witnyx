## Usage

```text
witnyx init [-hV] [--[no-]agent] [--write] [--format=FORMAT] [--repo-dir=DIR]
```

## Options

| Option | Value | Default | Description |
|---|---|---|---|
| `--repo-dir` | `DIR` | `.` | The repository root (default: the current directory). |
| `--write` |  |  | In agent mode, create the files; without it init only prints its plan. When a person runs init, it creates the files without this flag. |
| `--agent`, `--no-agent` |  |  | Agent mode: print the plan as one JSON document and write only with `--write` (default: detected from the environment). |
| `-h`, `--help` |  |  | Show this help message and exit. |
| `-V`, `--version` |  |  | Print version information and exit. |
| `--format` | `FORMAT` |  | With `--help`: text (the default) or json, a machine-readable reference. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. |
| 2 | Could not run: a usage error, an input error or a failed download. |
