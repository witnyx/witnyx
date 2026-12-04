## Usage

```text
witnyx schema [-hV] [--format=FORMAT] [NAME]
```

## Arguments

| Argument | Required | Default | Description |
|---|---|---|---|
| `NAME` | no | `report` | report, error, config, init, help, upload, diff or vex (default: report). |

## Options

| Option | Value | Default | Description |
|---|---|---|---|
| `-h`, `--help` |  |  | Show this help message and exit. |
| `-V`, `--version` |  |  | Print version information and exit. |
| `--format` | `FORMAT` |  | With `--help`: text (the default) or json, a machine-readable reference. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. |
| 2 | Could not run: a usage error, an input error or a failed download. |
