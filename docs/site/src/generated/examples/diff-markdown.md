## Witnyx diff — `my-app` `2.4.0` → `2.4.1`

- **Components:** 2 added, 1 removed, 2 updated, 1 licence change
- **Findings:** 2 new (1 actively exploited, 1 known malicious package), 1 gone, 1 changed status
- **Completeness:** 20 → 20 · **EU legal minimum:** fail → fail

| | Old | New |
|---|---|---|
| SBOM | `release-2.4.0/bom.json` (CycloneDX `1.6`, 5 components) | `bom.json` (CycloneDX `1.6`, 6 components) |
| Report | `release-2.4.0/witnyx-report.json`, checked `2026-11-02T10:00:00Z`: `pass` | `witnyx-report.json`, checked `2026-12-04T09:00:00Z`: `fail` |

### Components

**Added (2)**

| Component | Versions | Licences |
|---|---|---|
| `pkg:npm/flatmap-stream` | `0.1.1` | `MIT` |
| `pkg:npm/left-pad` | `1.3.0` | `MIT`, `WTFPL` |

**Removed (1)**

| Component | Versions | Licences |
|---|---|---|
| `pkg:npm/request` | `2.88.2` | `Apache-2.0` |

**Updated (2)**

| Component | Old | New |
|---|---|---|
| `pkg:npm/lodash` | `4.17.20` | `4.17.21` |
| `vendored-lib` | `1.0` | `1.1` |

**Licence changes (1)**

| Component | Old | New |
|---|---|---|
| `pkg:npm/licence-flip` | `MIT` | `GPL-3.0-only` |

### Findings

**New (2)**

| Kind | ID | Component | Severity | Status |
|---|---|---|---|---|
| Actively exploited | `CVE-2021-44228` | `org.apache.logging.log4j:log4j-core` `2.14.1` | critical | active |
| Known malicious package | `MAL-2025-20690` | `flatmap-stream` `0.1.1` | critical | active |

**Gone (1)**

| Kind | ID | Component | Severity | Status |
|---|---|---|---|---|
| Disclosure | `disclosure:security-md` |  | medium | active |

**Changed status (1)**

| Kind | ID | Component | Old | New |
|---|---|---|---|---|
| Actively exploited | `CVE-2021-45046` | `org.apache.logging.log4j:log4j-core` `2.14.1` | active | assessed as not affected |

**Vulnerabilities by severity.** A report lists at most five of them, so they are compared by count.

| | Old | New |
|---|---|---|
| critical | 0 | 1 |
| high | 1 | 0 |
| medium | 0 | 1 |
| low | 0 | 0 |
| unknown | 0 | 0 |
| Assessed as not affected | 0 | 1 |
| Pending human review | 0 | 0 |

### Quality

| | Old | New |
|---|---|---|
| Completeness | 20 (`bsi-tr-03183-2@2.1.0`) | 20 (`bsi-tr-03183-2@2.1.0`) |
| EU legal minimum | fail | fail |

Both SBOMs scored by this version of Witnyx. Our reading of the EU Cyber Resilience Act; not legal advice.
