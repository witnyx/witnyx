# Witnyx release security check — design

**Status:** draft for review · **Date:** 2026-11-14 · **Owner:** Deya
**Covers:** v0.1 (CLI, GitHub Action, Docker image, agent-ready contract) and v0.2 (MCP server)

---

## 1. Summary

A free, open-source (Apache-2.0) command-line tool and GitHub Action that reads a software bill of materials (SBOM) and reports, for each release:

1. actively exploited vulnerabilities in shipped components (the only finding that fails a build by default);
2. components past end of life;
3. SBOM quality against the EU legal minimum and the German BSI SBOM standard;
4. vulnerability-disclosure readiness (`SECURITY.md`, `security.txt`);
5. other known vulnerabilities, as counts.

It is Witnyx's developer-acquisition tool. It runs entirely in the developer's CI, needs no account, and is built so AI coding agents can call it safely. The paid hosted service (continuous monitoring, 24-hour reporting clocks, technical files, consultant console) is a separate, later sub-project; this tool's report footer and JSON format lead to it.

## 2. Decisions taken (2026-11-14)

| Topic | Decision |
|---|---|
| Business shape | Solo, self-funded, full-time; keep the option of an AtlasOne integration open (engine stays a standalone service with its own API; IP stays with Deya's company) |
| Go-to-market | Build now, validate in parallel (calls, landing page, AtlasOne warm path); developer-first acquisition |
| Build order | (1) this CLI + Action → (2) free web SBOM checker on the same core, as the landing-page demo → (3) thin Maven/Gradle plugin |
| Where analysis runs | Locally in the developer's CI. Only package IDs and versions go to public data sources. Nothing reaches Witnyx; `upload` sends only to a server the user names. No telemetry |
| Default build failure | Only actively exploited vulnerabilities; everything else warns; configurable with `--fail-on` |
| Packaging | GraalVM native binaries + plain JAR + Docker image; Action downloads the binary |
| License | Apache-2.0 for the CLI, Action, core library and server (`witnyx/server`) |
| Stack | Java 25, Maven, picocli, Jackson; no Spring in core or CLI |
| Naming | No bare "CRA" in any name or label; "EU Cyber Resilience Act" written in full (§13) |
| Agents | Agent-ready contract in v0.1; MCP server in v0.2 (§12) |

## 3. Scope

**In v0.1**

- Read CycloneDX 1.4–1.6 (JSON, XML) and SPDX 2.3 (JSON).
- The five checks (§7), the "not affected" file (§8.3) and `--fail-on` (§8.1).
- Outputs: terminal text, Markdown, HTML, SARIF 2.1.0, JSON (§10).
- Commands `check`, `init`, `cache update`, `schema`, `version` (§9).
- Agent detection, agent mode and guardrails (§12.1–12.4).
- GitHub Action `witnyx/check@v1` (§11); Docker image; Homebrew tap; GitLab and Jenkins snippets.
- Release pipeline with signing, provenance and our own SBOM (§17).

**In v0.2:** `witnyx mcp` (§12.5).

**Later (not in this spec):** `upload` to the hosted service; SPDX 3.0 input; reading/writing VEX files (OpenVEX export and OpenVEX/CycloneDX VEX import added by Plan X3, 2026-12-04: §8.3, §9); reachability analysis; CPE matching through NVD; the web checker; the Maven/Gradle plugin; the hosted service itself.

## 4. Users and the jobs they hire it for

| User | Job |
|---|---|
| Developer at a 5–250 person software or device maker | "Tell me on every build whether we ship something actively exploited, without another noisy scanner" |
| Tech lead / CTO | "Show me where we stand on SBOMs and disclosure before EU customers or the December 2027 deadline ask" |
| AI coding agent working in such a repo | "After I change dependencies, check the release and tell me exactly what to fix, in a format I can act on" |
| Consultancy advising manufacturers | "Run one command on a client's SBOM and get a readable gap list" |

## 5. Architecture

### 5.1 Repositories

| Repository | Contents |
|---|---|
| `github.com/witnyx/witnyx` (this repo) | Maven multi-module build: `witnyx-core`, `witnyx-cli`; specs; test SBOM corpus; `AGENTS.md`, `SECURITY.md`, `LICENSE` |
| `github.com/witnyx/check` | The GitHub Action (`action.yml` must sit at a repository root to be listed on GitHub Marketplace), pinned CLI version and binary checksums |
| `github.com/witnyx/homebrew-tap` | Homebrew formula, updated by the release pipeline |

### 5.2 Modules

**`witnyx-core`** — plain Java 25 library, no framework, minimal dependencies (Jackson core/databind/YAML; JDK `HttpClient`; JDK StAX for XML). Packages:

| Package | Responsibility |
|---|---|
| `com.witnyx.core.sbom` | Internal SBOM model; `SbomReader` implementations for CycloneDX JSON/XML and SPDX 2.3 JSON; format detection |
| `com.witnyx.core.feeds` | Clients for OSV, CISA KEV, ENISA EUVD, endoflife.date; on-disk cache; retry and time budget |
| `com.witnyx.core.checks` | One class per check, all implementing `Check` |
| `com.witnyx.core.policy` | `--fail-on` evaluation; `.witnyx.yml` loading and validation; "not affected" matching |
| `com.witnyx.core.report` | Report model; renderers for text, Markdown, HTML, SARIF, JSON; JSON Schemas |
| `com.witnyx.core.agent` | Caller detection; agent notes; regulatory note text |

The single entry point is `ReleaseCheck.run(Sbom sbom, CheckOptions options) → Report`. It holds no static state, and feed clients are injected, so the web checker, the Maven/Gradle plugin and the MCP server can call it in-process.

We write our own SBOM readers on top of Jackson and StAX instead of using the CycloneDX and SPDX Java libraries: we need a small subset of fields, it keeps the dependency tree small, and it avoids reflection-heavy code that complicates the GraalVM native image.

**`witnyx-cli`** — picocli commands (with picocli's annotation processor generating native-image configuration), compiled to a native binary with GraalVM Native Build Tools (`native-maven-plugin`). Also produces a runnable JAR.

### 5.3 Data flow

```
SBOM file ─▶ SbomReader ─▶ Sbom (components: name, version, purl, hashes, licences, supplier, dependencies)
                                   │
                                   ▼
        feeds: OSV batch query ─▶ vulnerabilities per component (CVE / GHSA aliases merged)
               CISA KEV         ─▶ exploited flag + date added + ransomware use
               ENISA EUVD       ─▶ "also listed by ENISA" + EUVD ID
               endoflife.date   ─▶ support end dates
                                   │
                                   ▼
        checks (5) ─▶ findings ─▶ policy (.witnyx.yml, --fail-on) ─▶ Report ─▶ renderers ─▶ exit code
```

## 6. Data sources

| Source | Endpoint and use | Cache | Notes |
|---|---|---|---|
| OSV (`api.osv.dev`) | `POST /v1/querybatch` (up to 1,000 queries per request) with each component's purl and version; then `GET /v1/vulns/{id}` for details (aliases, severity, fixed versions). Up to 8 requests in parallel | None across runs (always live); de-duplicated within a run | Covers Maven, npm, PyPI, Go, NuGet, crates.io, RubyGems, Packagist and Linux distribution packages, including GitHub advisories |
| CISA KEV | Single JSON catalogue, keyed by CVE | 24 h; a copy up to 7 days old may be used if the download fails (noted in the report) | Source of truth for "actively exploited" |
| ENISA EUVD (`euvdservices.enisa.europa.eu/api`) | Exploited list → tag findings "also listed by ENISA" and show the EUVD ID | 24 h | **Spike S1:** the simple `/exploitedvulnerabilities` endpoint appears to return only the latest few entries; confirm a reliable way to get the full exploited set (e.g. paged `/vulnerabilities?exploited=true`). If none, v0.1 ships without the ENISA tag |
| endoflife.date (v1 API, beta) | Release cycles and support end dates per product | 24 h | **Spike S2:** no confirmed purl-to-product lookup; v0.1 uses our own mapping file `eol-map.json` (purl pattern → product slug → version-to-cycle rule), starting with ~30 common frameworks and runtimes across Java, JavaScript, Python and .NET |

**HTTP:** JDK `HttpClient`; `User-Agent: witnyx/<version> (+https://witnyx.com)` (no user or repository data); connect timeout 10 s, request timeout 30 s; 3 retries with exponential backoff, honouring `Retry-After`; whole-run time budget 120 s (`--timeout`).

**Cache directory:** `$XDG_CACHE_HOME/witnyx`, else `~/.cache/witnyx` (Linux), `~/Library/Caches/witnyx` (macOS), `%LOCALAPPDATA%\witnyx\cache` (Windows); overridable with `--cache-dir`. The Action persists it with `actions/cache`, keyed by date.

**Matching rules**

- A component is matched only by its purl. Components without a purl are counted as "not checked" and named in the report.
- Distribution release and epoch (2026-12-04): the purl's `distro` and `epoch` qualifiers are read beside it and never change which component it names, so "not affected" matching, `diff` and end of life ignore them. OSV is sent the purl without qualifiers: it answers `distro=debian-12`, as syft writes it, with no vulnerabilities, and ignores `epoch`. For an `rpm` or `deb` version without its own epoch, the `epoch` goes in front before any comparison (`1:1.1.1k-9.el8_7`). When `distro` names a Debian, Ubuntu, Alpine, Red Hat, Rocky Linux or AlmaLinux release (`debian-12` or `bookworm` → `Debian:12`; `ubuntu-22.04` → `Ubuntu:22.04:LTS`, then its Pro variants; `alpine-3.20.3` → `Alpine:v3.20`; `rhel-8.7` → `Red Hat:enterprise_linux:8`) and the OSV record has entries for it, only those entries give the fixed version, and the record is left out when every one of them places the version outside its ECOSYSTEM ranges. Any doubt keeps the record. Without either qualifier, or with no entry for the release, the record and the lowest fixed version of every matching entry stand as before. Replaced for a record whose entries name other releases by the next item (2026-12-12).
- Other releases (2026-12-12, issue #69): a record whose entries for the package all name other releases of its distribution is about those releases, and does not apply. `DistroRelease` is public in witnyx-core, so `witnyx/server` reads the same rule. `of` takes the distribution from the `distro` ID, or from the purl's namespace when `distro` is a bare version or absent (the release is then null); it is empty when neither names a distribution it knows, or when the two name different ones (`pkg:deb/debian/...?distro=ubuntu-22.04`). `rocky-linux`, OSV's namespace and its `distro=rocky-linux-8`, reads as Rocky Linux. `fit` places each entry's ecosystem: `RELEASE` and `VARIANT` (the old ranks 2 and 1), `SAME_MAJOR` (another release with the same major version: `Red Hat:rhel_eus:8.6::baseos` for `rhel-8.7`, `Red Hat:enterprise_linux:10.1` for `rhel-10.1`), `UNKNOWN`, `OTHER_RELEASE` (this distribution, the release known, and every part shaped like a version names another release: `AlmaLinux:9` for `almalinux-8`, `Red Hat:hummingbird:1` for `rhel-8.7`) and `OTHER_DISTRIBUTION`. Debian, Red Hat, Rocky Linux and AlmaLinux compare by major version; Ubuntu and Alpine by the whole release. `read` drops the other releases and distributions, then keeps the `RELEASE` entries if any, else the `VARIANT` entries if any, else the rest. When entries matched the package and `read` keeps none, the record does not apply and gives no fixed version; otherwise it is judged as before, on the entries `read` keeps. The OSV query does not change. The owner decided on 2026-12-12 that this holds for the advisory-based distributions too (AlmaLinux, Rocky Linux, Red Hat), at a price: they publish a record only when a fix ships, so a flaw fixed in a later release shows for an older one only once that release publishes its own advisory. The owner also decided that Red Hat's EUS, TUS, AUS and E4S streams count for a package of the same major release (`SAME_MAJOR`), since any doubt keeps the record. Issue #69's evidence (OSV's public API, 2026-12-12): `pkg:rpm/almalinux/openssl@1.1.1k-9.el8_7` with `epoch=1` and `distro=almalinux-8` goes from 36 records to 8, all of them AlmaLinux 8 advisories; Debian 12's openssl from 104 to 62, the IDs OSV itself returns for `distro=bookworm`; Ubuntu 22.04's stays at 63.
- OSV IDs and their aliases are merged so one flaw appears once (preferred display ID: CVE, else GHSA, else OSV ID).
- Upstream IDs (2026-12-04): Linux distribution records (Debian, Ubuntu, Red Hat, AlmaLinux, Rocky Linux, Alpine, Chainguard and others) name their CVE in OSV's `upstream` field, not in `aliases`. Only CVE- and GHSA-shaped IDs there are read, so the `DEBIAN-CVE-` and `UBUNTU-CVE-` IDs that DSA and USN advisories also list are ignored. Upstream IDs that name one flaw (one CVE at most and one GHSA at most: `DEBIAN-CVE-2023-5363` names `CVE-2023-5363`, a Chainguard `CGA-` record names a CVE and its GHSA) count as aliases: they join the merge and choose the display ID. An advisory that names several flaws (`RHSA-2023:1405` names four CVEs; so do most DSA, USN, RHSA, ALSA and RLSA advisories) keeps its own display ID and joins nothing through them, because they would chain unrelated flaws: of the 75 RHEL 9 openssl advisories OSV returned on 2026-12-04, 44 would have become one finding. Every upstream CVE is still looked up in KEV and EUVD (§7.1). Each one CISA lists is an `exploited` finding under that CVE, whose aliases hold the advisory's ID but not its other CVEs, and the advisory stays a `vulnerability` finding while it also names a CVE that CISA does not list. A `notAffected` entry for such an advisory names its own ID, since its CVEs are not its aliases.
- Severity: GitHub advisory severity label when present; otherwise the highest CVSS v3.x base score computed from the vector; otherwise the highest CVSS v4.0 score, computed as FIRST's reference calculator does (threat and environmental metrics count when the vector carries them); otherwise "unknown". v3.x comes before v4.0 so that a record with both keeps the severity it had before v4.0 was read. Both use the v3.1 rating scale, with 0.0 rated low.

**Privacy:** only package IDs and versions leave the runner (to OSV). The SBOM file, repository contents and the report never do. README and report footer say so.

## 7. Checks

Each check produces findings with a `kind`, a `severity` (`critical`, `high`, `medium`, `low`, `info`), the component, details, a `fix` and a `docsUrl`.

### 7.1 Actively exploited vulnerabilities (`kind: exploited`)

- A vulnerability found through OSV whose CVE is in the CISA KEV catalogue.
- Details: CVE ID; EUVD ID if listed by ENISA; component, version and first fixed version; KEV `dateAdded`; known ransomware use; `awareAt` = this run's UTC timestamp.
- Severity: `critical`.
- Fix: upgrade to the first fixed version, with the manifest files that likely declare the component (`pom.xml`, `build.gradle(.kts)`, `package.json`, `requirements*.txt`, `pyproject.toml`, `*.csproj`, `go.mod`) when they exist in `--repo-dir`.
- Every report containing an exploited finding carries the regulatory note (§13.2).

### 7.2 End of life (`kind: eol`)

- Component's release cycle has passed its end-of-support date → `high`, with the date and the oldest still-supported version.
- End within 90 days → `info`.
- Support period (Plan X6, 2026-12-05, Witnyx 0.6.0): when `product.supportUntil` (§8.3) or `--support-until` (§9) declares when the product's support period ends, every `eol` finding whose cycle ends on or before the period's last day (the month's last day for `YYYY-MM`) carries `details.beforeSupportPeriodEnd: "<the date as written>"`, and a cycle that ends later than 90 days from now but before that day gets an `info` finding with the marker, ID `eol:<product>@<cycle>` as for the others. A cycle with no published date counts only when endoflife.date flags it as past. These findings never fail the build: `--fail-on eol` still fails only on `high`, and `summary.eol` still counts only those. Only components whose cycle has an end date or is flagged as past are compared; the report says how many (`supportPeriod`, §10.3). A declared end that has passed is still compared, with a next action to check it. Witnyx never sets the date, and agents leave it to a person.

### 7.3 SBOM quality (`kind: quality`)

Two results:

- **EU legal minimum — pass/fail.** Our reading of the EU Cyber Resilience Act, Annex I Part II(1): an SBOM in a commonly used machine-readable format covering at least the top-level dependencies. Pass = the file parsed as CycloneDX or SPDX, has at least one component, and identifies the product's direct dependencies (CycloneDX: `metadata.component` plus its `dependsOn`; SPDX: the described package plus `DEPENDS_ON`/`CONTAINS` relationships). If the dependency graph is missing, the result is fail with "cannot confirm top-level dependencies" and a fix hint. Footnote: "Our reading of the regulation; not legal advice."
- **Completeness score — 0–100 %** against the profile `bsi-tr-03183-2@2.1.0`, kept as a versioned data file of field rules (requirement level; where to find the field in CycloneDX and SPDX). Score = filled required field instances ÷ expected instances. The report lists per-field coverage and the three biggest gaps with fix hints for the generator named in the SBOM metadata (syft, cdxgen, CycloneDX Maven/Gradle/npm plugins).
  - Draft field list (from secondary sources; **to be verified line by line against the BSI TR-03183-2 v2.1.0 PDF before the rules are coded**): SBOM creator and timestamp; per component — creator contact (email or URL), name, version, file name, dependencies, licences as SPDX expressions, SHA-512 hash of the deployable file, executable/archive/structured properties.
  - Inputs older than CycloneDX 1.6 / SPDX 3.0.1 are accepted for all other checks but receive a "format version below the BSI baseline" gap.

### 7.4 Disclosure readiness (`kind: disclosure`)

- `SECURITY.md` in the repository root, `.github/` or `docs/`, containing at least one email address, or a URL that looks like a way to report (its address, its line or its section's heading is about reporting; badges, images and licence links do not count) → pass.
- `--security-md-url` (added 2026-12-05): when the repository has no `SECURITY.md` in those three places, the file at this URL stands in, as GitHub shows the owner's default from its public `.github` repository. A repository file wins, even one without a contact or one that cannot be read, and then nothing is fetched. The URL follows the `--security-txt-url` rules (https, no user info, query or fragment, no redirects) and is never fetched with `--offline`; at most 64 KiB is read. The report names the URL as `securityMdPath`; a `no-contact` finding names no file to edit. Not fetched, or a failed fetch → `unreadable` with the URL and a `security-md` data-source note, never a finding. Report v1 is unchanged.
- `security.txt` at `.well-known/security.txt` in the repository, or fetched from `--security-txt-url`. The report names either URL as given, so both refuse user info, a query and a fragment (`WX-CONFIG`, added 2026-12-05; the error shows the URL without them). The file must contain `Contact` and an `Expires` date in the future (RFC 9116). Missing → `medium` with a template; `Expires` within 30 days → `info`.

### 7.5 Other known vulnerabilities (`kind: vulnerability`)

- Counts by severity, plus the five most severe with the version to upgrade to. A docs link explains that Witnyx does not replace a full scanner.
- Known malicious packages (added in v0.2.0, plan N1): a flaw with an OSV record from OpenSSF's malicious-packages feed (an ID or alias starting `MAL-`) is rated critical, carries `details.malicious: true`, is always shown (not counted among the five), and its next action is to remove the package. It stays `kind: vulnerability`, so report v1 does not change.

## 8. Policy

### 8.1 `--fail-on`

Comma-separated; default `exploited`. Values: `exploited`, `critical`, `high`, `eol`, `quality:<min %>`, `none`. Findings marked "not affected" (approved) never trigger it. A rule that needs a data source makes it required for the run: with `eol`, a run without end-of-life data is incomplete (§14, 2026-12-12, issue #7). Since v0.2.0, `exploited` also triggers on a known malicious package (§7.5): no new value, so report v1 and config v1 keep their rule lists and the Action keeps its default.

### 8.2 Exit codes

| Code | Meaning |
|---|---|
| 0 | Ran; the failure rule did not trigger (the report may still say "incomplete") |
| 1 | Ran; the failure rule triggered |
| 2 | Could not run, or the result was incomplete and `--strict` was set |

### 8.3 `.witnyx.yml`

```yaml
version: 1
failOn: [exploited]                 # same values as --fail-on; the flag wins
product:                            # optional; defaults come from SBOM metadata
  name: my-app
  supportUntil: 2031-12             # optional (0.6.0); YYYY-MM or YYYY-MM-DD; a person sets it (§7.2)
securityTxtUrl: https://example.com/.well-known/security.txt
notAffected:
  - id: CVE-2025-12345
    component: pkg:maven/org.example/lib      # purl without version = all versions
    justification: vulnerable_code_not_in_execute_path
    note: We never call the affected parser.
    assessedBy: claude-code (agent)
    approvedBy: Jane Doe <jane@example.com>   # a person; required for the entry to count
    approvedOn: 2026-11-20
    expires: 2027-05-20                        # required; at most 12 months after approvedOn
```

- `justification` uses the OpenVEX values: `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`.
- Entry without `approvedBy` → finding shown as **pending human review**; it still counts for `--fail-on`.
- Entry past `expires` → finding active again, with "assessment expired on <date>".
- Entry that expires within 30 days, the expiry day included (v0.2.0) → `details.assessmentExpiring: <date>`, "expires <date>, within 30 days" in the text report, and a next action to review the entry.
- Approved entries show in the report under "Assessed as not affected", because the assessment is evidence.
- VEX (Plan X3, 2026-12-04): `witnyx vex export` writes the approved entries that apply to the SBOM, on the day of the run, as an OpenVEX v0.2.0 document: one `not_affected` statement per entry, about the product (`--product`, else the SBOM's own purl) with the matching SBOM components as subcomponents, the note as `impact_statement`, `approvedOn` as the timestamp. `approvedBy` and `assessedBy` are never exported. `witnyx vex import` turns a supplier's OpenVEX or CycloneDX VEX `not_affected` statements about SBOM components into ordinary pending entries, each for the version the SBOM ships (`assessedBy`: the supplier and the format; `note`: the source and the supplier's reason), shown first and written only with `--write`. Nothing is ever approved automatically, and config v1 does not change.

## 9. CLI

| Command | Purpose |
|---|---|
| `witnyx check [sbom]` | Run the checks. Without a path, look for `bom.json`, `bom.xml`, `*.cdx.json`, `*.cdx.xml`, `*.spdx.json`, `target/bom.json`, `build/reports/bom.json` (first match wins; ambiguity is an error listing the candidates). `-` reads stdin. None found → error `WX-SBOM-NOT-FOUND` with a syft command to create one |
| `witnyx diff OLD NEW` | Compare two SBOMs, two JSON reports of `check`, or both (`--old` and `--new`, each given once or twice): components added, removed and updated, licence changes, findings new, gone and changed in status, and the quality. Reads only the files; exits 0 whatever changed, 2 when it cannot compare, never 1 (Plan X1, §10.5) |
| `witnyx init` | Create `.witnyx.yml`, a `SECURITY.md` template and `.github/workflows/release-security-check.yml`. Never overwrites existing files. In agent mode, prints the planned files and writes only with `--write` |
| `witnyx cache update` | Download KEV, EUVD and end-of-life data into the cache (for `--offline` and air-gapped use) |
| `witnyx vex export` / `witnyx vex import` | Export approved "not affected" entries as OpenVEX; import a supplier's VEX statements as pending entries (Plan X3; §8.3) |
| `witnyx schema [report\|error\|config\|init\|help\|upload\|diff\|vex]` | Print the JSON Schema |
| `witnyx version` | Version and cache age |

`check` flags: `--fail-on`, `--output <format>=<path>` (repeatable; formats `text`, `markdown`, `html`, `sarif`, `json`; text to the terminal by default), `--repo-dir` (default `.`), `--security-txt-url`, `--security-md-url`, `--config` (default `.witnyx.yml` in `--repo-dir`), `--product-name`, `--product-version`, `--support-until` (Plan X6; wins over `product.supportUntil`, §7.2), `--offline`, `--strict`, `--timeout`, `--cache-dir`, `--agent` / `--no-agent`, `--no-color`.

`--help --format json` prints a machine-readable command reference. The name `upload` is reserved. (Plan U implements it; [`docs/upload-contract-v1.md`](../upload-contract-v1.md) documents what it sends.)

## 10. Outputs

### 10.1 Terminal and Markdown

Markdown job summary (also the PR comment body):

```markdown
## Witnyx release security check — my-app 2.4.1
❌ **1 actively exploited vulnerability** — build failed

| Check | Result |
|---|---|
| Actively exploited | 1 (CVE-2025-XXXXX in org.example:lib 1.2.0 → fixed in 1.2.3) |
| End of life | 2 components out of support |
| SBOM quality | EU legal minimum ✅ · Completeness 64% (missing: SHA-512 hashes, licences, creator contact) |
| Disclosure | SECURITY.md ✅ · security.txt ⚠️ missing |
| Other known vulnerabilities | 3 critical · 7 high · 12 medium |
| Assessed as not affected | 1 |

Checked 2026-11-14 09:12 UTC · 412 components (9 not checked: no package ID)
Why this matters: products sold in the EU must meet the EU Cyber Resilience Act → witnyx.com
```

An incomplete run replaces the headline with "⚠️ **Incomplete:** N components not checked (reason)". The tool never prints an all-clear for an incomplete run.

### 10.2 SARIF 2.1.0

One rule per finding kind; results located at the SBOM file (and the manifest file when known). Validated against the official SARIF 2.1.0 schema in tests.

One base for locations (2026-12-12, issue #8): every relative location starts from the folder the check ran in, named `%SRCROOT%` in `originalUriBaseIds` without its absolute URI (SARIF §3.14.14 allows leaving it out, which keeps user names and machine paths out of the file). The SBOM path is written as given; each `fix.files` entry gets `repoDir` (§10.3) in front, so a project in a subfolder keeps its own manifest instead of resolving to the root's. An absolute path is a `file:` URI with no base (§3.4.4).

### 10.3 JSON report (versioned contract)

Published as `https://witnyx.com/schemas/report/v1.json`; the same document is the future upload payload. Breaking changes require `v2`.

```json
{
  "schema": "https://witnyx.com/schemas/report/v1.json",
  "tool": { "name": "witnyx", "version": "0.1.0" },
  "checkedAt": "2026-11-14T09:12:03Z",
  "caller": { "type": "agent", "name": "claude-code", "detectedBy": "env:CLAUDECODE" },
  "product": { "name": "my-app", "version": "2.4.1" },
  "sbom": { "path": "bom.json", "format": "cyclonedx", "specVersion": "1.6", "sha256": "…", "componentCount": 412, "notChecked": 9 },
  "repoDir": ".",
  "result": { "status": "fail", "complete": true, "failOn": ["exploited"], "triggeredBy": ["exploited"], "exitCode": 1 },
  "summary": { "exploited": 1, "eol": 2, "vulnerabilities": { "critical": 3, "high": 7, "medium": 12, "low": 0, "unknown": 1 }, "notAffected": 1, "pendingReview": 0 },
  "supportPeriod": { "until": "2031-12", "compared": 14, "endBefore": 3 },
  "quality": { "euMinimum": { "pass": true }, "completeness": { "profile": "bsi-tr-03183-2@2.1.0", "score": 64, "fields": [] } },
  "findings": [
    {
      "id": "CVE-2025-XXXXX", "kind": "exploited", "severity": "critical", "status": "active",
      "component": { "purl": "pkg:maven/org.example/lib@1.2.0", "name": "lib", "version": "1.2.0" },
      "details": { "euvdId": "EUVD-2025-XXXXX", "kevDateAdded": "2025-10-02", "knownRansomwareUse": false, "awareAt": "2026-11-14T09:12:03Z" },
      "fix": { "action": "upgrade", "to": "1.2.3", "files": ["pom.xml"] },
      "docsUrl": "https://witnyx.com/docs/findings/exploited"
    }
  ],
  "dataSources": [ { "name": "osv", "status": "ok" }, { "name": "cisa-kev", "status": "cached", "ageHours": 5 } ],
  "nextActions": [ "Upgrade org.example:lib to 1.2.3 in pom.xml", "Add SECURITY.md with a security contact (email address or URL); witnyx init creates a template" ],
  "regulatoryNote": { "text": "…see §13.2…", "relayVerbatim": true, "notLegalAdvice": true },
  "agentNotes": [ "…see §12.3…" ]
}
```

`supportPeriod` (Plan X6, an optional field added within v1 in 0.6.0) is there only when a support period is declared (§7.2): `until` as written, and `compared` and `endBefore` together, left out when no end-of-life data was loaded.

`repoDir` (issue #8, an optional field added within v1 after 0.6.0) is `--repo-dir` as given, like `sbom.path` relative to the folder the check ran in; `fix.files` are relative to it. It is left out when no repository was checked.

Errors (exit code 2) are also JSON in agent mode or with `--output json`:

```json
{ "schema": "https://witnyx.com/schemas/error/v1.json", "error": { "code": "WX-SBOM-PARSE", "message": "…", "hint": "…", "retryable": false } }
```

Error codes: `WX-SBOM-NOT-FOUND`, `WX-SBOM-AMBIGUOUS`, `WX-SBOM-PARSE`, `WX-SBOM-UNSUPPORTED`, `WX-SBOM-EMPTY`, `WX-CONFIG`, `WX-NET-OSV`, `WX-NET-KEV`, `WX-NET-EUVD`, `WX-NET-EOL`, `WX-TIMEOUT`, `WX-UPLOAD`, `WX-INTERNAL`.

`WX-UPLOAD` (`witnyx upload` only): the Witnyx server did not record the upload, because of the network or the service's answer. It appears in the upload document's `failure.code`, not in an error document ([`docs/upload-contract-v1.md`](../upload-contract-v1.md)).

### 10.4 HTML report

Added 2026-12-02 (tools roadmap, item N3). `--output html=PATH` writes one page for a person who reads the report away from the terminal: the customer a release is handed to, or an auditor or a buyer who asks what was checked.

- **Whole report, no new data.** Every finding the report keeps, the SBOM quality field by field, the disclosure files, the assessments with who approved them and until when, every data source with its status, and the next steps. The JSON report stays the contract.
- **Self-contained.** One `<style>` element; no script, image, font or other file to load. A Content-Security-Policy meta tag (`default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'`) keeps it so.
- **Outside text** enters only through `HtmlText.text`: `TerminalText.safe` first, cut at 1,000 characters like a Markdown code span, then `&`, `<`, `>`, `"` and `'` as entities. Links go only to a finding's `docsUrl` on docs.witnyx.dev and to `https://osv.dev/vulnerability/ID` when the ID is letters, digits, `.`, `_`, `:` and `-` only.
- **One light layout** with A4 print rules and system fonts. Statuses are words (FAIL, WARN, INCOMPLETE, PASS, INFO), not emoji. Lists are not capped; the report itself keeps only the five most severe other vulnerabilities (§7.5), and the page says so.
- **Shared wording** with the text and Markdown reports: the headline, the notes, the end-of-life sentences, the assessments and the disclosure lines.
- **No PDF writer** in the CLI: a browser prints the page to PDF.

### 10.5 Diff document

Added 2026-12-04 (Plan X1). `witnyx diff` writes text by default, and `--output text|markdown|json=PATH`; `html` and `sarif` are refused. In agent mode, standard output carries the diff document, `https://witnyx.dev/schemas/diff/v1.json`, built with Jackson's tree model.

- **Inputs.** Each side is an SBOM, a report v1, or both, told apart by content. Components are compared when both sides have an SBOM, findings when both have a report, quality from both SBOMs (scored again) or else from both reports. Nothing in common is `WX-CONFIG`. No new error code.
- **Findings.** Matched by kind, ID and component without version. Every kind but ordinary vulnerabilities is listed new, gone or changed in status; ordinary vulnerabilities are compared by count per severity, because a report keeps only five (§7.5).
- **No network**: a report's findings are as they were when it was written, so "new" means new since the old report.
- **Markdown** cuts each table at 50 rows, so a pull-request comment stays under GitHub's limit; text and JSON list every row.
- A diff makes no claim on whether a release is a substantial modification.

## 11. GitHub Action — `witnyx/check@v1`

Composite action:

1. Pick the binary for the runner (Linux x64/ARM64, macOS ARM64, Windows x64), download it from the pinned CLI release, and verify its SHA-256 against the checksums committed in the action repository. Mismatch → fail.
2. Restore the feed cache (`actions/cache`).
3. If `sbom` is empty and none is found, generate a CycloneDX JSON SBOM with `anchore/sbom-action`.
4. Run `witnyx check` with Markdown and JSON outputs (plus SARIF when enabled). With `release-sbom` (added 2026-12-05, Plan X5, Action 1.3.0), the SBOM is the one attached to a release of the same repository (`latest-release` or a tag) instead of one in the workspace: the asset named by `sbom`'s file name, or by the file name in `sbom.path` of the release's JSON report (`report-file`'s name). A release without it, or no release, fails the run with exit code 2: nothing was checked. Step 9 is skipped, so a release's findings never replace the default branch's code-scanning alerts.
5. Append the Markdown to `$GITHUB_STEP_SUMMARY`.
6. Optional, with `baseline` (added 2026-12-04, Plan X1): download the SBOM and JSON report attached to a release of the same repository (`latest-release` or a tag), compare them with this run's with `witnyx diff` (§10.5), append the Markdown diff to `$GITHUB_STEP_SUMMARY` and, on a pull request, post or update one comment (identified by a hidden marker) with `GITHUB_TOKEN`. The comment carries the diff, not the report. Nothing in this step fails the job: no release, a release without the files, a CLI without `diff` or a refused comment is a notice or a warning. Since Action 1.5.0 (2026-12-12, witnyx/check#1), on a pull request that changes the configuration the check read, the summary and the comment start with the "not affected" entries it adds or changes and who approved each; an approval given in that pull request, or before a later change to its entry, is marked. The configuration is compared with the base commit's copy, read with `GITHUB_TOKEN`, and read only as Witnyx writes it: YAML that could read otherwise, or a link, asks for a review of every entry instead.
7. Optional, with `attach-to-release` (added 2026-12-04, Plan X4, Action 1.2.0): on a `release` event, or the push of a tag (that tag's release, draft or published), attach this run's evidence to the release in one `gh release upload --clobber`. The files: the SBOM and the JSON report under the names that step 6 reads; the HTML report of the same check, `<report-file stem>.html` (CLI 0.2.0+); and, when `.witnyx.yml` holds an approval and `vex-author` names who issues it, the OpenVEX document of `witnyx vex export` (§8.3), `<report-file stem>.openvex.json` (CLI 0.3.0+). These names are stable: `baseline` and later tools read them. The files are attached whatever the check found; nothing is attached when the check could not run. Needs `contents: write`. Nothing in this step fails the job: another event, a missing release or permission, an immutable published release or an older CLI is a warning. With immutable releases, the workflow creates a draft on the tag push, runs the Action, then publishes.
8. Optional, with `issue` (added 2026-12-05, Plan X5, Action 1.3.0), on a `schedule` or `workflow_dispatch` run only: keep one issue that lists the findings of the `exploited` rule (actively exploited, or a known malicious package, and not assessed as not affected). The issue is found again by a hidden first line, `<!-- witnyx/check:issue <report-file stem> -->`, among the issues that `GITHUB_TOKEN` opened; its last line, `<!-- witnyx/check:state {...} -->`, records what was checked and the findings listed. A run writes only when that changes, each change as a comment (GitHub notifies watchers of comments, not of edits); it closes the issue when no finding is left after a complete check, and never after an incomplete one. A person's close is respected: one comment records it, and only a finding the issue does not list reopens it. While the issue lists every finding and `exploited` is the only rule that triggered, the job ends green. Needs `issues: write`. Nothing in this step fails the job: a refused write is a warning, and the job then fails on the findings as usual.
9. Optional: upload SARIF with `github/codeql-action/upload-sarif`.
10. Optional (default on): keep the JSON report as a workflow artifact (`actions/upload-artifact`).

All third-party actions are pinned by commit SHA.

| Input | Default | Notes |
|---|---|---|
| `sbom` | — | Path to an existing SBOM |
| `generate-sbom` | `true` | Only used when no SBOM is given or found |
| `fail-on` | `exploited` | |
| `baseline` | — | `latest-release` or a release tag; empty: no comparison (step 6) |
| `pr-comment` | `true` | With `baseline` only: the diff, and the "not affected" entries the pull request adds or changes (1.5.0+), as one pull-request comment. Needs `pull-requests: write` |
| `attach-to-release` | `false` | Attach the evidence to the release (step 7). Needs `contents: write` |
| `vex-author` | — | With `attach-to-release`: who issues the OpenVEX document; published in it. No default: empty means no document, with a warning when there are approvals |
| `release-sbom` | — | `latest-release` or a release tag: check the SBOM attached to that release (step 4); no SARIF upload |
| `issue` | `false` | On a scheduled or manual run, keep one issue for the `exploited` findings (step 8). Needs `issues: write` |
| `sarif` | `false` | Needs `security-events: write`; private repos need GitHub's paid code-security licence |
| `keep-report` | `true` | JSON report as artifact — the awareness record |
| `security-txt-url` | — | |
| `strict` | `false` | |

Outputs: `result` (`pass`/`fail`/`incomplete`), `exploited-count`, `report-path`, `diff-file` (the JSON diff, with `baseline`), `attached` (the names of the files attached to the release, with `attach-to-release`), and `issue` (the number of the issue, with `issue`, when it lists every current finding).

Smallest workflow:

```yaml
name: Release security check
on: [push, pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: witnyx/check@v1
```

## 12. Agent-ready

### 12.1 Detecting an agent caller

First match wins:

1. `--agent` / `--no-agent`, or `WITNYX_AGENT=1|0`.
2. Generic variables `AGENT` and `AI_AGENT` (emerging convention; value is the agent's name when set).
3. Agent-specific variables, kept in the data file `agents.json` and re-verified each release: `CLAUDECODE` (Claude Code), `CURSOR_AGENT` (Cursor; also set in its editor terminals), `GEMINI_CLI` (Gemini CLI), `CODEX_SANDBOX` (OpenAI Codex).

The result is recorded in the report's `caller` field (`type`: `human`, `ci`, `agent`; `name`; `detectedBy`). `ci` is detected from `CI=true` / `GITHUB_ACTIONS=true`.

### 12.2 Agent-mode behaviour

- Stdout carries exactly one JSON document (report or error); short progress lines go to stderr; no colour, spinners or prompts.
- Deterministic ordering of findings (kind, severity, ID, purl).
- Every finding has `fix` and `docsUrl`; the report has an ordered `nextActions` list.

### 12.3 Guardrails

- `check` never writes to the repository. `init` writes only with `--write` in agent mode.
- "Not affected" entries count only with a person in `approvedBy` (§8.3). Agents may propose entries (`assessedBy`), which show as pending human review. Known limit: v0.1 cannot prove a person filled `approvedBy`; it is enforced by rule and agent instructions. Verifying the change author through git is a later option.
- The regulatory note is delivered with `relayVerbatim: true` and `notLegalAdvice: true`.
- `agentNotes` in every agent-mode report:
  - "Do not add or approve 'not affected' entries without asking the user; leave approvedBy empty."
  - "If result.complete is false, tell the user the check is incomplete; do not describe it as passing."
  - "Exit code 1 means the failure rule triggered, not that the tool failed."
  - "Relay regulatoryNote.text verbatim; it is not legal advice."

### 12.4 Discovery

- `witnyx schema …` and `--help --format json`.
- `AGENTS.md` in the repository; `llms.txt` on witnyx.com.
- A ready-made agent skill file in the repository telling coding agents to run the check after changing dependencies and before a release.

### 12.5 v0.2 — MCP server

`witnyx mcp` starts a stdio MCP server built on the official MCP Java SDK, calling `ReleaseCheck.run` in-process.

| Tool | Behaviour |
|---|---|
| `check_sbom` | Run the check on a path; return the JSON report |
| `explain_finding` | Return the explanation and fix for one finding ID |
| `propose_not_affected` | Add a pending entry (no `approvedBy`) to `.witnyx.yml`; returns the diff |
| `get_report_schema` | Return the report JSON Schema |

**Spike S4:** confirm the MCP Java SDK builds into the GraalVM native binary; fallback is the JAR distribution for `mcp`.

## 13. Naming and wording

### 13.1 Rules

- No bare "CRA" in commands, flags, check names, the Action name or the report title.
- Write "EU Cyber Resilience Act" in full where the law is the reason; the short form only after the full name, in long documents.
- Labels say what they check: "Release security check", "Actively exploited", "End of life", "EU legal minimum", "Completeness", "Disclosure", "Assessed as not affected".
- README and Marketplace description include "Cyber Resilience Act" in full for search.
- Developer tagline: "The witness for every release."
- Never claim the tool makes anyone compliant; it records evidence and points to gaps.

### 13.2 Regulatory note (fixed text)

> An actively exploited vulnerability is in a component you ship. If it affects your product and the product is sold in the EU, reporting under the EU Cyber Resilience Act (Article 14) may apply. This check recorded when the match was found. This is not legal advice.

Reworded on 2026-12-13: the last sentence said "when you were made aware". A match against an exploited list starts the assessment of whether the product is affected; it isn't the conclusion. Report v1 accepts both wordings.

## 14. Error handling

| Situation | Behaviour | Exit |
|---|---|---|
| SBOM unparsable / unsupported | `WX-SBOM-PARSE` / `WX-SBOM-UNSUPPORTED` with location and hint | 2 |
| SBOM has 0 components | `WX-SBOM-EMPTY`, hint: generate after the build | 2 |
| Several candidate SBOMs, none given | `WX-SBOM-AMBIGUOUS` listing them | 2 |
| OSV unreachable / rate-limited after retries | Report marked incomplete; affected components "not checked" | 0 (2 with `--strict`) |
| KEV download fails | Use cache ≤ 7 days old and say so; otherwise incomplete | 0 (2 with `--strict`) |
| EUVD or endoflife.date fails | Those enrichments skipped and noted; does not make the exploited check incomplete | 0 |
| endoflife.date fails and `eol` is a `--fail-on` rule (2026-12-12, issue #7) | endoflife.date is a required source for the run: the `eol` rule cannot be evaluated, so the report is marked incomplete, not a pass | 0 (2 with `--strict`) |
| `.witnyx.yml` invalid | `WX-CONFIG` with line and field | 2 |
| Time budget exceeded | Stop cleanly; report what was checked; incomplete | 0 (2 with `--strict`) |
| Unexpected exception | `WX-INTERNAL` with an issue-tracker link; no stack trace on stdout | 2 |

## 15. Security and privacy

- Data leaving the runner: package IDs and versions to OSV; plain downloads from CISA, ENISA and endoflife.date; optional fetch of the given `security.txt` and `SECURITY.md` URLs. Nothing to Witnyx.
- No telemetry, no update checks.
- Our supply chain: release binaries with SHA-256 checksums, Sigstore signatures and GitHub build-provenance attestations; our own CycloneDX SBOM per release, checked by our own tool in CI; dependencies updated by Dependabot; `SECURITY.md` and `security.txt` for Witnyx itself.
- The Action verifies the binary checksum before running it and pins third-party actions by SHA.

## 16. Testing

- Test-first (JUnit Jupiter, AssertJ).
- **SBOM corpus** in `testdata/sboms/`: real outputs from syft, cdxgen, CycloneDX Maven/Gradle/npm plugins and GitHub's SPDX export, plus hand-made broken files.
- **Feed clients** against recorded responses (WireMock); no live network in unit tests.
- **Quality rules:** one passing and one failing fixture per rule.
- **Renderers:** snapshot (golden-file) tests for text, Markdown, HTML, SARIF and JSON; SARIF validated against the 2.1.0 schema; JSON validated against our published schemas.
- **Agent mode:** tests for detection order, stdout purity (exactly one JSON document), deterministic ordering and `init` without `--write`.
- **Native binary:** smoke suite run against the native build on Linux, macOS and Windows in CI.
- **Nightly live run:** the Action on sample Java, Node and Python repositories and on a deliberately vulnerable fixture repository containing Log4j 2.14.1 (CVE-2021-44228, in CISA KEV) to prove the failing path; alerts on API changes at OSV, CISA, ENISA or endoflife.date.

## 17. Release and distribution

Triggered by a version tag (SemVer):

| Artefact | Details |
|---|---|
| Native binaries | Linux x64 and ARM64, macOS ARM64, Windows x64 (Intel Macs use the Docker image or JAR) |
| JAR | Requires Java 25 |
| Docker image | `ghcr.io/witnyx/witnyx:<version>`, multi-arch, minimal base, signed |
| Homebrew | `brew install witnyx/tap/witnyx` |
| Action | New `witnyx/check` release with updated checksums; moving `v1` tag |
| Trust | Checksums, Sigstore signatures, provenance attestations, our SBOM |

Maven (`com.witnyx`, namespace verified on Maven Central through the witnyx.com domain): every plain `vX.Y.Z` release publishes `witnyx-parent`, `witnyx-core` and `witnyx-cli` to the Witnyx repository at maven.witnyx.dev; `vX.Y.0` releases also go to Maven Central, at most 7 a month (D31, plan M10). All files are signed with the Witnyx release key; the CLI JAR is the release JAR, byte for byte (clean-slate spec D28, plan M8). The Maven/Gradle plugin comes later.

## 18. Schedule

Week 1 starts Monday 2026-11-16. Code-complete target end of week 6; public launch in the first half of January 2027 (after the holiday period).

| Week | Work |
|---|---|
| 1 | Repo, Maven build, CI; SBOM model and readers; spikes S1 (EUVD) and S2 (endoflife.date) |
| 2 | Feed clients and cache; exploited and end-of-life checks |
| 3 | Completeness rules (after verifying against the BSI PDF); disclosure check; `.witnyx.yml`; policy |
| 4 | Renderers and JSON Schemas; CLI commands; agent detection and agent mode |
| 5 | GraalVM native image (spike S3 early in the week); GitHub Action; Docker image |
| 6 | Release pipeline, signing, Homebrew; nightly live run; README, `AGENTS.md`, agent skill; buffer |
| v0.2 (Jan 2027, ~1 week) | MCP server (spike S4) |

## 19. Spikes, risks and open questions

| ID | Item | Plan |
|---|---|---|
| S1 | Full ENISA exploited list retrievable? | Half-day spike, week 1; otherwise ship without the ENISA tag |
| S2 | endoflife.date purl mapping | Half-day spike, week 1; otherwise our own `eol-map.json` |
| S3 | GraalVM native image with Jackson (incl. YAML) and picocli | Early week 5; use reachability metadata; fallback JAR + Docker |
| S4 | MCP Java SDK in native image | v0.2; fallback JAR |
| R1 | BSI field list is from secondary sources | Verify against the PDF before coding rules |
| R2 | Agent environment variable names change | Data file, re-verified each release; explicit `--agent` always works |
| R3 | OSV fair use and availability | Batch queries, parallelism cap, retries, `--offline`; check OSV usage terms before launch |
| R4 | "EU legal minimum" read as legal advice | Footnote and fixed wording (§13) |
| R5 | GitHub Marketplace name `witnyx/check` availability | Check before week 5 |

## 20. Prerequisites before the first public commit

1. Confirm the current employment contract has no IP or non-compete clause covering this work.
2. Run an EU trademark search for "Witnyx" (EUIPO eSearch).

## 21. Success measures (first 3 months after launch; targets to revisit)

- 100 public repositories using the Action (GitHub "used by").
- 300 GitHub stars across the two repositories.
- 50 waitlist sign-ups attributed to the report footer or README.
- 10 conversations with teams found through the tool.
