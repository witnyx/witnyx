# Follow-ups

Accepted minor points: small things to fix when the code around them is next touched. Real work is in this repository's GitHub issues, not here.

Each line ends with its id in the December 2026 triage record, which names the original source. Remove a line in the commit that fixes it, and name the id in the commit message.

## Core

- Remove the dead `fix() != null` checks. Small refactor. (P1-232)
- Fix the `QualityAssessor` comment on "shared" hints. Small refactor. (P1-233)
- Notice a KEV, ENISA or endoflife.date loader bug before OSV finishes. Only a late error message. (P1-265)
- Alpine releases that still ship apk-tools 2. Check OSV's ranges first. (P1-385)

## Core tests

- `PurlTest`: scheme case and `%2F` inside a namespace. Test gap; Plan 2A covered the rest of the bullet. (P1-35)
- `HttpTransport`: retry, interrupt and negative `maxRetries` tests. Test gap. (P1-36)
- `StubHttpServer`: queue poll and peek are not atomic. Test helper only. (P1-37)
- Null-handling tests for `FailOnPolicy`, `FailOnRule` and the report model. Test gap; the triggered-rule test exists. (P1-38)
- Tests: Bitbucket purls, OSV name case, CVSS 3.0 rounding, `fromLabel`. Test gap. (P1-65)
- Tests: expired deadlines in the feed clients, odd EUVD bodies. Test gap. (P1-66)
- Tests: the CLI source root in `SourceHygieneTest`, CycloneDX XML CDATA and 1.5 `services`. Test gap. (P1-67)
- Test SPDX `WITH` inside `AND` on its own. Test gap. (P1-119)
- Tests: CycloneDX XML compositions and vulnerabilities, malformed SPDX, a `NOASSERTION` homepage. Test gap. (P1-120)
- Tests: `QualityAssessor`'s ID check and `BsiProfile`'s validation. Test gap. (P1-121)
- Tests: the repeated-field message, a nested line number, `--config` precedence. Test gap. (P1-122)
- Tests: disclosure size edges, the expiring and expired texts. Test gap. (P1-123)
- A timing test for long bracket runs in `isContactWord`. Test gap. (P1-221)
- Tests: a dangling `bom.json` link, a secret behind a linked `bom.json`. Test gap. (P1-222)
- Test `SbomLoader.loadFromRepository` with `..`. Test gap. (P1-255)
- Tests: an endless chunked 200, a scoped IPv6 row. Test gap. (P1-256)

## CLI

- Windows: junctions in the manifest scan, UNC SBOM paths. git cannot create junctions; a UNC path only prints oddly. (P1-164)
- Reword `InitCommand.blocker`'s javadoc. Small refactor. (P1-261)
- The stdin reader casts an undeclared checked cause. Unreachable today. (P1-263)
- `TestUrls` checks the scheme (`WX-CONFIG`, not `WX-INTERNAL`). Hidden test options only. (P1-264)
- `CheckRun` repeats the cache folder default. Small refactor. (P1-299)
- `CheckRequest` checks a timeout of at least a second. Its callers check today. (P1-300)
- `SbomSource.InRepository`'s `sbomName` follows the caller's path form. Cosmetic. (P1-301)
- A failed `.witnyx.yml` write names the reason. Message detail. (P1-302)
- `NotAffectedEditor.PLAIN_SYMBOLS` lists `_` twice. Cosmetic. (P1-303)
- `AGENTS.md`'s example mixes two `expires` rules. Docs wording. (P1-304)
- `--timeout` now also covers reading a discovered SBOM. A known behaviour change (ruling 6). (P1-305)

## CLI tests

- Tighten the loose assertion in `CheckCommandTest.acceptsAQualityRule`. Test gap. (P1-118)
- Tests: a hostile cache folder name, a failed store, `cache update`'s timeout. Test gap. (P1-224)
- Tests: a linked `.github/workflows` and a linked `--repo-dir` for `init`. Test gap. (P1-225)
- Test that the deepest `--format` wins. Test gap. (P1-226)
- `DocsCommandsTest`: compare `AGENTS.md`'s agent variables with `agents.json`. Test gap. (P1-227)
- Shared fixtures for the `ReleaseCheck` stub and `CheckCommandTest`'s routes. Test tidy-up. (P1-229)
- `InitCommandTest`: make the link inside the temporary folder. A test warning. (P1-253)
- `TestUrlsTest`: pin the classic bypass forms. Test gap. (P1-254)

## Tests across modules

- Extend the invisible-character and acronym scans to resources and `README.md`. Today they read `.java` only. (P1-228)
- Near-duplicate pinning tests and copied helpers. Test tidy-up. (P1-257)
- Test output noise: SLF4J and symlink warnings. Noise only. (P1-296)

## MCP server

- `ReportCache`: get-then-check is not atomic. Results stay correct. (P1-277)
- Move `CheckSbomTool`'s argument helpers; an unmodifiable `INPUT_SCHEMA`. Small refactor. (P1-278)
- MCP duplication: caller pattern, schema names, real-path helper. Small refactor. (P1-279)
- Standard output while the MCP server runs. A failed write is named when the session ends. (P1-280)
- The `propose_not_affected` lock is per process. Two servers on one folder are rare. (P1-281)
- `WitnyxMcpServer.call` would lose an interrupt flag. No tool does it today. (P1-282)
- `McpCommandTest`: a `--repo-dir` that is not a folder. Test gap. (P1-291)
- `McpTestClient.request` fails fast after the reader ends. Test speed. (P1-292)
- `McpCheckToolsTest`: more argument cases. Test gap. (P1-293)
- `NotAffectedEditor`: test the reachable equality check. Test gap. (P1-294)
- `ProposeNotAffectedTool`: encoding, size, temporary file and permission tests. Test gap. (P1-295)

## Upload

- One key-prefix rule in `UploadClient`. Small refactor. (P1-330)
- Windows: a path option of only spaces. Edge case. (P1-331)
- `GapStore`: a failed 0700 mode has no test. No portable way to provoke it. (P1-335)
- `GapStore`: no fallback without atomic moves. Fails with a note. (P1-336)
- `MultipartBodyTest`: a boundary redraw with no report. Test gap. (P1-339)
- `UploadInputs`: exception class in a note, one capped read helper, SBOM I/O code. Small points. (P1-340)
- `DocsCommandsTest`: a lower bound, not today's count. Test brittleness. (P1-341)
- `UploadCommand`: tests for a late `unexpected()` and failed notes. Test gap. (P1-342)
- `GapStore` hardening and a split of its file format. Local file handling. (P1-343)
- `UploadClient` small points: 401 hint, cut-off heads, split parsing, `clean()`, interrupt, loopback class. Small points. (P1-344b)

## Docs site and specs

- The CLI spec's sections 2, 3, 9 and 15 predate `upload`. Spec wording. (P1-332)
- One sentence: the examples use fixed sample data. Docs wording. (P1-375)
- axe `landmark-unique` (best practice, not WCAG) on pages with two or more code blocks wider than the page. Expressive Code 0.44.3's script gives each one `role="region"` without a name. Check again after an Expressive Code or Starlight update. (M4b-F1)
- Docs checks: protocol-relative own-host URLs, `robots.txt`. Two small decisions. (P1-378)
- The link validator and generated fragment anchors. Allow them if wanted. (P1-379)
- `docs.yml` uploads the built site after a failure too. Debugging aid. (P1-380)

## Release and image

- The image's standard output is not UTF-8. ASCII punctuation only. (P1-372)
- Move `MAVEN_GPG_KEY`, `MAVEN_GPG_PASSPHRASE`, `CENTRAL_TOKEN_USERNAME` and `CENTRAL_TOKEN_PASSWORD` into an environment `maven-central` with the owner as required reviewer, limited to `v*` tags, and give the `central` job `environment: maven-central`. The repository is public, so the free plan allows it. (M8)
- The CLI JAR is reproducible only within one calendar year: the shade NOTICE transformer writes "Copyright 2026-<year>" from the build machine's clock. The `jar` and `central` jobs of one run agree unless they straddle 1 January (UTC); a rebuild in a later year differs. Pin the year or drop the range. (M8)
