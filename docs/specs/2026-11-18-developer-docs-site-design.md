# Witnyx developer documentation site — design

**Status:** draft for review · **Date:** 2026-11-18 · **Owner:** Deya
**Covers:** docs.witnyx.com v1: the documentation of the open-source `witnyx` command-line tool, its source, generation, checks and launch

---

## 1. Summary

A static documentation site for developers, published at `https://docs.witnyx.com`. Version 1 documents what already ships in this repository: installing and running `witnyx`, using it in CI, the configuration file, the five kinds of finding, report formats, exit and error codes, agent mode and the MCP server, and the bundled JSON schemas.

The site's source lives in this repository under `docs/site/`, built with Astro Starlight. Reference pages are generated from the CLI's own command model and schemas; example output comes from the golden files the unit tests already check; command examples are parsed, and the marked ones run, by the CLI test suite. A PR that changes a command therefore changes its documentation in the same diff, and CI fails when the two disagree.

The site is written now and published at launch, together with Plan 4B, after the employment-contract IP check and the EU trademark search. Until then it is previewed locally and as a private CI artifact.

## 2. Decisions taken (2026-11-18)

| Topic | Decision |
|---|---|
| Scope of v1 | The CLI only: everything Plans 1–5 and U shipped. `upload` (merged with plan U on 2026-11-18) is in the command reference, with `WX-UPLOAD` and the upload schema, described as sending to a hosted service that is in development. The hosted service gets one short "Coming later" page; its URL space `/cloud/` stays free for the upload guide, the upload contract and the dossier pages |
| Where the source lives | `docs/site/` in `witnyx/witnyx`, next to the code it documents. Not a separate repository, not the website repository |
| Generator | Astro Starlight, pnpm, Node LTS. Exact versions at least 7 days old when pinned (§11); at writing that is `@astrojs/starlight` 0.42.10 on `astro` 7.4.10 |
| Publication | Written now; deployed at launch with Plan 4B. Install and CI pages describe the 4B channels and carry an "Available at launch" marker; building from source is the path that works today |
| Docs URL | `https://docs.witnyx.com`. The CLI's existing `https://witnyx.com/docs/...` links move to it in this work, before any binary ships; `witnyx.com/docs/*` redirects to the subdomain at launch |
| Schema IDs | Unchanged at `https://witnyx.com/schemas/<name>/v1.json`. They are identifiers; the main site serves them at launch |

## 3. Audience and scope

**Readers:** developers who run the tool locally or in CI, platform engineers who wire it into pipelines, and people setting up AI coding agents to call it. They know what an SBOM is or can be told in one sentence; they are not assumed to know the EU Cyber Resilience Act.

**In v1:** every page in §5.

**Not in v1:**
- Hosted-service guides: uploading from CI, the upload contract (`docs/upload-contract-v1.md` in this repository), the dossier and `verify.sh`. They are written under `/cloud/` when the hosted service opens its beta. The `upload` command's reference page is in v1.
- A changelog. It starts with the first release in Plan 4B.
- Versioned docs. One version until 1.0.
- Translations.
- The free web SBOM checker and the Maven/Gradle plugin, which are not designed yet.
- A `docsUrl` field in error documents (§16).

## 4. Permanent URLs

These URLs are printed into reports, SARIF files, error hints and generated config files. Once a binary ships, every report it writes keeps them, so they are a contract. `docs/site/permanent-urls.txt` lists them, one per line; §8 describes the checks that hold them in place.

| URL | Printed by |
|---|---|
| `https://docs.witnyx.com/findings/exploited` | `ExploitedCheck.DOCS_URL`; SARIF `helpUri` of rule `exploited` |
| `https://docs.witnyx.com/findings/vulnerability` | `VulnerabilityCheck.DOCS_URL`; `TextReportWriter`; SARIF rule `vulnerability` |
| `https://docs.witnyx.com/findings/eol` | `EolCheck.DOCS_URL`; SARIF rule `eol` |
| `https://docs.witnyx.com/findings/quality` | `QualityCheck.DOCS_URL`; SARIF rule `quality` |
| `https://docs.witnyx.com/findings/disclosure` | `DisclosureCheck.DOCS_URL`; SARIF rule `disclosure` |
| `https://docs.witnyx.com/config` | `ConfigLoader` hint (in `WX-CONFIG` errors); the `init` template `witnyx.yml` |
| `https://docs.witnyx.com/reference/exit-codes` | linked from the command reference |
| `https://docs.witnyx.com/reference/errors#wx-sbom-not-found` and one anchor for each other `ErrorCode` (13 today: `wx-sbom-not-found`, `wx-sbom-ambiguous`, `wx-sbom-parse`, `wx-sbom-unsupported`, `wx-sbom-empty`, `wx-config`, `wx-net-osv`, `wx-net-kev`, `wx-net-euvd`, `wx-net-eol`, `wx-timeout`, `wx-upload`, `wx-internal`) | not printed yet; the anchors exist so the follow-up in §16 can link them |

The URLs have no trailing slash. The host must answer each one with 200, or with a single 301 to the trailing-slash form; the launch checklist (§13) fetches every line of the file.

The set of finding pages is exactly the set of `FindingKind` ids (`exploited`, `eol`, `quality`, `disclosure`, `vulnerability`). A new kind adds a line to the file and a page in the same commit.

## 5. Site map

| Group | Page | URL | Covers |
|---|---|---|---|
| Get started | Install | `/install` | Release binaries, Homebrew, Docker image (each "Available at launch"); link to building from source |
| | Your first check | `/first-check` | Generate an SBOM, run `witnyx check`, read the text report, what the exit code means |
| | Use in CI | `/ci/github-actions`, `/ci/gitlab`, `/ci/jenkins`, `/ci/docker` | One recipe each, using the release binary or the Docker image ("Available at launch"); caching; SARIF upload on GitHub |
| | Build from source | `/build-from-source` | Java 25 and Maven, the JAR, the native binary with GraalVM; works today |
| Guides | Configure `.witnyx.yml` | `/guides/configure` | `witnyx init`, the common settings, where the file is looked for |
| | Choose when the build fails | `/guides/fail-on` | `--fail-on` rules, the default (actively exploited only), `--strict` and incomplete checks |
| | Mark a finding "not affected" | `/guides/not-affected` | The entry format, the human `approvedBy` rule, pending entries, expiry |
| | Compare two releases | `/guides/compare-releases` | Keeping each release's SBOM and report, `witnyx diff`, what "new" means, why other vulnerabilities are only counted, no substantial-modification judgement (Plan X1) |
| | Work offline | `/guides/offline` | `cache update`, `version` cache ages, `--offline`, why OSV makes an offline check incomplete |
| | Use from an AI agent | `/guides/agents` | Agent mode and how it is detected, the JSON document, `agentNotes`, `regulatoryNote`, the skill |
| | Connect the MCP server | `/guides/mcp` | `witnyx mcp`, the tools, root confinement, set-up for Claude Code, Cursor and VS Code |
| Findings | Actively exploited | `/findings/exploited` | Permanent. What was found, data sources (CISA KEV, ENISA's EUVD), awareness timestamp, how to fix, `--fail-on` rule |
| | Other known vulnerabilities | `/findings/vulnerability` | Permanent. OSV, severity order, the top-5 rule and counts |
| | End of life | `/findings/eol` | Permanent. endoflife.date, product mapping, `--fail-on eol` and missing data |
| | SBOM quality | `/findings/quality` | Permanent. EU legal minimum, BSI TR-03183-2 completeness score, `--fail-on quality:N` |
| | Disclosure | `/findings/disclosure` | Permanent. `SECURITY.md`, RFC 9116 `security.txt`, `--security-txt-url` |
| Reference | Commands | `/reference/commands/` and one page per command: `check`, `diff`, `init`, `cache-update`, `schema`, `version`, `mcp`, `upload` | Generated (§7), with a hand-written introduction per command; `upload` says where it sends (the user's server) and that there is no default |
| | Configuration file | `/config` | Permanent. Every field of `.witnyx.yml`, generated from `config-v1.json` plus hand-written explanations |
| | Exit codes | `/reference/exit-codes` | Permanent. 0, 1, 2, with `--strict` and incomplete runs |
| | Error codes | `/reference/errors` | Permanent anchors. One section per `ErrorCode`: what it means, likely causes, the fix, whether it is retryable |
| | Report formats | `/reference/report-formats` | Text, Markdown, JSON and SARIF, each with a real example (§7) |
| | JSON schemas | `/reference/schemas/report`, `.../error`, `.../config`, `.../init`, `.../help`, `.../upload`, `.../diff` | Each schema's purpose, its ID, `witnyx schema <name>`, and the schema itself |
| Concepts | How a check works | `/concepts/how-it-works` | The pipeline from SBOM to report, data sources and caching, complete versus incomplete |
| | EU Cyber Resilience Act basics | `/concepts/eu-cyber-resilience-act` | What the Act asks of software makers, which parts the tool helps with, which it does not, key dates with sources; not legal advice |
| | Privacy | `/concepts/privacy` | Only component identifiers go to public data sources; nothing reaches Witnyx; no telemetry |
| Witnyx server | Coming later | `/cloud/` | What the server is planned to do, and that upload sends to a server you name |

The home page (`/`) introduces the tool in a few sentences, shows one real failing report, and links to Install and Your first check.

## 6. Repository layout

```
docs/site/
  package.json            exact versions; "packageManager" pins pnpm
  pnpm-lock.yaml
  pnpm-workspace.yaml     supply-chain settings (§11)
  .nvmrc                  Node LTS
  astro.config.mjs        site https://docs.witnyx.com, sidebar, plugins
  permanent-urls.txt      §4
  src/
    content/docs/         hand-written pages (.md, .mdx), one file per row of §5
    generated/            written by the generator (§7), committed
      commands/           one Markdown fragment per command
      config-fields.md    field table derived from config-v1.json
      schemas/            copies of the 6 bundled schemas
      examples/           copies of chosen golden reports
    components/           AtLaunch marker, footer with the disclaimer
    styles/brand.css      brand colours (hex) on Starlight's variables, and the @font-face rules
    assets/brand/         logo SVGs, tokens.json, NOTICE.md, BRAND-SOURCE
  public/fonts/           Inter and JetBrains Mono woff2 files with their OFL licences
  scripts/
    sync-brand.sh         copies tokens, fonts and logos from a brand checkout
    check-permanent-urls.mjs
    check-no-third-party.mjs
    check-contrast.mjs
    check-launch.mjs
```

`docs/specs/`, `docs/plans/`, `docs/spikes/` and `docs/security-notes.md` stay internal and are never part of the site.

## 7. Generated content

One generator, `DocsGenerator`, lives in the `witnyx-cli` test sources (it needs the command model and the core test-jar's golden files, and it must not ship in the JAR). It writes `docs/site/src/generated/`:

- **Commands:** for each command, the help-v1 document that `--help --format json` prints, rendered to a Markdown fragment: usage, parameters, options (names, label, default, repeatable, negatable, description) and exit codes. The hand-written page imports the fragment below its introduction.
- **Configuration file:** `config-fields.md`, a field table built from `config-v1.json` (path, type, description). The `/config` page imports it and adds the hand-written explanation of each field.
- **Schemas:** byte-for-byte copies of the six files in `witnyx-core/src/main/resources/com/witnyx/core/schemas/`.
- **Examples:** byte-for-byte copies of `golden/text/failing.txt`, `golden/text/passing.txt`, `golden/text/incomplete.txt`, `golden/markdown/failing.md`, `golden/json/failing.json` and `golden/sarif/failing.sarif.json`. The unit tests already prove these equal what the writers produce, so the docs never show output the tool cannot print.

**Freshness test.** `DocsGeneratedTest` runs the generator into memory and compares each file with the committed copy. A difference fails the build with the name of the file. `-Dwitnyx.docs.update=true` rewrites the files instead, the same way `-Dwitnyx.golden.update=true` rewrites golden files. Generated files are committed so the site builds with Node alone, without a JDK, and so every change to an option appears as a docs diff in the same PR.

Generated Markdown escapes outside text the way the CLI's Markdown writer does (`MarkdownText`), although the inputs are the project's own descriptions.

## 8. Correctness checks

### Java side (`mvn verify`, existing `ci.yml`)

| Check | Rule |
|---|---|
| `DocsCommandsTest` (extended) | Also reads every `.md` and `.mdx` file under `docs/site/src/content/docs/`. Every `witnyx ...` line in a fenced block parses with the real command model; the bare three-letter abbreviation of the Act fails the test |
| Runnable examples | A fenced block preceded by a run marker (syntax fixed in the plan) is executed in-process through `CliHarness` against `StubHttpServer` with the standard fixture feeds. The marker names the SBOM fixture and the expected exit code. The block's shown output must equal the actual output after timestamps and durations are normalised; a block marked as an excerpt must have each shown line appear in the actual output, in order |
| `DocsCoverageTest` | Every `ErrorCode` has a `## RL-...` section on the errors page with the parts "What it means" and "How to fix it"; the exit-codes page lists exactly the codes of the help-v1 `exitCodes`; every `FindingKind` id has a line in `permanent-urls.txt`; every `https://docs.witnyx.com/` string in `witnyx-core/src/main` and `witnyx-cli/src/main` (including the SARIF prefix joined with each `FindingKind` id) is a line of `permanent-urls.txt` |
| Claim words | No "compliant", "compliance-ready", "certif..." or "guarantee" in page content; the footer disclaimer lives in a component, not in content |
| `SourceHygieneTest` (extended) | No invisible characters in `docs/site/src/**` and `permanent-urls.txt` |
| `DocsGeneratedTest` | §7 |

### Node side (new `.github/workflows/docs.yml`)

Runs on pushes to `main` and on PRs that touch `docs/site/**`.

1. `pnpm install --frozen-lockfile`
2. `pnpm build`, with `starlight-links-validator` failing the build on a broken internal link or anchor
3. `check-permanent-urls.mjs`: each path in `permanent-urls.txt` exists in the build output; each `#anchor` exists as an `id` in that page
4. `check-no-third-party.mjs`: no `src`, `srcset`, stylesheet `href`, `@import` or CSS `url()` points to another host; ordinary `<a href>` links are allowed
5. `check-contrast.mjs`: every text and UI colour pair of `brand.css`, light and dark, meets WCAG 2.2 AA (4.5:1 text, 3:1 large text and UI)
6. Upload the build as the workflow artifact `docs-site`, kept 7 days

`check-launch.mjs` runs only in launch mode (`DOCS_LAUNCH=1`, §13). It fails while any `AtLaunch` marker, `noindex` meta tag or blocking `robots.txt` remains. In normal runs it is skipped.

Dependabot gets an `npm` entry for `/docs/site`, weekly, with Starlight and Astro grouped.

## 9. CLI changes in this work

- `ExploitedCheck`, `VulnerabilityCheck`, `EolCheck`, `QualityCheck`, `DisclosureCheck`: `DOCS_URL` becomes `https://docs.witnyx.com/findings/<id>`.
- `SarifReportWriter.DOCS` and `TextReportWriter.VULNERABILITY_DOCS`: the same host.
- `ConfigLoader.HINT` and `witnyx-cli/src/main/resources/com/witnyx/cli/init/witnyx.yml`: `https://docs.witnyx.com/config`.
- Golden files regenerated with `-Dwitnyx.golden.update=true`; the diff may contain only the changed host and path.
- Schema IDs, the report shape and the schemas themselves do not change.

## 10. Brand and writing

**Visuals.** `sync-brand.sh <brand-checkout>` copies `tokens/tokens.json`, the five woff2 fonts with their OFL licence files, and the logo SVGs (the horizontal lockups for light and dark backgrounds, `mark`, `favicon`) from a local checkout of `witnyx/brand`, and writes the brand commit hash to `src/assets/brand/BRAND-SOURCE`. CI never reads the private brand repository. `brand.css` writes the brand colours as hex values on Starlight's variables (the brand's `tokens.css` switches theme on `prefers-color-scheme`, while Starlight switches on its own `data-theme` attribute, so the tokens file is not imported): ink `#0B1B2B` and paper `#F5F7F8` backgrounds, cyan `#1AA6C8` for the logo thread only, link text `#0A6F8A` on light and `#5CC8E2` on dark. Red, amber and green appear only for finding status (for example the "danger" aside on the exploited page), never as decoration.

**Licences.** `src/assets/brand/NOTICE.md` states that the Witnyx name and logo are not licensed under Apache-2.0. Inter and JetBrains Mono ship under the SIL Open Font License with their licence files.

**Writing rules.** The voice and claim rules of `brand/messaging/messaging.md` apply, in particular:
- Talk to the reader as "you"; short sentences; sentence case in headings; real output instead of adjectives.
- Write "EU Cyber Resilience Act" in full at the first mention on each page, "the Act" after that; never the bare abbreviation.
- Witnyx checks, records and prepares. It never makes anyone compliant, certifies or guarantees anything. The footer on every page reads: "Witnyx is a record-keeping and workflow tool. It does not certify compliance. Nothing on this site is legal advice." The banned words of §8 hold on every page, including `/concepts/eu-cyber-resilience-act`, which describes the Act's "conformity assessment" in those words and does not need the banned ones.
- Every number and date about the Act has a linked source.
- The check labels are the CLI's: "Release security check", "Actively exploited", "End of life", "EU legal minimum", "Completeness", "Disclosure", "Assessed as not affected".
- Be exact about status: the 4B channels carry the `AtLaunch` marker ("Available at launch"); the hosted service is "in development".

**Facts come from the code.** Every statement about behaviour is checked against the code or a test while writing. Where `AGENTS.md`, the README or the design spec disagree with the code, the code wins and the other file is fixed in the same PR. `AGENTS.md` stays the agent contract inside the repository; `/guides/agents` is written for people and links to it.

## 11. Privacy and security of the site

- No analytics scripts, no cookies, no third-party requests: fonts are self-hosted, search is Pagefind (Starlight's built-in, local index), no embeds, no external images. Enforced by `check-no-third-party.mjs`.
- Visitor numbers, if wanted, come later from CDN logs only.
- Unless the build runs in launch mode (`DOCS_LAUNCH=1`), every page has `<meta name="robots" content="noindex">` and `robots.txt` disallows everything.
- Astro's anonymous usage telemetry is turned off in every script and in CI (`ASTRO_TELEMETRY_DISABLED=1`).
- Supply chain of the docs toolchain: exact versions in `package.json`, a committed lockfile, `--frozen-lockfile` in CI, pnpm's `minimumReleaseAge` set to 7 days, and install scripts allowed only for the packages listed in `allowBuilds` (none today; pnpm 12 ignores the older `onlyBuiltDependencies`). GitHub Actions in `docs.yml` are pinned the same way as in `ci.yml`.
- At launch the site sends a Content Security Policy, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and HSTS. A plain `default-src 'self'` would block the built pages, which have inline `<script>` and `<style>` elements and `style` attributes (Starlight's theme, sidebar and table-of-contents scripts, and Expressive Code). The policy therefore comes from Astro 7's built-in `security.csp`, which hashes the inline scripts and styles, with `'wasm-unsafe-eval'` added to `script-src` for Pagefind. How to treat the `style` attributes, which hashes do not cover, is decided at launch, and the policy is tested in a browser (no blocked resource in the console, search and theme switch working) before the launch. It is not enabled while the site is a preview build.

## 12. Accessibility

Starlight provides the skip link, landmarks, keyboard navigation and visible focus. `check-contrast.mjs` (§8) covers the colours this project adds. Code blocks keep their text selectable and are not images. Before launch, an axe run on one page of each template (home, guide, findings, generated reference, schema) is part of the checklist in §13.

## 13. Preview, deployment and launch

**Before launch:** preview with `pnpm dev` in `docs/site/`, or download the `docs-site` artifact from a `docs.yml` run. Nothing is deployed.

**Deployment model:** the site is deployed from release tags only, never from `main`, so the live docs never describe a flag that has not been released. The build output is a static folder; the deploy job is written when the host is chosen (the hosting study recommends Bunny.net; not decided).

**Launch checklist** (added to Plan 4B's checklist; launch happens only after the IP check and the trademark search):

1. If the trademark search forces a rename, change the domain, the URLs in §4, the CLI constants and the brand first. Nothing is permanent before this step.
2. Remove every `AtLaunch` marker once its channel works.
3. Build in launch mode (`DOCS_LAUNCH=1 pnpm build`), which drops `noindex` and the blocking `robots.txt`; `pnpm check:launch` passes.
4. Choose the host and write the deploy job; point `docs.witnyx.com` at it.
5. On the main site: redirect `witnyx.com/docs/*` to `docs.witnyx.com/*`, and serve `/schemas/<name>/v1.json`.
6. Configure the security headers of §11.
7. Run axe on the five page templates.
8. Fetch every line of `permanent-urls.txt` from the live host: each answers 200 or one 301 to its trailing-slash form.
9. Freeze `permanent-urls.txt`: from then on, removing a line fails CI unless the same commit adds a redirect for it.

**Binding notes for Plan 4B:** the install and CI pages use the release asset names produced by `release-dry-run.yml` and verify `SHA256SUMS`; if 4B changes the names, it updates those pages in the same PR. The `witnyx/check` Action gets its own page when 4B designs its inputs.

## 14. Testing and definition of done

v1 is done when:
- every page of §5 exists with real content (only `/cloud/` is a short placeholder);
- `mvn verify` passes with the extended and new tests of §8;
- `docs.yml` passes, and `pnpm check:launch` on a launch-mode build fails only on the expected `AtLaunch` markers (launch mode already drops `noindex` and the blocking `robots.txt`);
- the CLI URL change of §9 is merged with its golden files;
- the owner has read the preview.

## 15. Risks and open questions

| Risk | Handling |
|---|---|
| The trademark search forces a rename | URLs freeze only at launch, after the search (§13 step 1) |
| Starlight is pre-1.0; minor versions can break | Exact versions; Dependabot PRs must pass `docs.yml`; the site uses Starlight's documented components only |
| The docs duplicate `AGENTS.md` and drift | `DocsCommandsTest` covers both; the code-wins rule of §10 |
| 4B changes what the install pages describe | The binding notes in §13; the `AtLaunch` markers make each such page visible at launch |
| Runnable examples become brittle when fixture feeds change | Examples may be marked as excerpts; the fixtures are shared with the CLI tests, so a feed change already updates tests in the same commit |

## 16. Follow-ups (not in this work)

- A `docsUrl` field in error documents pointing to `/reference/errors#<code>`. It changes the closed `error-v1.json` schema, so it is decided and built on its own.
- Hosted-service pages under `/cloud/` when plan U ships: `upload`, the upload contract `upload-v1.json`, the dossier and `verify.sh`.
- A changelog page from the first release.
- Versioned docs at 1.0.
- Pages for the web SBOM checker and the Maven/Gradle plugin when they are designed.
