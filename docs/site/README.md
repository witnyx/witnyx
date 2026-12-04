# Witnyx docs site

The source of `https://docs.witnyx.dev`, the documentation of the `witnyx` command-line tool. It is an [Astro Starlight](https://starlight.astro.build/) site. `docs-deploy.yml` deploys it to Cloudflare Pages from release tags: a published release goes to `docs.witnyx.dev`, and a manual run from a branch goes to the preview `preview.witnyx-docs.pages.dev`.

## Run it

You need Node 26 (see `.nvmrc`) and pnpm 12.21.0 (the `packageManager` field of `package.json`). From this folder:

```bash
pnpm install --frozen-lockfile
pnpm dev       # serves the site at http://localhost:4321 and reloads on every change
pnpm build     # writes the site to dist/; a broken internal link or anchor fails the build
pnpm preview   # serves dist/
```

When Astro detects an AI coding agent, `pnpm dev` and `pnpm preview` start their server in the background; `pnpm dev stop` and `pnpm preview stop` stop it.

## What is where

| Path | Holds |
|---|---|
| `src/content/docs/` | The pages, as `.md` or `.mdx` files. A page that imports a component is `.mdx`. |
| `src/generated/` | Files written by the Java tests: the command reference fragments, the configuration field table, the JSON schemas and example reports. Never edit them by hand. |
| `src/sidebar/` | One module per sidebar group. `index.mjs` puts the groups in order and leaves out a group with no items. |
| `src/components/Footer.astro` | Starlight's footer followed by the disclaimer that every page carries. |
| `src/styles/brand.css` | The brand's fonts and colours on Starlight's variables. |
| `src/styles/contrast-pairs.json` | Every text and background colour pair the site uses, with the contrast ratio each needs. |
| `src/pages/schemas/[kind]/v1.json.ts` | Serves the seven JSON Schemas at `/schemas/<kind>/v1.json`, as `src/generated/schemas/` holds them. Their `$id` is `https://witnyx.dev/schemas/<kind>/v1.json`; the website redirects there to here. |
| `src/pages/robots.txt.ts` | `/robots.txt`, which depends on launch mode. |
| `src/assets/brand/`, `public/fonts/`, `public/favicon.svg` | Logo, fonts and favicon, copied from the brand repository. |

## Generated files

`DocsGenerator`, in the `witnyx-cli` tests, writes `src/generated/` from the command model, the bundled schemas and the golden reports. `DocsGeneratedTest` fails when a committed file differs from what the generator writes. After you change a command, an option, a schema or a golden report, update the files from the repository root:

```bash
mvn -o -q verify -pl witnyx-cli -am -Dtest=DocsGeneratedTest -Dsurefire.failIfNoSpecifiedTests=false -Dwitnyx.docs.update=true
```

The test rewrites the files and then fails with "docs files updated; review the diff". Read the diff, then run the tests again without `-Dwitnyx.docs.update=true`. Commit the generated files with the change that caused them.

## Brand

The logo, the fonts and the colours come from the brand repository, which is private. CI never reads it: the copies here are committed. To update them, run this script with the path of a brand checkout, here one next to this repository's checkout:

```bash
scripts/sync-brand.sh ../../../brand
```

It copies the five woff2 fonts and their SIL Open Font License texts to `public/fonts/`, `favicon.svg` to `public/`, and the two horizontal lockups, `mark.svg` and `tokens.json` to `src/assets/brand/`. It writes the brand commit, its branch and the date to `src/assets/brand/BRAND-SOURCE`, and it refuses a checkout with uncommitted changes to those files. `src/assets/brand/NOTICE.md` says which licence covers what.

`brand.css` does not import the brand's CSS: Starlight switches themes with its own `data-theme` attribute, so the colours are written there as hex values. When `tokens.json` changes, change `brand.css` to match, and keep every pair in `contrast-pairs.json` at or above its `min` ratio.

## Launch mode

A normal build is for previews. Every page carries `<meta name="robots" content="noindex">`, and `/robots.txt` disallows all crawling. The build that is deployed at launch runs in launch mode:

```bash
DOCS_LAUNCH=1 pnpm build
```

It leaves out the `noindex` tag, and its `/robots.txt` allows crawling and names the sitemap. Launch mode is for the deployed build only. `pnpm build:launch` runs it and then `scripts/write-headers.mjs`, which writes the hashes of the build's inline scripts and style elements into `dist/_headers`; `docs-deploy.yml` deploys that build to Cloudflare Pages from release tags.

## Checks

The build itself fails on a broken internal link or anchor. Nine scripts in `scripts/` check what the build cannot, or write what it needs. They use only Node's built-in modules, and each has its tests next to it (`scripts/*.test.mjs`).

```bash
pnpm test:scripts   # the scripts' own tests
pnpm build
pnpm check          # check-permanent-urls, check-no-third-party, check-contrast, check-disclaimer and check-schemas, in that order
```

| Script | Fails when |
|---|---|
| `check-permanent-urls.mjs` | A line of `permanent-urls.txt` does not start with `https://docs.witnyx.dev/`, has no page in `dist/`, or names an `#anchor` that no element of its page has as `id`. The CLI prints these URLs, so they never move. |
| `check-no-third-party.mjs` | A page or stylesheet in `dist/` loads anything from another host: a script, image, stylesheet or other `<link>`, frame, media file, object, CSS `@import` or `url()`. Links (`<a href>`), `<meta>` tags and the canonical, alternate and sitemap `<link>`s are allowed. |
| `check-contrast.mjs` | A pair of `src/styles/contrast-pairs.json` is below its `min` contrast ratio (WCAG 2.2), or names a variable that its theme's block in `brand.css` does not set as a `#RRGGBB` colour. It reads the sources, so it needs no build. |
| `check-schemas.mjs` | A schema in `dist/schemas/` is missing, differs from its generated file, or has an `$id` other than `https://witnyx.dev/schemas/<kind>/v1.json`. |
| `check-disclaimer.mjs` | A page in `dist/` does not carry the footer disclaimer exactly once, with exactly its text. Outside launch mode it also fails on a page without `<meta name="robots" content="noindex">` and on a `robots.txt` that is missing or does not disallow the whole site. `pnpm check:launch` runs it with `--launch`, which checks only the disclaimer. |
| `write-headers.mjs` | Not a check: it fills `dist/_headers` for a launch build. It fails when a placeholder is missing, when the build has no inline script, or when a header grows past the 2,000 characters Pages accepts. |
| `check-launch.mjs` | A launch-mode build still has an `AtLaunch` marker, a `noindex` tag, a `robots.txt` that disallows the whole site, no `dist/404.html`, or a `dist/_headers` with a placeholder left. Run it before a deployment: `pnpm build:launch && pnpm check:launch`, which first runs check-permanent-urls, check-no-third-party, check-schemas and check-disclaimer (`--launch`). A marker (`data-at-launch`) would fail it; none is left. |
| `check-frozen-urls.mjs` | Given the old `permanent-urls.txt`, a line was removed and `public/_redirects` has no 301 or 308 rule for its path, or a line with an `#anchor` was removed at all. `docs.yml` runs it against the list before each change. A rule counts only if it is permanent, is not a self-loop, and leads to a relative path that is in the new list. |
| `fetch-permanent-urls.mjs` | Run by hand after a deployment; it uses the network. A line of `permanent-urls.txt` does not answer 200, or one 301 or 308 to its trailing-slash form that answers 200, or its page lacks the `#anchor`. `--base` fetches the same paths from another host, such as the preview. |

Each script prints one line when it passes. When it fails, it prints each problem and their number, and exits with 1. The `docs.yml` workflow runs `pnpm install --frozen-lockfile`, `pnpm test:scripts`, `pnpm build` and `pnpm check`, and the freeze check `check-frozen-urls.mjs` against the list before the change, on every push to `main` and every pull request that changes `docs/site/`, and keeps `dist/` as the artifact `docs-site` for 7 days. It deploys nothing. A moved URL's old address is checked by hand after the deploy with `curl -sI https://docs.witnyx.dev/<old path>` (expect one 301 or 308 to the new listed page); `fetch-permanent-urls.mjs` checks only the current list.

## Privacy and supply chain

- Astro's anonymous telemetry is off: every script in `package.json` runs `astro` with `ASTRO_TELEMETRY_DISABLED=1`. Run Astro through those scripts, or set the variable yourself.
- The site loads nothing from another host. The fonts are served from `/fonts/`, search is Pagefind's local index, and there are no analytics, cookies, embeds, or external images or scripts.
- The deployed site sends the headers in `public/_headers`: HSTS, `nosniff`, `Referrer-Policy: no-referrer`, a `Permissions-Policy`, cross-origin isolation of windows and resources, and a Content Security Policy that allows the inline scripts and style elements only by their hashes. Preview addresses on `pages.dev` are never indexed.
- The three dependencies in `package.json` have exact versions, and `pnpm-lock.yaml` is committed. `pnpm install --frozen-lockfile` installs exactly the locked versions and fails when the lockfile is out of date.
- `pnpm-workspace.yaml` makes pnpm install only versions published at least 7 days ago, and lets no package run install scripts.
- Dependabot proposes updates once a week (`.github/dependabot.yml`). `astro`, the `@astrojs/` packages and the `starlight-` packages come as one pull request, because they are released to work together.
