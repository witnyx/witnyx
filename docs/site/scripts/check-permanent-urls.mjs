// Checks that every URL in permanent-urls.txt is in the build (spec sections 4 and 8): its page is in dist/, and
// its #anchor is the id of an element of that page. The CLI prints these URLs in reports, SARIF files, error
// hints and generated config files, so a page or anchor in the list never moves.
//
// Run it after `pnpm build`: `node scripts/check-permanent-urls.mjs` (part of `pnpm check`).
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SITE, SITE_DIR, isMain, report, tags } from './shared.mjs';

export const LIST = 'permanent-urls.txt';
export const PREFIX = `${SITE}/`;

/** The URLs of the list with their line numbers, and a problem for each line that does not start with PREFIX. */
export function readList(text) {
  const lines = text.split('\n');
  if (lines.at(-1) === '') lines.pop();
  const urls = [];
  const problems = [];
  lines.forEach((line, index) => {
    if (line.startsWith(PREFIX)) urls.push({ line: index + 1, url: line });
    else problems.push(`${LIST} line ${index + 1} does not start with ${PREFIX}: "${line}"`);
  });
  if (lines.length === 0) problems.push(`${LIST} lists no URL`);
  return { urls, problems };
}

/** The files of the build that can serve a URL path: dist/<path>/index.html, then dist/<path>.html. */
export function pageFiles(path) {
  const trimmed = path.replace(/^\/+|\/+$/g, '');
  return trimmed === '' ? ['dist/index.html'] : [`dist/${trimmed}/index.html`, `dist/${trimmed}.html`];
}

/** The ids of the elements of an HTML page. */
export function ids(html) {
  return new Set(tags(html).flatMap((tag) => (tag.attributes.has('id') ? [tag.attributes.get('id')] : [])));
}

function decoded(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

/** Checks the list of the site in `root` against its build in `root/dist`. */
export function check(root) {
  if (!existsSync(join(root, LIST))) return { problems: [`${LIST} not found`] };
  if (!existsSync(join(root, 'dist'))) return { problems: ['dist/ not found: run pnpm build first'] };
  const { urls, problems } = readList(readFileSync(join(root, LIST), 'utf8'));
  const pageIds = new Map();
  for (const { url } of urls) {
    const parsed = new URL(url);
    const candidates = pageFiles(decoded(parsed.pathname));
    const file = candidates.find((candidate) => existsSync(join(root, candidate)));
    if (file === undefined) {
      problems.push(`${url}: no page; looked for ${candidates.join(' and ')}`);
      continue;
    }
    if (parsed.hash === '') continue;
    const anchor = decoded(parsed.hash.slice(1));
    if (!pageIds.has(file)) pageIds.set(file, ids(readFileSync(join(root, file), 'utf8')));
    if (!pageIds.get(file).has(anchor)) problems.push(`${url}: ${file} has no element with id "${anchor}"`);
  }
  return { problems, passed: `All ${urls.length} permanent URLs are in dist/.` };
}

/** Checks the site in `root` (docs/site by default), prints the result and returns the exit code. */
export function main(root = SITE_DIR) {
  return report('check-permanent-urls', check(root));
}

if (isMain(import.meta.url)) process.exitCode = main();
