// Holds permanent-urls.txt in place from the launch on (docs spec section 13, step 9). Given the file as it was
// before a change, it fails for each line the change removed, unless public/_redirects sends that path on with a
// permanent redirect (301 or 308) that is not a self-loop and leads to a relative path that is in the new list. A line
// with an #anchor can never be removed: an anchor cannot be redirected.
//
// docs.yml runs it on every pull request and push: node scripts/check-frozen-urls.mjs OLD_PERMANENT_URLS_FILE
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SITE, SITE_DIR, isMain, report } from './shared.mjs';

/** The lines of a list file without blank lines and # comments. */
export function lines(text) {
  return text.split('\n').map((line) => line.trim()).filter((line) => line !== '' && !line.startsWith('#'));
}

function normal(path) {
  return path.replace(/\/+$/, '') || '/';
}

/** The permanent rules (301 or 308) of a _redirects file: source path (no trailing slash) to destination, as written. */
export function redirects(text) {
  const rules = new Map();
  for (const line of lines(text)) {
    const [from, to, status] = line.split(/\s+/);
    if (status === '301' || status === '308') rules.set(normal(from), to);
  }
  return rules;
}

/** The source paths of the permanent rules of a _redirects file, without a trailing slash. */
export function redirectedPaths(text) {
  return new Set(redirects(text).keys());
}

/** What the change from `before` to the site's permanent-urls.txt removed without a redirect. */
export function check(root, before) {
  const now = new Set(lines(readFileSync(join(root, 'permanent-urls.txt'), 'utf8')));
  const kept = new Set([...now].map((url) => normal(url.startsWith(SITE) ? url.slice(SITE.length) : url)));
  const file = join(root, 'public', '_redirects');
  const rules = redirects(existsSync(file) ? readFileSync(file, 'utf8') : '');
  const problems = [];
  for (const url of lines(before)) {
    if (now.has(url)) continue;
    if (url.includes('#')) {
      problems.push(`${url} was removed: an anchor cannot be redirected, so its line stays`);
      continue;
    }
    const path = url.startsWith(SITE) ? url.slice(SITE.length) : url;
    const from = normal(path);
    if (!rules.has(from)) {
      problems.push(`${url} was removed without a 301 or 308 rule for ${path} in public/_redirects`);
      continue;
    }
    const to = rules.get(from);
    if (to !== undefined && to.startsWith('/') && !to.startsWith('//') && normal(to) === from) {
      problems.push(`${url} was removed, but its rule for ${path} sends it to itself`);
    } else if (to === undefined || !to.startsWith('/') || to.startsWith('//') || !kept.has(normal(to))) {
      problems.push(`${url} was removed, but its rule sends ${path} to ${to}, which is not a relative path of a page in permanent-urls.txt`);
    }
  }
  return { problems, passed: `No permanent URL was removed without a redirect (${now.size} URLs).` };
}

/** Checks the site in `root` against the old list named in `argv`, prints the result and returns the exit code. */
export function main(argv = process.argv.slice(2), root = SITE_DIR) {
  if (argv.length !== 1) {
    console.error('usage: node scripts/check-frozen-urls.mjs OLD_PERMANENT_URLS_FILE');
    return 2;
  }
  return report('check-frozen-urls', check(root, readFileSync(argv[0], 'utf8')));
}

if (isMain(import.meta.url)) process.exitCode = main();
