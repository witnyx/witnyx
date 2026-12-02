// Holds permanent-urls.txt in place from the launch on (docs spec section 13, step 9). Given the file as it was
// before a change, it fails for each line the change removed, unless public/_redirects sends that path on with a
// permanent redirect (301 or 308). A line with an #anchor can never be removed: an anchor cannot be redirected.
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

/** The source paths of the permanent rules (301 or 308) of a _redirects file, without a trailing slash. */
export function redirectedPaths(text) {
  const paths = new Set();
  for (const line of lines(text)) {
    const [from, , status] = line.split(/\s+/);
    if (status === '301' || status === '308') paths.add(normal(from));
  }
  return paths;
}

/** What the change from `before` to the site's permanent-urls.txt removed without a redirect. */
export function check(root, before) {
  const now = new Set(lines(readFileSync(join(root, 'permanent-urls.txt'), 'utf8')));
  const file = join(root, 'public', '_redirects');
  const redirected = redirectedPaths(existsSync(file) ? readFileSync(file, 'utf8') : '');
  const problems = [];
  for (const url of lines(before)) {
    if (now.has(url)) continue;
    if (url.includes('#')) {
      problems.push(`${url} was removed: an anchor cannot be redirected, so its line stays`);
      continue;
    }
    const path = url.startsWith(SITE) ? url.slice(SITE.length) : url;
    if (!redirected.has(normal(path))) {
      problems.push(`${url} was removed without a 301 or 308 rule for ${path} in public/_redirects`);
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
