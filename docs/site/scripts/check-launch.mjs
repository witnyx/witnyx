// Checks that a launch-mode build is ready to deploy (spec section 13, Plan D ruling 5). It fails on any element
// with the data-at-launch attribute (the AtLaunch marker of a channel that does not work yet), any robots meta tag
// that blocks indexing, and a robots.txt rule that disallows the whole site, it refuses a _worker.js or _routes.json, and it needs dist/404.html and a
// dist/_headers whose hash placeholders write-headers.mjs has filled. A preview build has all three; a
// launch-mode build (DOCS_LAUNCH=1) has only the markers, until each channel works and its marker is removed.
//
// Run it after `DOCS_LAUNCH=1 pnpm build`: `pnpm check:launch`.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SITE_DIR, decodeEntities, files, isMain, report, tags } from './shared.mjs';

/** The AtLaunch markers and blocking robots meta tags of a page. */
export function htmlProblems(html) {
  const problems = [];
  for (const { name, attributes, text } of tags(html)) {
    if (attributes.has('data-at-launch')) problems.push(`AtLaunch marker "${decodeEntities(text).trim()}"`);
    if (name === 'meta' && attributes.get('name')?.trim().toLowerCase() === 'robots') {
      const content = attributes.get('content') ?? '';
      const directives = content.toLowerCase().split(/[\s,]+/);
      if (directives.includes('noindex') || directives.includes('none')) {
        problems.push(`robots meta tag with content "${content}"`);
      }
    }
  }
  return problems;
}

/** The rules of a robots.txt that disallow the whole site: `Disallow: /` or `Disallow: /*`. */
export function robotsProblems(text) {
  return text.split('\n').flatMap((line, index) => {
    const rule = line.replace(/#.*/, '').trim();
    return /^disallow\s*:\s*\/\*?$/i.test(rule) ? [`line ${index + 1} disallows the whole site: "${rule}"`] : [];
  });
}

/** What is wrong with dist/_headers: missing, or a hash placeholder that write-headers.mjs has not replaced. */
export function headersProblems(text) {
  if (text === undefined) return ['not found: public/_headers must be in the build'];
  return ['__SCRIPT_HASHES__', '__STYLE_HASHES__']
    .filter((placeholder) => text.includes(placeholder))
    .map((placeholder) => `still has ${placeholder}: run node scripts/write-headers.mjs`);
}

/** Checks the build in `root/dist`. */
export function check(root) {
  const dist = join(root, 'dist');
  if (!existsSync(dist)) return { problems: ['dist/ not found: run DOCS_LAUNCH=1 pnpm build first'] };
  const pages = files(dist, ['.html']);
  const problems = [];
  for (const file of pages) {
    problems.push(...htmlProblems(readFileSync(join(dist, file), 'utf8')).map((problem) => `dist/${file}: ${problem}`));
  }
  const robots = join(dist, 'robots.txt');
  if (existsSync(robots)) {
    problems.push(...robotsProblems(readFileSync(robots, 'utf8')).map((problem) => `dist/robots.txt: ${problem}`));
  }
  if (!existsSync(join(dist, '404.html'))) {
    problems.push('dist/404.html not found: without it, Pages answers an unknown address with the home page');
  }
  const advanced = {
    '_worker.js': 'it would replace the static site with a Worker',
    '_routes.json': 'it would change which requests reach a Worker',
  };
  for (const [name, why] of Object.entries(advanced)) {
    if (existsSync(join(dist, name))) problems.push(`dist/${name} must not be in the build: ${why}`);
  }
  const headers = join(dist, '_headers');
  problems.push(...headersProblems(existsSync(headers) ? readFileSync(headers, 'utf8') : undefined)
    .map((problem) => `dist/_headers: ${problem}`));
  return {
    problems,
    passed: `dist/ is ready for launch: no AtLaunch marker, no noindex tag, no robots.txt rule that blocks the site, a 404 page and complete headers (${pages.length} HTML ${pages.length === 1 ? 'file' : 'files'}).`,
  };
}

/** Checks the build of the site in `root` (docs/site by default), prints the result and returns the exit code. */
export function main(root = SITE_DIR) {
  return report('check-launch', check(root));
}

if (isMain(import.meta.url)) process.exitCode = main();
