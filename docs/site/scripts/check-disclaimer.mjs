// Checks that every built page carries the footer disclaimer exactly once (Footer.astro renders it), and, outside
// launch mode, that every page carries the noindex robots meta tag and that robots.txt disallows the whole site
// (Plan D ruling 5: a preview build is never indexed). With --launch it checks only the disclaimer, because a
// launch-mode build is meant to be indexed.
//
// Run it after `pnpm build` (`pnpm check`) or after `DOCS_LAUNCH=1 pnpm build` (`pnpm check:launch`).
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SITE_DIR, files, isMain, report, tags } from './shared.mjs';

/** The footer disclaimer: exactly the text of Footer.astro. */
export const DISCLAIMER =
  'Witnyx is a record-keeping and workflow tool. It does not certify compliance. Nothing on this site is legal advice.';

/** What is wrong with the disclaimer of a page: it is missing, repeated or worded differently. */
export function disclaimerProblems(html) {
  const found = tags(html).filter(
    ({ name, attributes }) => name === 'p' && (attributes.get('class') ?? '').split(/\s+/).includes('rl-disclaimer'),
  );
  if (found.length === 0) return ['no disclaimer paragraph (class rl-disclaimer)'];
  if (found.length > 1) return [`${found.length} disclaimer paragraphs, expected exactly 1`];
  const text = found[0].text.trim();
  return text === DISCLAIMER ? [] : [`disclaimer reads "${text}"`];
}

/** What is wrong with the robots meta tag of a page outside launch mode: no tag that says noindex. */
export function noindexProblems(html) {
  const blocked = tags(html).some(({ name, attributes }) => {
    if (name !== 'meta' || attributes.get('name')?.trim().toLowerCase() !== 'robots') return false;
    return (attributes.get('content') ?? '').toLowerCase().split(/[\s,]+/).includes('noindex');
  });
  return blocked ? [] : ['no <meta name="robots" content="noindex"> tag'];
}

/** What is wrong with a robots.txt outside launch mode: no `Disallow: /` rule, or a rule that allows a path. */
export function robotsProblems(text) {
  const rules = text.split('\n').map((line) => line.replace(/#.*/, '').trim());
  const problems = [];
  if (!rules.some((rule) => /^disallow\s*:\s*\/$/i.test(rule))) problems.push('no "Disallow: /" rule');
  for (const rule of rules) {
    if (/^allow\s*:\s*\S/i.test(rule)) problems.push(`rule allows crawling: "${rule}"`);
  }
  return problems;
}

/** Checks the build in `root/dist`; with `launch`, only the disclaimers. */
export function check(root, { launch = false } = {}) {
  const dist = join(root, 'dist');
  if (!existsSync(dist)) return { problems: ['dist/ not found: run pnpm build first'] };
  const pages = files(dist, ['.html']);
  const problems = [];
  for (const file of pages) {
    const html = readFileSync(join(dist, file), 'utf8');
    const found = launch ? disclaimerProblems(html) : [...disclaimerProblems(html), ...noindexProblems(html)];
    problems.push(...found.map((problem) => `dist/${file}: ${problem}`));
  }
  if (!launch) {
    const robots = join(dist, 'robots.txt');
    if (existsSync(robots)) {
      problems.push(...robotsProblems(readFileSync(robots, 'utf8')).map((problem) => `dist/robots.txt: ${problem}`));
    } else {
      problems.push('dist/robots.txt: not found');
    }
  }
  const count = `${pages.length} HTML ${pages.length === 1 ? 'file' : 'files'}`;
  return {
    problems,
    passed: launch
      ? `Every page carries the disclaimer once (${count}).`
      : `Every page carries the disclaimer once and the noindex tag, and robots.txt disallows the site (${count}).`,
  };
}

/** Checks the build of the site in `root` (docs/site by default), prints the result and returns the exit code. */
export function main(root = SITE_DIR, args = process.argv.slice(2)) {
  return report('check-disclaimer', check(root, { launch: args.includes('--launch') }));
}

if (isMain(import.meta.url)) process.exitCode = main();
