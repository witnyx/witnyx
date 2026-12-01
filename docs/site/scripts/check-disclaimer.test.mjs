import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { DISCLAIMER, check, disclaimerProblems, main, noindexProblems, robotsProblems } from './check-disclaimer.mjs';

function folder(t, tree) {
  const root = mkdtempSync(join(tmpdir(), 'rl-docs-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [path, text] of Object.entries(tree)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const NOINDEX = '<meta name="robots" content="noindex">';
const PARAGRAPH = `<p class="rl-disclaimer">${DISCLAIMER}</p>`;
const PAGE = `<html><head>${NOINDEX}</head><body><main>Text</main>${PARAGRAPH}</body></html>`;
const ROBOTS = 'User-agent: *\nDisallow: /\n';

test('the disclaimer is the text of the global constraints', () => {
  assert.equal(
    DISCLAIMER,
    'Witnyx is a record-keeping and workflow tool. It does not certify compliance. Nothing on this site is legal advice.',
  );
});

test('disclaimerProblems accepts a page with the paragraph once, whatever else its class names', () => {
  assert.deepEqual(disclaimerProblems(PAGE), []);
  assert.deepEqual(disclaimerProblems(`<p class="astro-x rl-disclaimer">\n  ${DISCLAIMER}\n</p>`), []);
});

test('disclaimerProblems reports a missing, repeated or reworded disclaimer', () => {
  assert.deepEqual(disclaimerProblems('<main>Text</main>'), ['no disclaimer paragraph (class rl-disclaimer)']);
  assert.deepEqual(disclaimerProblems(PARAGRAPH + PARAGRAPH), ['2 disclaimer paragraphs, expected exactly 1']);
  assert.deepEqual(disclaimerProblems('<p class="rl-disclaimer">Witnyx is a tool.</p>'), [
    'disclaimer reads "Witnyx is a tool."',
  ]);
  assert.equal(disclaimerProblems(`<p>${DISCLAIMER}</p>`).length, 1);
});

test('noindexProblems wants a robots meta tag that says noindex', () => {
  assert.deepEqual(noindexProblems(NOINDEX), []);
  assert.deepEqual(noindexProblems("<META CONTENT='NoIndex, follow' NAME='Robots'>"), []);
  assert.equal(noindexProblems('<meta name="robots" content="index, follow">').length, 1);
  assert.equal(noindexProblems('<meta name="description" content="noindex">').length, 1);
  assert.equal(noindexProblems('').length, 1);
});

test('robotsProblems wants Disallow: / and no Allow rule with a path', () => {
  assert.deepEqual(robotsProblems(ROBOTS), []);
  assert.deepEqual(robotsProblems('User-agent: *\nAllow:\nDisallow: / # all\n'), []);
  assert.deepEqual(robotsProblems('User-agent: *\nAllow: /\n'), ['no "Disallow: /" rule', 'rule allows crawling: "Allow: /"']);
  assert.deepEqual(robotsProblems('User-agent: *\nDisallow:\n'), ['no "Disallow: /" rule']);
  assert.deepEqual(robotsProblems('User-agent: *\nDisallow: /private/\n'), ['no "Disallow: /" rule']);
});

test('check passes a preview build whose pages and robots.txt are right', (t) => {
  const root = folder(t, { 'dist/index.html': PAGE, 'dist/a/b/index.html': PAGE, 'dist/robots.txt': ROBOTS });
  const result = check(root);
  assert.deepEqual(result.problems, []);
  assert.match(result.passed, /\(2 HTML files\)/);
});

test('check fails a page without the disclaimer, with it twice, or without noindex', (t) => {
  const root = folder(t, {
    'dist/index.html': PAGE,
    'dist/none.html': `<head>${NOINDEX}</head><main>Text</main>`,
    'dist/twice.html': `<head>${NOINDEX}</head>${PARAGRAPH}${PARAGRAPH}`,
    'dist/open.html': `<head></head>${PARAGRAPH}`,
    'dist/robots.txt': ROBOTS,
  });
  assert.deepEqual(check(root).problems, [
    'dist/none.html: no disclaimer paragraph (class rl-disclaimer)',
    'dist/open.html: no <meta name="robots" content="noindex"> tag',
    'dist/twice.html: 2 disclaimer paragraphs, expected exactly 1',
  ]);
});

test('check fails a missing or permissive robots.txt', (t) => {
  assert.deepEqual(check(folder(t, { 'dist/index.html': PAGE })).problems, ['dist/robots.txt: not found']);
  const root = folder(t, { 'dist/index.html': PAGE, 'dist/robots.txt': 'User-agent: *\nAllow: /\n' });
  assert.deepEqual(check(root).problems, [
    'dist/robots.txt: no "Disallow: /" rule',
    'dist/robots.txt: rule allows crawling: "Allow: /"',
  ]);
});

test('check fails without dist/', (t) => {
  assert.equal(check(folder(t, {})).problems.length, 1);
});

test('launch mode checks the disclaimer only', (t) => {
  const open = `<head></head><main>Text</main>${PARAGRAPH}`;
  const good = folder(t, { 'dist/index.html': open, 'dist/robots.txt': 'User-agent: *\nAllow: /\n' });
  assert.deepEqual(check(good, { launch: true }).problems, []);
  const bad = folder(t, { 'dist/index.html': open, 'dist/x.html': '<main>Text</main>' });
  assert.deepEqual(check(bad, { launch: true }).problems, ['dist/x.html: no disclaimer paragraph (class rl-disclaimer)']);
});

test('main returns 0 for a passing build and 1 for a failing one, and --launch selects launch mode', (t) => {
  const quiet = (run) => {
    const { log, error } = console;
    console.log = console.error = () => {};
    try {
      return run();
    } finally {
      console.log = log;
      console.error = error;
    }
  };
  const open = `<head></head>${PARAGRAPH}`;
  const root = folder(t, { 'dist/index.html': open });
  assert.equal(quiet(() => main(root, [])), 1);
  assert.equal(quiet(() => main(root, ['--launch'])), 0);
});
