import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { check, headersProblems, htmlProblems, main, robotsProblems } from './check-launch.mjs';

function folder(t, tree) {
  const root = mkdtempSync(join(tmpdir(), 'rl-docs-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [path, text] of Object.entries(tree)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const LAUNCH_ROBOTS = 'User-agent: *\nAllow: /\n\nSitemap: https://docs.witnyx.dev/sitemap-index.xml\n';
const PREVIEW_ROBOTS = 'User-agent: *\nDisallow: /\n';
const HEADERS = "/*\n  Content-Security-Policy: script-src 'self' 'sha256-a'; style-src 'self' 'sha256-b'\n";

test('htmlProblems reports each AtLaunch marker with its text', () => {
  const html = '<p class="rl-at-launch" data-at-launch>Available at launch: Homebrew</p><p data-at-launch="">Available at launch</p>';
  assert.deepEqual(htmlProblems(html), [
    'AtLaunch marker "Available at launch: Homebrew"',
    'AtLaunch marker "Available at launch"',
  ]);
});

test('htmlProblems reports a robots meta tag that blocks indexing, however it is written', () => {
  for (const tag of [
    '<meta name="robots" content="noindex"/>',
    '<meta content="noindex" name="robots">',
    "<META NAME='Robots' CONTENT='NOINDEX, follow'>",
    '<meta name="robots" content="none">',
  ]) {
    assert.equal(htmlProblems(tag).length, 1, tag);
    assert.match(htmlProblems(tag)[0], /^robots meta tag with content "/, tag);
  }
  assert.deepEqual(htmlProblems('<meta name="robots" content="noindex"/>'), ['robots meta tag with content "noindex"']);
});

test('htmlProblems allows an indexable page and the marker named in text or code', () => {
  const html = [
    '<meta name="robots" content="index, follow">',
    '<meta name="description" content="noindex">',
    '<p>Remove each element with <code>data-at-launch</code> before the launch.</p>',
    '<script>document.querySelectorAll("[data-at-launch]")</script>',
  ].join('');
  assert.deepEqual(htmlProblems(html), []);
});

test('robotsProblems reports a rule that disallows the whole site', () => {
  assert.deepEqual(robotsProblems(PREVIEW_ROBOTS), ['line 2 disallows the whole site: "Disallow: /"']);
  assert.deepEqual(robotsProblems('User-agent: *\n  disallow:/*  # everything\n'), [
    'line 2 disallows the whole site: "disallow:/*"',
  ]);
  assert.deepEqual(robotsProblems(LAUNCH_ROBOTS), []);
  assert.deepEqual(robotsProblems('User-agent: *\nDisallow: /drafts/\nDisallow:\n# Disallow: /\n'), []);
});

test('headersProblems reports a missing file and each placeholder left in it', () => {
  assert.deepEqual(headersProblems(HEADERS), []);
  assert.deepEqual(headersProblems(undefined), ['not found: public/_headers must be in the build']);
  assert.deepEqual(headersProblems('script-src __SCRIPT_HASHES__; style-src __STYLE_HASHES__'), [
    'still has __SCRIPT_HASHES__: run node scripts/write-headers.mjs',
    'still has __STYLE_HASHES__: run node scripts/write-headers.mjs',
  ]);
});

test('check passes a launch build and reports what a preview build still has', (t) => {
  const launch = folder(t, {
    'dist/index.html': '<meta name="description" content="Docs"><h1>Witnyx</h1>',
    'dist/install/index.html': '<h1>Install</h1>',
    'dist/robots.txt': LAUNCH_ROBOTS,
    'dist/_headers': HEADERS,
    'dist/404.html': '<h1>404</h1>',
  });
  assert.deepEqual(check(launch), {
    problems: [],
    passed: 'dist/ is ready for launch: no AtLaunch marker, no noindex tag, no robots.txt rule that blocks the site, a 404 page and complete headers (3 HTML files).',
  });
  const preview = folder(t, {
    'dist/index.html': '<meta name="robots" content="noindex"/><h1>Witnyx</h1>',
    'dist/install/index.html': '<meta name="robots" content="noindex"/><p class="rl-at-launch" data-at-launch>Available at launch: Homebrew</p>',
    'dist/robots.txt': PREVIEW_ROBOTS,
  });
  assert.deepEqual(check(preview).problems, [
    'dist/index.html: robots meta tag with content "noindex"',
    'dist/install/index.html: robots meta tag with content "noindex"',
    'dist/install/index.html: AtLaunch marker "Available at launch: Homebrew"',
    'dist/robots.txt: line 2 disallows the whole site: "Disallow: /"',
    'dist/404.html not found: without it, Pages answers an unknown address with the home page',
    'dist/_headers: not found: public/_headers must be in the build',
  ]);
});

test('check refuses an advanced-mode worker or routes file in the build', (t) => {
  const base = { 'dist/index.html': '<h1>Witnyx</h1>', 'dist/robots.txt': LAUNCH_ROBOTS, 'dist/_headers': HEADERS, 'dist/404.html': '<h1>404</h1>' };
  assert.deepEqual(check(folder(t, { ...base, 'dist/_worker.js': 'export default {}' })).problems, [
    'dist/_worker.js must not be in the build: it would replace the static site with a Worker',
  ]);
  assert.deepEqual(check(folder(t, { ...base, 'dist/_worker.js/index.js': 'x', 'dist/_routes.json': '{}' })).problems, [
    'dist/_worker.js must not be in the build: it would replace the static site with a Worker',
    'dist/_routes.json must not be in the build: it would change which requests reach a Worker',
  ]);
});

test('check needs the build', (t) => {
  assert.deepEqual(check(folder(t, {})).problems, ['dist/ not found: run DOCS_LAUNCH=1 pnpm build first']);
});

test('main returns 0 for a launch build and 1 for one AtLaunch marker', (t) => {
  t.mock.method(console, 'log', () => {});
  const err = t.mock.method(console, 'error', () => {});
  assert.equal(main(folder(t, { 'dist/index.html': '<h1>Witnyx</h1>', 'dist/robots.txt': LAUNCH_ROBOTS, 'dist/_headers': HEADERS, 'dist/404.html': '<h1>404</h1>' })), 0);
  const marked = folder(t, {
    'dist/install/index.html': '<p class="rl-at-launch" data-at-launch>Available at launch: Docker image</p>',
    'dist/robots.txt': LAUNCH_ROBOTS,
    'dist/_headers': HEADERS,
    'dist/404.html': '<h1>404</h1>',
  });
  assert.equal(main(marked), 1);
  assert.deepEqual(
    err.mock.calls.map((call) => call.arguments[0]),
    ['dist/install/index.html: AtLaunch marker "Available at launch: Docker image"', 'check-launch: 1 problem'],
  );
});
