import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { MAX_HEADER_LENGTH, SCRIPT_PLACEHOLDER, STYLE_PLACEHOLDER, collect, main, render, write } from './write-headers.mjs';

function folder(t, tree) {
  const root = mkdtempSync(join(tmpdir(), 'wx-docs-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [path, text] of Object.entries(tree)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const sha = (text) => `'sha256-${createHash('sha256').update(text, 'utf8').digest('base64')}'`;
const TEMPLATE = "/*\n  Content-Security-Policy: script-src 'self' __SCRIPT_HASHES__; style-src 'self' __STYLE_HASHES__\n";

test('collect hashes inline scripts and style elements, and skips scripts with src', () => {
  const html = '<script>a()</script><SCRIPT type="module">b()</SCRIPT><script src="/x.js"></script>'
    + '<script async src="/y.js">ignored()</script><style>p{}</style><p style="color:red">x</p>';
  const { scripts, styles } = collect(html);
  assert.deepEqual([...scripts], [sha('a()'), sha('b()')]);
  assert.deepEqual([...styles], [sha('p{}')]);
});

test('collect keeps one entry per distinct content across pages', () => {
  const scripts = new Set();
  const styles = new Set();
  collect('<script>a()</script>', scripts, styles);
  collect('<script>a()</script><script>c()</script>', scripts, styles);
  assert.equal(scripts.size, 2);
});

test('render replaces both placeholders with sorted hashes', () => {
  const { text, problems } = render(TEMPLATE, { scripts: new Set(["'sha256-b'", "'sha256-a'"]), styles: new Set(["'sha256-s'"]) });
  assert.deepEqual(problems, []);
  assert.equal(text, "/*\n  Content-Security-Policy: script-src 'self' 'sha256-a' 'sha256-b'; style-src 'self' 'sha256-s'\n");
});

test('render reports a missing placeholder, no script and a value that is too long', () => {
  assert.deepEqual(render('/*\n  X-Test: 1\n', { scripts: new Set(), styles: new Set() }).problems, [
    'dist/_headers has no __SCRIPT_HASHES__',
    'dist/_headers has no __STYLE_HASHES__',
    'no inline script in dist/: build the site first',
  ]);
  assert.deepEqual(render(`${TEMPLATE}# __STYLE_HASHES__\n`, { scripts: new Set(["'sha256-a'"]), styles: new Set() }).problems, [
    'dist/_headers has 2 __STYLE_HASHES__',
  ]);
  const many = new Set(Array.from({ length: 60 }, (_, i) => sha(`s${i}`)));
  const [problem] = render(TEMPLATE, { scripts: many, styles: new Set() }).problems;
  assert.match(problem, new RegExp(`^dist/_headers line 2 is \\d+ characters long; Pages takes ${MAX_HEADER_LENGTH}$`));
  // The limit is on the whole line: a value of 1,990 characters plus its name is already too long.
  const line = `  Content-Security-Policy: ${'a'.repeat(1990)}`;
  assert.equal(line.trim().length > MAX_HEADER_LENGTH, true);
  assert.deepEqual(render(`/*\n${line}\n  X: ${SCRIPT_PLACEHOLDER} ${STYLE_PLACEHOLDER}\n`, { scripts: new Set(["'sha256-a'"]), styles: new Set() }).problems, [
    `dist/_headers line 2 is ${line.trim().length} characters long; Pages takes ${MAX_HEADER_LENGTH}`,
  ]);
});

test('write fills dist/_headers from every page and refuses a second run', (t) => {
  const root = folder(t, {
    'dist/_headers': TEMPLATE,
    'dist/index.html': '<script>a()</script><style>p{}</style>',
    'dist/install/index.html': '<script>a()</script><script>b()</script>',
  });
  assert.deepEqual(write(root), { problems: [], passed: 'dist/_headers lists 2 script and 1 style hashes (2 HTML files).' });
  const written = readFileSync(join(root, 'dist/_headers'), 'utf8');
  assert.ok(written.includes(`script-src 'self' ${[sha('a()'), sha('b()')].sort().join(' ')};`), written);
  assert.ok(written.includes(`style-src 'self' ${sha('p{}')}\n`), written);
  assert.deepEqual(write(root).problems, ['dist/_headers has no __SCRIPT_HASHES__', 'dist/_headers has no __STYLE_HASHES__']);
});

test('write needs the build, and main returns 1 without it', (t) => {
  t.mock.method(console, 'error', () => {});
  assert.deepEqual(write(folder(t, {})).problems, ['dist/_headers not found: run DOCS_LAUNCH=1 pnpm build first']);
  assert.equal(main(folder(t, {})), 1);
});
