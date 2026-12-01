import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { SITE, SITE_DIR, decodeEntities, files, isMain, report, stripCssComments, tags } from './shared.mjs';

function folder(t, tree) {
  const root = mkdtempSync(join(tmpdir(), 'rl-docs-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [path, text] of Object.entries(tree)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

test('SITE is the docs host and SITE_DIR is docs/site', () => {
  assert.equal(SITE, 'https://docs.witnyx.dev');
  assert.match(SITE_DIR, /docs[/\\]site[/\\]?$/);
});

test('files lists the files with the given endings under a folder, sorted, with / separators', (t) => {
  const root = folder(t, {
    'index.html': '',
    'b/index.html': '',
    'a/deep/page.html': '',
    '_astro/common.css': '',
    '_astro/page.js': '',
    'robots.txt': '',
  });
  mkdirSync(join(root, 'folder.html'));
  assert.deepEqual(files(root, ['.html']), ['a/deep/page.html', 'b/index.html', 'index.html']);
  assert.deepEqual(files(root, ['.html', '.css']), ['_astro/common.css', 'a/deep/page.html', 'b/index.html', 'index.html']);
});

test('tags reads names and attributes in every quoting style', () => {
  const [tag] = tags(`<IMG Src="a.png" alt='a > b' width=10 hidden data-x="1" data-x="2" title="x &amp; y"/>`);
  assert.equal(tag.name, 'img');
  assert.deepEqual(Object.fromEntries(tag.attributes), {
    src: 'a.png',
    alt: 'a > b',
    width: '10',
    hidden: '',
    'data-x': '1',
    title: 'x & y',
  });
});

test('tags skips comments and does not read tags inside script and style elements', () => {
  const found = tags(
    '<!-- <img src="https://a.example/x.png"> --><script>let s = "<img src=x>";</script><style>a { color: red }</style><p id="here">Text</p>',
  );
  assert.deepEqual(
    found.map((tag) => tag.name),
    ['script', 'style', 'p'],
  );
  assert.equal(found[0].text, 'let s = "<img src=x>";');
  assert.equal(found[1].text, 'a { color: red }');
});

test('tags gives the text that follows a tag, up to the next tag', () => {
  const [p, code] = tags('<p class="rl-at-launch" data-at-launch>Available at launch: Homebrew</p><code>x</code>');
  assert.equal(p.text, 'Available at launch: Homebrew');
  assert.equal(code.text, 'x');
});

test('decodeEntities decodes named and numeric character references and keeps unknown ones', () => {
  assert.equal(decodeEntities('a&amp;b &lt;&gt; &quot;&apos;'), `a&b <> "'`);
  assert.equal(decodeEntities('https&colon;&#47;&#x2F;cdn&period;example&sol;a'), 'https://cdn.example/a');
  assert.equal(decodeEntities('&unknown; &#0; &#x110000;'), '&unknown; &#0; &#x110000;');
});

test('stripCssComments removes comments but not text in strings', () => {
  assert.equal(stripCssComments('a /* :root { } */ { b: url("x/*y*/z") }'), 'a   { b: url("x/*y*/z") }');
  assert.equal(stripCssComments("p { content: '/*' } /* end"), "p { content: '/*' }  ");
});

test('report prints the passed line and returns 0 when there is no problem', (t) => {
  const out = t.mock.method(console, 'log', () => {});
  const err = t.mock.method(console, 'error', () => {});
  assert.equal(report('check-x', { problems: [], passed: 'All good.' }), 0);
  assert.deepEqual(out.mock.calls.map((call) => call.arguments), [['All good.']]);
  assert.equal(err.mock.callCount(), 0);
});

test('report prints every problem and a count, and returns 1', (t) => {
  const out = t.mock.method(console, 'log', () => {});
  const err = t.mock.method(console, 'error', () => {});
  assert.equal(report('check-x', { problems: ['one', 'two'], passed: 'All good.' }), 1);
  assert.deepEqual(err.mock.calls.map((call) => call.arguments), [['one'], ['two'], ['check-x: 2 problems']]);
  assert.equal(out.mock.callCount(), 0);
  report('check-x', { problems: ['one'] });
  assert.deepEqual(err.mock.calls.at(-1).arguments, ['check-x: 1 problem']);
});

test('isMain is true for the script node was started with, also through a symbolic link, and false otherwise', (t) => {
  const root = folder(t, { 'a.mjs': '', 'b.mjs': '' });
  const a = join(root, 'a.mjs');
  const link = join(root, 'link.mjs');
  symlinkSync(a, link);
  assert.equal(isMain(pathToFileURL(a).href, ['node', a]), true);
  assert.equal(isMain(pathToFileURL(a).href, ['node', link]), true);
  assert.equal(isMain(pathToFileURL(a).href, ['node', join(root, 'b.mjs')]), false);
  assert.equal(isMain(pathToFileURL(a).href, ['node']), false);
  assert.equal(isMain(pathToFileURL(a).href, ['node', join(root, 'missing.mjs')]), false);
});

test('a check script runs when started and stays quiet when imported', () => {
  const script = fileURLToPath(new URL('./check-contrast.mjs', import.meta.url));
  const started = spawnSync(process.execPath, [script], { encoding: 'utf8' });
  assert.equal(started.status, 0);
  assert.match(started.stdout, /colour pairs reach their minimum contrast/);
  const code = `await import(${JSON.stringify(pathToFileURL(script).href)})`;
  const imported = spawnSync(process.execPath, ['--input-type=module', '-e', code], { encoding: 'utf8' });
  assert.equal(imported.status, 0);
  assert.equal(imported.stdout, '');
});
