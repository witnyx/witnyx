import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { check, ids, main, pageFiles, readList } from './check-permanent-urls.mjs';

function folder(t, tree) {
  const root = mkdtempSync(join(tmpdir(), 'rl-docs-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [path, text] of Object.entries(tree)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const ERRORS_PAGE = '<h1 id="_top">Errors</h1><h2 id="wx-config">WX-CONFIG</h2><h2 id="wx-internal">WX-INTERNAL</h2>';

const SITE = {
  'permanent-urls.txt': [
    'https://docs.witnyx.dev/findings/eol',
    'https://docs.witnyx.dev/config',
    'https://docs.witnyx.dev/reference/errors#wx-config',
    'https://docs.witnyx.dev/reference/errors#wx-internal',
    '',
  ].join('\n'),
  'dist/findings/eol/index.html': '<h1>End of life</h1>',
  'dist/config.html': '<h1>Configuration</h1>',
  'dist/reference/errors/index.html': ERRORS_PAGE,
};

test('readList returns each URL with its line number', () => {
  const { urls, problems } = readList('https://docs.witnyx.dev/config\nhttps://docs.witnyx.dev/a#b\n');
  assert.deepEqual(urls, [
    { line: 1, url: 'https://docs.witnyx.dev/config' },
    { line: 2, url: 'https://docs.witnyx.dev/a#b' },
  ]);
  assert.deepEqual(problems, []);
});

test('readList refuses a line that does not start with the docs host, and an empty list', () => {
  const { urls, problems } = readList(
    'https://docs.witnyx.dev/config\n\nhttp://docs.witnyx.dev/x\nhttps://witnyx.com/docs/y\n',
  );
  assert.equal(urls.length, 1);
  assert.deepEqual(problems, [
    'permanent-urls.txt line 2 does not start with https://docs.witnyx.dev/: ""',
    'permanent-urls.txt line 3 does not start with https://docs.witnyx.dev/: "http://docs.witnyx.dev/x"',
    'permanent-urls.txt line 4 does not start with https://docs.witnyx.dev/: "https://witnyx.com/docs/y"',
  ]);
  assert.deepEqual(readList('').problems, ['permanent-urls.txt lists no URL']);
});

test('pageFiles maps a URL path to the two files that can serve it', () => {
  assert.deepEqual(pageFiles('/findings/eol'), ['dist/findings/eol/index.html', 'dist/findings/eol.html']);
  assert.deepEqual(pageFiles('/reference/errors/'), ['dist/reference/errors/index.html', 'dist/reference/errors.html']);
  assert.deepEqual(pageFiles('/'), ['dist/index.html']);
});

test('ids collects element ids, not ids in comments, scripts or other attributes', () => {
  const html = '<h2 id="wx-config">x</h2><!-- <h2 id="rl-old"> --><script>"<b id=rl-js>"</script><a data-id="rl-data" href="#rl-link">';
  assert.deepEqual([...ids(html)], ['wx-config']);
});

test('check passes when every page and anchor is in dist', (t) => {
  const root = folder(t, SITE);
  assert.deepEqual(check(root), { problems: [], passed: 'All 4 permanent URLs are in dist/.' });
});

test('check reports every missing page and every missing anchor', (t) => {
  const root = folder(t, {
    ...SITE,
    'permanent-urls.txt': `${SITE['permanent-urls.txt']}https://docs.witnyx.dev/findings/exploited\nhttps://docs.witnyx.dev/reference/errors#wx-timeout\nhttps://docs.witnyx.dev/config#all-fields\n`,
  });
  assert.deepEqual(check(root).problems, [
    'https://docs.witnyx.dev/findings/exploited: no page; looked for dist/findings/exploited/index.html and dist/findings/exploited.html',
    'https://docs.witnyx.dev/reference/errors#wx-timeout: dist/reference/errors/index.html has no element with id "wx-timeout"',
    'https://docs.witnyx.dev/config#all-fields: dist/config.html has no element with id "all-fields"',
  ]);
});

test('check reports a line that is not a docs URL together with the missing pages', (t) => {
  const root = folder(t, { ...SITE, 'permanent-urls.txt': 'https://example.com/config\nhttps://docs.witnyx.dev/eol\n' });
  assert.deepEqual(check(root).problems, [
    'permanent-urls.txt line 1 does not start with https://docs.witnyx.dev/: "https://example.com/config"',
    'https://docs.witnyx.dev/eol: no page; looked for dist/eol/index.html and dist/eol.html',
  ]);
});

test('check needs the list and the build', (t) => {
  const empty = folder(t, {});
  assert.deepEqual(check(empty).problems, ['permanent-urls.txt not found']);
  const unbuilt = folder(t, { 'permanent-urls.txt': SITE['permanent-urls.txt'] });
  assert.deepEqual(check(unbuilt).problems, ['dist/ not found: run pnpm build first']);
});

test('main returns 0 for a complete build and 1 for a missing anchor', (t) => {
  const out = t.mock.method(console, 'log', () => {});
  const err = t.mock.method(console, 'error', () => {});
  assert.equal(main(folder(t, SITE)), 0);
  assert.deepEqual(out.mock.calls[0].arguments, ['All 4 permanent URLs are in dist/.']);
  assert.equal(main(folder(t, { ...SITE, 'dist/reference/errors/index.html': '<h2 id="wx-config">WX-CONFIG</h2>' })), 1);
  assert.deepEqual(
    err.mock.calls.map((call) => call.arguments[0]),
    [
      'https://docs.witnyx.dev/reference/errors#wx-internal: dist/reference/errors/index.html has no element with id "wx-internal"',
      'check-permanent-urls: 1 problem',
    ],
  );
});
