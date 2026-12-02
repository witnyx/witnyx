import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { check, main, redirectedPaths, redirects } from './check-frozen-urls.mjs';
import { SITE } from './shared.mjs';

function folder(t, tree) {
  const root = mkdtempSync(join(tmpdir(), 'wx-docs-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [path, text] of Object.entries(tree)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const BEFORE = [`${SITE}/findings/exploited`, `${SITE}/config`, `${SITE}/reference/errors#wx-config`, ''].join('\n');

test('redirectedPaths keeps only permanent rules, without the trailing slash', () => {
  assert.deepEqual([...redirectedPaths('# moved\n/config /configuration 301\n/old/ /new 308\n/tmp /x 302\n/plain /y\n')], [
    '/config',
    '/old',
  ]);
});

test('check passes when nothing was removed, or a removed page has a permanent redirect', (t) => {
  assert.deepEqual(check(folder(t, { 'permanent-urls.txt': BEFORE }), BEFORE).problems, []);
  const moved = folder(t, {
    'permanent-urls.txt': [`${SITE}/findings/exploited`, `${SITE}/reference/errors#wx-config`, `${SITE}/configuration`].join('\n'),
    'public/_redirects': '/config /configuration 301\n',
  });
  assert.deepEqual(check(moved, BEFORE), { problems: [], passed: 'No permanent URL was removed without a redirect (3 URLs).' });
});

test('check fails for a page removed without a redirect and for any removed anchor', (t) => {
  const root = folder(t, { 'permanent-urls.txt': `${SITE}/findings/exploited\n`, 'public/_redirects': '/config /configuration 302\n' });
  assert.deepEqual(check(root, BEFORE).problems, [
    `${SITE}/config was removed without a 301 or 308 rule for /config in public/_redirects`,
    `${SITE}/reference/errors#wx-config was removed: an anchor cannot be redirected, so its line stays`,
  ]);
});

test('redirects maps each permanent rule to its destination', () => {
  assert.deepEqual([...redirects('/a /b 301\n/c/ /d 308\n/e /f 302\n')], [['/a', '/b'], ['/c', '/d']]);
});

test('check does not accept a self-loop or a destination that is not in the list', (t) => {
  const list = [`${SITE}/findings/exploited`, `${SITE}/configuration`].join('\n');
  const loop = folder(t, { 'permanent-urls.txt': list, 'public/_redirects': '/config /config/ 301\n' });
  assert.deepEqual(check(loop, BEFORE).problems, [
    `${SITE}/config was removed, but its rule for /config sends it to itself`,
    `${SITE}/reference/errors#wx-config was removed: an anchor cannot be redirected, so its line stays`,
  ]);
  for (const to of ['/nowhere', 'https://example.com/configuration', '//example.com/configuration']) {
    const root = folder(t, { 'permanent-urls.txt': list, 'public/_redirects': `/config ${to} 308\n` });
    assert.deepEqual(check(root, BEFORE).problems, [
      `${SITE}/config was removed, but its rule sends /config to ${to}, which is not a relative path of a page in permanent-urls.txt`,
      `${SITE}/reference/errors#wx-config was removed: an anchor cannot be redirected, so its line stays`,
    ], to);
  }
});

test('main needs the old file', (t) => {
  t.mock.method(console, 'error', () => {});
  assert.equal(main([]), 2);
});
