import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { main, problemsOf } from './fetch-permanent-urls.mjs';
import { SITE } from './shared.mjs';

/** A loopback server: path -> [status, body or Location]. */
async function server(t, routes) {
  const srv = createServer((req, res) => {
    const [status, value] = routes[req.url] ?? [404, ''];
    if (status === 301 || status === 302 || status === 308) res.writeHead(status, { Location: value }).end();
    else res.writeHead(status, { 'Content-Type': 'text/html' }).end(value);
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => srv.close());
  return `http://127.0.0.1:${srv.address().port}`;
}

test('problemsOf accepts 200, and one permanent redirect to the trailing-slash form', async (t) => {
  const base = await server(t, {
    '/config': [200, '<h1>Config</h1>'],
    '/findings/eol': [308, '/findings/eol/'],
    '/findings/eol/': [200, '<h1>End of life</h1>'],
    '/reference/errors': [301, '/reference/errors/'],
    '/reference/errors/': [200, '<h2 id="wx-config">WX-CONFIG</h2>'],
  });
  for (const path of ['/config', '/findings/eol', '/reference/errors#wx-config']) {
    assert.deepEqual(await problemsOf(SITE + path, base), [], path);
  }
});

test('problemsOf reports a missing page, a temporary or wrong redirect, and a missing anchor', async (t) => {
  const base = await server(t, {
    '/a': [302, '/a/'],
    '/b': [301, '/elsewhere/'],
    '/c': [200, '<h2 id="other">x</h2>'],
  });
  assert.deepEqual(await problemsOf(`${SITE}/gone`, base), [`${SITE}/gone: ${base}/gone answered 404`]);
  assert.deepEqual(await problemsOf(`${SITE}/a`, base), [`${SITE}/a: ${base}/a answered 302`]);
  assert.deepEqual(await problemsOf(`${SITE}/b`, base), [`${SITE}/b: 301 to ${base}/elsewhere/, not to ${base}/b/`]);
  assert.deepEqual(await problemsOf(`${SITE}/c#wx-config`, base), [`${SITE}/c#wx-config: ${base}/c has no element with id "wx-config"`]);
});

test('main fetches every line from --base and returns 1 on a problem', async (t) => {
  t.mock.method(console, 'log', () => {});
  t.mock.method(console, 'error', () => {});
  const root = mkdtempSync(join(tmpdir(), 'wx-docs-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(join(root, 'permanent-urls.txt'), `${SITE}/config\n${SITE}/gone\n`);
  const base = await server(t, { '/config': [200, 'ok'] });
  assert.equal(await main(['--base', base], root), 1);
  writeFileSync(join(root, 'permanent-urls.txt'), `${SITE}/config\n`);
  assert.equal(await main(['--base', `${base}/`], root), 0);
});
