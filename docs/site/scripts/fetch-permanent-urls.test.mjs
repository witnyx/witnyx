import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createServer as listen } from 'node:net';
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

test('problemsOf reports a redirect chain, and a redirect to another host', async (t) => {
  const base = await server(t, {
    '/a': [301, '/a/'],
    '/a/': [301, '/a/b/'],
    '/b': [308, 'https://example.com/b/'],
  });
  assert.deepEqual(await problemsOf(`${SITE}/a`, base), [`${SITE}/a: ${base}/a/ answered 301`]);
  assert.deepEqual(await problemsOf(`${SITE}/b`, base), [`${SITE}/b: 308 to https://example.com/b/, not to ${base}/b/`]);
});

test('problemsOf turns a refused connection and a server that never answers into a problem', async (t) => {
  const closed = await new Promise((resolve) => {
    const probe = createServer().listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(`http://127.0.0.1:${port}`));
    });
  });
  const [refused] = await problemsOf(`${SITE}/config`, closed);
  assert.match(refused, new RegExp(`^${SITE}/config: fetch failed`));
  const silent = listen((socket) => socket.on('error', () => {}));
  await new Promise((resolve) => silent.listen(0, '127.0.0.1', resolve));
  t.after(() => silent.close());
  const [timeout] = await problemsOf(`${SITE}/config`, `http://127.0.0.1:${silent.address().port}`, fetch, 100);
  assert.match(timeout, new RegExp(`^${SITE}/config: .*timeout`, 'i'));
});

test('main goes on after a failed fetch, skips comments and blank lines, and refuses a wrong call', async (t) => {
  const log = t.mock.method(console, 'log', () => {});
  const err = t.mock.method(console, 'error', () => {});
  const root = mkdtempSync(join(tmpdir(), 'wx-docs-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(join(root, 'permanent-urls.txt'), `# the list\n\n${SITE}/config\n`);
  const base = await server(t, { '/config': [200, 'ok'] });
  assert.equal(await main(['--base', base], root), 0);
  assert.match(log.mock.calls[0].arguments[0], /^All 1 permanent URLs/);
  writeFileSync(join(root, 'permanent-urls.txt'), `${SITE}/a\n${SITE}/config\n`);
  assert.equal(await main(['--base', 'http://127.0.0.1:1'], root, fetch, 100), 1);
  assert.equal(err.mock.calls.filter((c) => /^https:.*: /.test(c.arguments[0])).length, 2);
  for (const argv of [['--base'], ['--base', ''], ['--nope'], ['--base', base, 'x']]) {
    assert.equal(await main(argv, root), 2, argv.join(' '));
  }
});
