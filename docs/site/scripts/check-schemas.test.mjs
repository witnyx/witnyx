import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { check } from './check-schemas.mjs';
import { SCHEMA_KINDS } from './shared.mjs';

function folder(t, tree) {
  const root = mkdtempSync(join(tmpdir(), 'wx-docs-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [path, text] of Object.entries(tree)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const schema = (kind) => `{\n  "$id" : "https://witnyx.dev/schemas/${kind}/v1.json"\n}\n`;

function site(overrides = {}) {
  const tree = {};
  for (const kind of SCHEMA_KINDS) {
    tree[`src/generated/schemas/${kind}-v1.json`] = schema(kind);
    tree[`dist/schemas/${kind}/v1.json`] = schema(kind);
  }
  return { ...tree, ...overrides };
}

test('check passes when every schema is served unchanged with its $id', (t) => {
  assert.deepEqual(check(folder(t, site())), { problems: [], passed: 'All 8 schemas are in dist/schemas/ with their $id.' });
});

test('check reports a missing, changed, unparsable or misnamed schema', (t) => {
  const root = folder(t, site({
    'dist/schemas/error/v1.json': '{"$id":"https://witnyx.dev/schemas/error/v1.json"}',
    'dist/schemas/config/v1.json': 'not json',
    'src/generated/schemas/config-v1.json': 'not json',
    'dist/schemas/init/v1.json': schema('help'),
    'src/generated/schemas/init-v1.json': schema('help'),
  }));
  rmSync(join(root, 'dist/schemas/upload/v1.json'));
  assert.deepEqual(check(root).problems, [
    'dist/schemas/error/v1.json differs from src/generated/schemas/error-v1.json',
    'dist/schemas/config/v1.json is not JSON',
    'dist/schemas/init/v1.json has $id https://witnyx.dev/schemas/help/v1.json',
    'dist/schemas/upload/v1.json not found',
  ]);
});
