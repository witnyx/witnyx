import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { check, colourBlocks, contrast, luminance, main, ratio } from './check-contrast.mjs';

function folder(t, tree) {
  const root = mkdtempSync(join(tmpdir(), 'rl-docs-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [path, text] of Object.entries(tree)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const BRAND = `/*
  A comment that mentions :root { --sl-color-white: #000000; } and #1AA6C8.
*/
@font-face { font-family: 'Inter'; src: url('/fonts/Inter-Regular.woff2') format('woff2'); }

@layer starlight, witnyx;

@layer witnyx {
  :root {
    --sl-font: 'Inter';
    --sl-color-white: #F5F7F8;
    --sl-color-gray-3: #9AAABA;
    --sl-color-black: #0B1B2B;
  }

  :root[data-theme='light'] {
    --sl-color-white: #0B1B2B;
    --sl-color-gray-3: #4A5A6A;
    --sl-color-black: #F5F7F8;
  }
}
`;

const PAIRS = [
  { name: 'Headings', theme: 'dark', fg: '--sl-color-white', bg: '--sl-color-black', min: 4.5 },
  { name: 'Muted text', theme: 'dark', fg: '--sl-color-gray-3', bg: '--sl-color-black', min: 4.5 },
  { name: 'Headings', theme: 'light', fg: '--sl-color-white', bg: '--sl-color-black', min: 4.5 },
  { name: 'Muted text', theme: 'light', fg: '--sl-color-gray-3', bg: '--sl-color-black', min: 4.5 },
];

function site(t, css = BRAND, pairs = PAIRS) {
  return folder(t, {
    'src/styles/brand.css': css,
    'src/styles/contrast-pairs.json': typeof pairs === 'string' ? pairs : JSON.stringify(pairs),
  });
}

test('luminance and contrast follow WCAG 2.2', () => {
  assert.equal(luminance('#000000'), 0);
  assert.equal(luminance('#FFFFFF'), 1);
  assert.equal(contrast('#000000', '#FFFFFF'), 21);
  assert.equal(contrast('#FFFFFF', '#000000'), 21);
  assert.equal(contrast('#0a6f8a', '#0A6F8A'), 1);
  assert.equal(ratio(contrast('#767676', '#FFFFFF')), '4.54');
  assert.equal(ratio(contrast('#777777', '#FFFFFF')), '4.47');
});

test('ratio truncates, so a ratio just below a minimum never prints as the minimum', () => {
  assert.equal(ratio(4.4999), '4.49');
  assert.equal(ratio(21), '21.00');
});

test('colourBlocks reads the two blocks inside the layer, without comments', () => {
  const { blocks, problems } = colourBlocks(BRAND);
  assert.deepEqual(problems, []);
  assert.deepEqual(Object.fromEntries(blocks.dark), {
    '--sl-color-white': '#F5F7F8',
    '--sl-color-gray-3': '#9AAABA',
    '--sl-color-black': '#0B1B2B',
  });
  assert.equal(blocks.light.get('--sl-color-black'), '#F5F7F8');
});

test('colourBlocks accepts double quotes in the light selector', () => {
  const { blocks, problems } = colourBlocks(BRAND.replace(`[data-theme='light']`, '[data-theme="light"]'));
  assert.deepEqual(problems, []);
  assert.equal(blocks.light.size, 3);
});

test('colourBlocks needs both blocks inside one witnyx layer', () => {
  const outside = BRAND.replace('@layer witnyx {', '').replace(/\}\n$/, '');
  assert.deepEqual(colourBlocks(outside).problems, [
    'src/styles/brand.css must have exactly one @layer witnyx { ... } block; found 0',
  ]);
  const noLight = BRAND.replace(`:root[data-theme='light']`, `:root[data-theme='dim']`);
  assert.deepEqual(colourBlocks(noLight).problems, [
    "src/styles/brand.css must have exactly one :root[data-theme='light'] { ... } block inside @layer witnyx; found 0",
    'src/styles/brand.css sets --sl-color-white outside the two colour blocks',
    'src/styles/brand.css sets --sl-color-gray-3 outside the two colour blocks',
    'src/styles/brand.css sets --sl-color-black outside the two colour blocks',
  ]);
});

test('colourBlocks refuses a colour variable outside the two blocks', () => {
  const css = `${BRAND}\n.sl-markdown-content { --sl-color-accent: #FF0000; color: var(--sl-color-white); }\n`;
  assert.deepEqual(colourBlocks(css).problems, [
    'src/styles/brand.css sets --sl-color-accent outside the two colour blocks',
  ]);
});

test('colourBlocks refuses a variable that only one block sets', () => {
  const css = BRAND.replace('    --sl-color-gray-3: #4A5A6A;\n', '');
  assert.deepEqual(colourBlocks(css).problems, ['--sl-color-gray-3 is set in the dark block but not in the light block']);
});

test('check passes when every pair reaches its minimum and names the lowest', (t) => {
  assert.deepEqual(check(site(t)), {
    problems: [],
    passed: 'All 4 colour pairs reach their minimum contrast. The lowest is 6.59: "Muted text" (light).',
  });
});

test('check reports a pair below its minimum', (t) => {
  const css = BRAND.replace('--sl-color-gray-3: #4A5A6A;', '--sl-color-gray-3: #A0A8B0;');
  assert.deepEqual(check(site(t, css)).problems, [
    '"Muted text" (light): 2.24 is below 4.5 (--sl-color-gray-3 #A0A8B0 on --sl-color-black #F5F7F8)',
  ]);
});

test('check reports a variable missing from its theme block, and a value that is not #RRGGBB', (t) => {
  const pairs = [
    ...PAIRS,
    { name: 'Links', theme: 'dark', fg: '--sl-color-text-accent', bg: '--sl-color-black', min: 4.5 },
  ];
  const css = BRAND.replace('--sl-color-gray-3: #9AAABA;', '--sl-color-gray-3: var(--sl-color-white);');
  assert.deepEqual(check(site(t, css, pairs)).problems, [
    '"Muted text" (dark): --sl-color-gray-3 is "var(--sl-color-white)" in the dark block, not a #RRGGBB colour',
    '"Links" (dark): --sl-color-text-accent is missing from the dark block',
  ]);
});

test('check refuses a malformed pair list', (t) => {
  assert.deepEqual(check(site(t, BRAND, [])).problems, [
    'src/styles/contrast-pairs.json must be a non-empty array of pairs',
  ]);
  assert.deepEqual(check(site(t, BRAND, '{ not json')).problems.length, 1);
  const bad = [PAIRS[0], { name: 'Headings', theme: 'sepia', fg: 'white', bg: '--sl-color-black', min: '4.5' }];
  assert.deepEqual(check(site(t, BRAND, bad)).problems, [
    'src/styles/contrast-pairs.json entry 2 needs a name, a theme ("dark" or "light"), fg and bg (--sl-color-* names) and a min between 1 and 21',
  ]);
});

test('main returns 0 when every pair passes and 1 when one fails', (t) => {
  const out = t.mock.method(console, 'log', () => {});
  const err = t.mock.method(console, 'error', () => {});
  assert.equal(main(site(t)), 0);
  assert.equal(out.mock.callCount(), 1);
  const css = BRAND.replace('--sl-color-gray-3: #9AAABA;', '--sl-color-gray-3: #22374D;');
  assert.equal(main(site(t, css)), 1);
  assert.deepEqual(
    err.mock.calls.map((call) => call.arguments[0]),
    [
      '"Muted text" (dark): 1.42 is below 4.5 (--sl-color-gray-3 #22374D on --sl-color-black #0B1B2B)',
      'check-contrast: 1 problem',
    ],
  );
});
