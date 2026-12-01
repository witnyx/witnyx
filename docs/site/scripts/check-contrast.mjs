// Checks the colour pairs of src/styles/contrast-pairs.json against src/styles/brand.css (spec sections 8 and 12):
// each pair's contrast ratio, computed as WCAG 2.2 defines it, must reach the pair's `min`. The colours are the
// two blocks inside `@layer witnyx { ... }`: `:root { ... }` (the dark theme) and
// `:root[data-theme='light'] { ... }`. Both set the same --sl-color-* variables as #RRGGBB values, and no other
// rule sets one, so every colour the site adds is in a block this check reads.
//
// Run it with `node scripts/check-contrast.mjs` (part of `pnpm check`). It reads the sources, not the build.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SITE_DIR, isMain, report, stripCssComments } from './shared.mjs';

export const BRAND = 'src/styles/brand.css';
export const PAIRS = 'src/styles/contrast-pairs.json';

/** The relative luminance of a #RRGGBB colour (WCAG 2.2). */
export function luminance(hex) {
  const [red, green, blue] = [1, 3, 5].map((at) => {
    const channel = parseInt(hex.slice(at, at + 2), 16) / 255;
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

/** The contrast ratio of two #RRGGBB colours, from 1 to 21; the order does not matter. */
export function contrast(first, second) {
  const [lighter, darker] = [luminance(first), luminance(second)].sort((a, b) => b - a);
  return (lighter + 0.05) / (darker + 0.05);
}

/** A ratio with two decimals, cut rather than rounded: 4.499 prints as 4.49, never as 4.50. */
export function ratio(value) {
  return (Math.floor(value * 100) / 100).toFixed(2);
}

const LAYER = /@layer\s+witnyx\s*\{/g;
const BLOCKS = {
  dark: { selector: ':root', pattern: /:root\s*\{([^{}]*)\}/g },
  light: { selector: ":root[data-theme='light']", pattern: /:root\[data-theme=(?:'light'|"light")\]\s*\{([^{}]*)\}/g },
};
const COLOUR_VARIABLE = /(--sl-color-[\w-]+)\s*:\s*([^;]*)/g;
const HEX = /^#[0-9a-fA-F]{6}$/;

/** The index of the brace that closes the block opened just before `start`, skipping braces in strings. */
function closingBrace(text, start) {
  let depth = 1;
  for (const match of text.slice(start).matchAll(/"(?:[^"\\]|\\[\s\S])*"|'(?:[^'\\]|\\[\s\S])*'|[{}]/g)) {
    if (match[0] === '{') depth += 1;
    if (match[0] === '}') depth -= 1;
    if (depth === 0) return start + match.index;
  }
  return text.length;
}

/**
 * The two colour blocks of brand.css as `{ blocks: { dark, light }, problems }`, each block a Map from variable
 * to value. Problems: a block missing or doubled, a colour variable set outside the blocks, or set in one only.
 */
export function colourBlocks(css) {
  const text = stripCssComments(css);
  const layers = [...text.matchAll(LAYER)];
  if (layers.length !== 1) {
    return { blocks: {}, problems: [`${BRAND} must have exactly one @layer witnyx { ... } block; found ${layers.length}`] };
  }
  const start = layers[0].index + layers[0][0].length;
  const layer = text.slice(start, closingBrace(text, start));
  const blocks = {};
  const problems = [];
  let outside = text;
  for (const [theme, { selector, pattern }] of Object.entries(BLOCKS)) {
    const found = [...layer.matchAll(pattern)];
    if (found.length !== 1) {
      problems.push(`${BRAND} must have exactly one ${selector} { ... } block inside @layer witnyx; found ${found.length}`);
      continue;
    }
    blocks[theme] = new Map([...found[0][1].matchAll(COLOUR_VARIABLE)].map(([, name, value]) => [name, value.trim()]));
    outside = outside.replace(found[0][0], '');
  }
  for (const [, name] of outside.matchAll(COLOUR_VARIABLE)) {
    problems.push(`${BRAND} sets ${name} outside the two colour blocks`);
  }
  if (blocks.dark && blocks.light) {
    for (const [one, other] of [['dark', 'light'], ['light', 'dark']]) {
      for (const name of blocks[one].keys()) {
        if (!blocks[other].has(name)) problems.push(`${name} is set in the ${one} block but not in the ${other} block`);
      }
    }
  }
  return { blocks, problems };
}

function isPair(pair) {
  const colour = (name) => typeof name === 'string' && name.startsWith('--sl-color-');
  return (
    typeof pair === 'object' && pair !== null && typeof pair.name === 'string' && pair.name !== '' &&
    (pair.theme === 'dark' || pair.theme === 'light') && colour(pair.fg) && colour(pair.bg) &&
    typeof pair.min === 'number' && pair.min >= 1 && pair.min <= 21
  );
}

/** Checks every pair of the site in `root` against its brand.css. */
export function check(root) {
  for (const file of [BRAND, PAIRS]) if (!existsSync(join(root, file))) return { problems: [`${file} not found`] };
  const { blocks, problems } = colourBlocks(readFileSync(join(root, BRAND), 'utf8'));
  let pairs;
  try {
    pairs = JSON.parse(readFileSync(join(root, PAIRS), 'utf8'));
  } catch (error) {
    return { problems: [...problems, `${PAIRS} is not valid JSON: ${error.message}`] };
  }
  if (!Array.isArray(pairs) || pairs.length === 0) {
    return { problems: [...problems, `${PAIRS} must be a non-empty array of pairs`] };
  }
  let lowest;
  pairs.forEach((pair, index) => {
    if (!isPair(pair)) {
      problems.push(`${PAIRS} entry ${index + 1} needs a name, a theme ("dark" or "light"), fg and bg (--sl-color-* names) and a min between 1 and 21`);
      return;
    }
    const block = blocks[pair.theme];
    if (block === undefined) return;
    const label = `"${pair.name}" (${pair.theme})`;
    let usable = true;
    for (const name of [pair.fg, pair.bg]) {
      if (!block.has(name)) {
        problems.push(`${label}: ${name} is missing from the ${pair.theme} block`);
        usable = false;
      } else if (!HEX.test(block.get(name))) {
        problems.push(`${label}: ${name} is "${block.get(name)}" in the ${pair.theme} block, not a #RRGGBB colour`);
        usable = false;
      }
    }
    if (!usable) return;
    const [fg, bg] = [block.get(pair.fg), block.get(pair.bg)];
    const value = contrast(fg, bg);
    if (value < pair.min) {
      problems.push(`${label}: ${ratio(value)} is below ${pair.min} (${pair.fg} ${fg} on ${pair.bg} ${bg})`);
    }
    if (lowest === undefined || value < lowest.value) lowest = { value, label };
  });
  return {
    problems,
    passed: `All ${pairs.length} colour pairs reach their minimum contrast. The lowest is ${ratio(lowest?.value ?? 21)}: ${lowest?.label}.`,
  };
}

/** Checks the site in `root` (docs/site by default), prints the result and returns the exit code. */
export function main(root = SITE_DIR) {
  return report('check-contrast', check(root));
}

if (isMain(import.meta.url)) process.exitCode = main();
