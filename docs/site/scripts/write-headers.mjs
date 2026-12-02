// Writes the Content Security Policy of a launch build (spec section 6.1, plan M4b). Starlight writes inline
// <script> and <style> elements on every page, so the policy lists the SHA-256 hash of each one instead of
// 'unsafe-inline'. This script reads every page in dist/, hashes each inline script (a <script> without src) and
// each <style> element, and replaces __SCRIPT_HASHES__ and __STYLE_HASHES__ in dist/_headers, which the build copied
// from public/_headers. It fails when a placeholder is missing, when no inline script is found, or when a header
// line grows past the 2,000 characters (name and value) Cloudflare Pages accepts.
//
// `pnpm build:launch` runs it after `DOCS_LAUNCH=1 astro build`.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { SITE_DIR, files, isMain, report } from './shared.mjs';

/** The longest header line, name and value, Cloudflare Pages accepts in _headers. */
export const MAX_HEADER_LENGTH = 2000;

export const SCRIPT_PLACEHOLDER = '__SCRIPT_HASHES__';
export const STYLE_PLACEHOLDER = '__STYLE_HASHES__';

const INLINE = /<(script|style)\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/\1\s*>/gi;

function source(content) {
  return `'sha256-${createHash('sha256').update(content, 'utf8').digest('base64')}'`;
}

/** The CSP sources (`'sha256-…'`) of a page's inline scripts and style elements, added to the two sets. */
export function collect(html, scripts = new Set(), styles = new Set()) {
  for (const [, name, attributes, content] of html.matchAll(INLINE)) {
    const script = name.toLowerCase() === 'script';
    if (script && /\ssrc\s*=/i.test(` ${attributes}`)) continue;
    (script ? scripts : styles).add(source(content));
  }
  return { scripts, styles };
}

/** The _headers text with both placeholders replaced, and what is wrong with it. */
export function render(template, { scripts, styles }) {
  const problems = [];
  for (const placeholder of [SCRIPT_PLACEHOLDER, STYLE_PLACEHOLDER]) {
    const count = template.split(placeholder).length - 1;
    if (count !== 1) problems.push(`dist/_headers has ${count === 0 ? 'no' : count} ${placeholder}`);
  }
  if (scripts.size === 0) problems.push('no inline script in dist/: build the site first');
  const text = template
    .replaceAll(SCRIPT_PLACEHOLDER, [...scripts].sort().join(' '))
    .replaceAll(STYLE_PLACEHOLDER, [...styles].sort().join(' '));
  text.split('\n').forEach((line, index) => {
    const header = /^\s+(?:!\s*)?[A-Za-z-]+:\s*(.*)$/.exec(line);
    if (header && line.trim().length > MAX_HEADER_LENGTH) {
      problems.push(`dist/_headers line ${index + 1} is ${line.trim().length} characters long; Pages takes ${MAX_HEADER_LENGTH}`);
    }
  });
  return { text, problems };
}

/** Writes dist/_headers of the site in `root`. */
export function write(root) {
  const dist = join(root, 'dist');
  const target = join(dist, '_headers');
  if (!existsSync(target)) return { problems: ['dist/_headers not found: run DOCS_LAUNCH=1 pnpm build first'] };
  const pages = files(dist, ['.html']);
  const hashes = { scripts: new Set(), styles: new Set() };
  for (const page of pages) collect(readFileSync(join(dist, page), 'utf8'), hashes.scripts, hashes.styles);
  const { text, problems } = render(readFileSync(target, 'utf8'), hashes);
  if (problems.length === 0) writeFileSync(target, text);
  return {
    problems,
    passed: `dist/_headers lists ${hashes.scripts.size} script and ${hashes.styles.size} style hashes (${pages.length} HTML files).`,
  };
}

/** Writes the headers of the site in `root` (docs/site by default), prints the result and returns the exit code. */
export function main(root = SITE_DIR) {
  return report('write-headers', write(root));
}

if (isMain(import.meta.url)) process.exitCode = main();
