// Checks that no page or stylesheet of the build loads anything from another host (spec section 11): no script,
// image, stylesheet or other <link>, frame, media, object, CSS @import or url() points outside the site. A URL
// is read the way a browser reads it, so //host/x, \\host/x and &colon; tricks count as other hosts. The site's
// own address and data: URIs are allowed. Links that only navigate (<a href>), <meta> tags and the canonical,
// alternate and sitemap <link>s are not loads, so they may name any host. JavaScript is not read: the Content
// Security Policy sent at launch (spec section 11) covers what scripts fetch.
//
// Run it after `pnpm build`: `node scripts/check-no-third-party.mjs` (part of `pnpm check`).
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SITE, SITE_DIR, files, isMain, report, stripCssComments, tags } from './shared.mjs';

/** The attributes that make a browser fetch something, by element. */
export const LOADING_ATTRIBUTES = new Map([
  ['a', ['ping']],
  ['area', ['ping']],
  ['audio', ['src']],
  ['base', ['href']],
  ['embed', ['src']],
  ['frame', ['src']],
  ['iframe', ['src']],
  ['image', ['href', 'xlink:href']],
  ['img', ['src', 'srcset']],
  ['input', ['src']],
  ['link', ['href']],
  ['object', ['data']],
  ['script', ['src']],
  ['source', ['src', 'srcset']],
  ['track', ['src']],
  ['use', ['href', 'xlink:href']],
  ['video', ['src', 'poster']],
]);

/** The <link> types that name a URL without loading it. A link with any other type loads its href. */
export const NOT_LOADED_LINKS = new Set(['canonical', 'alternate', 'sitemap']);

const ORIGIN = new URL(SITE).origin;

/** True when a browser, reading `value` in a file served at `base`, would fetch it from another origin. */
export function foreign(value, base) {
  let url;
  try {
    url = new URL(value, base);
  } catch {
    return true;
  }
  return url.protocol !== 'data:' && url.origin !== ORIGIN;
}

/** The URL of each candidate of a srcset attribute, split as the HTML standard splits them. */
export function srcsetUrls(value) {
  const urls = [];
  let rest = value;
  for (;;) {
    rest = rest.replace(/^[\s,]+/, '');
    if (rest === '') return urls;
    const url = rest.match(/^\S+/)[0];
    rest = rest.slice(url.length);
    if (url.endsWith(',')) {
      urls.push(url.replace(/,+$/, ''));
    } else {
      urls.push(url);
      rest = rest.replace(/^[^,]*/, '');
    }
  }
}

const STRING = /"((?:[^"\\]|\\[\s\S])*)"|'((?:[^'\\]|\\[\s\S])*)'/g;
const URL_FUNCTION =
  /url\(\s*(?:"((?:[^"\\]|\\[\s\S])*)"|'((?:[^'\\]|\\[\s\S])*)'|((?:[^\s"'()\\]|\\[\s\S])*))\s*\)/gi;
const IMPORT_STRING = /@import\s+(?:"((?:[^"\\]|\\[\s\S])*)"|'((?:[^'\\]|\\[\s\S])*)')/gi;
const IMAGE_SET = /image-set\(((?:[^;{}"']|"(?:[^"\\]|\\[\s\S])*"|'(?:[^'\\]|\\[\s\S])*')*)/gi;

function unescapeCss(text) {
  return text.replace(/\\(?:([0-9a-fA-F]{1,6})\s?|([\s\S]))/g, (escape, hex, character) => {
    if (character !== undefined) return character === '\n' ? '' : character;
    const code = parseInt(hex, 16);
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : escape;
  });
}

/** The URLs a stylesheet loads, without those in comments: every url(), @import string and image-set() string. */
export function cssUrls(css) {
  const text = stripCssComments(css);
  const found = [];
  for (const [, double, single, bare] of text.matchAll(URL_FUNCTION)) {
    found.push({ kind: 'url()', url: unescapeCss(double ?? single ?? bare) });
  }
  for (const [, double, single] of text.matchAll(IMPORT_STRING)) {
    found.push({ kind: '@import', url: unescapeCss(double ?? single) });
  }
  for (const [, inside] of text.matchAll(IMAGE_SET)) {
    for (const [, double, single] of inside.matchAll(STRING)) {
      found.push({ kind: 'image-set()', url: unescapeCss(double ?? single) });
    }
  }
  return found;
}

/** What a stylesheet served at `base` loads from another host, as `<kind> loads <url>`. */
export function cssProblems(css, base) {
  return cssUrls(css)
    .filter(({ url }) => foreign(url, base))
    .map(({ kind, url }) => `${kind} loads ${url.trim()}`);
}

function loadsHref(attributes) {
  const types = (attributes.get('rel') ?? '').toLowerCase().split(/\s+/).filter(Boolean);
  return types.length === 0 || !types.every((type) => NOT_LOADED_LINKS.has(type));
}

/** What a page served at `base` loads from another host, as `<element attribute> loads <url>`. */
export function htmlProblems(html, base) {
  const problems = [];
  for (const { name, attributes, text } of tags(html)) {
    if (name === 'style') problems.push(...cssProblems(text, base).map((problem) => `<style> ${problem}`));
    if (attributes.has('style')) {
      problems.push(...cssProblems(attributes.get('style'), base).map((problem) => `<${name} style> ${problem}`));
    }
    if (name === 'link' && !loadsHref(attributes)) continue;
    for (const attribute of LOADING_ATTRIBUTES.get(name) ?? []) {
      if (!attributes.has(attribute)) continue;
      const value = attributes.get(attribute);
      for (const url of attribute === 'srcset' ? srcsetUrls(value) : [value]) {
        if (foreign(url, base)) problems.push(`<${name} ${attribute}> loads ${url.trim()}`);
      }
    }
  }
  return problems;
}

function counted(count, noun) {
  return `${count} ${noun}${count === 1 ? '' : 's'}`;
}

/** Checks every .html and .css file of the build in `root/dist`. */
export function check(root) {
  const dist = join(root, 'dist');
  if (!existsSync(dist)) return { problems: ['dist/ not found: run pnpm build first'] };
  const scanned = files(dist, ['.html', '.css']);
  const problems = [];
  for (const file of scanned) {
    const text = readFileSync(join(dist, file), 'utf8');
    const base = `${SITE}/${file}`;
    const found = file.endsWith('.css') ? cssProblems(text, base) : htmlProblems(text, base);
    problems.push(...found.map((problem) => `dist/${file}: ${problem}`));
  }
  const pages = scanned.filter((file) => file.endsWith('.html')).length;
  return {
    problems,
    passed: `No page or stylesheet in dist/ loads anything from another host (${counted(pages, 'HTML file')}, ${counted(scanned.length - pages, 'CSS file')}).`,
  };
}

/** Checks the site in `root` (docs/site by default), prints the result and returns the exit code. */
export function main(root = SITE_DIR) {
  return report('check-no-third-party', check(root));
}

if (isMain(import.meta.url)) process.exitCode = main();
