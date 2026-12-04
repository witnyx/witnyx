// What the check scripts share: the site's address, the files of the build, the tags of an HTML page, CSS
// without comments, and how a check reports. Node's built-in modules only. Regular expressions are enough for
// the HTML that Astro writes: every attribute value is quoted, and code on a page is escaped text.
import { readdirSync, realpathSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

/** The site's address: `site` in astro.config.mjs, and DocsUrls.BASE in the CLI. */
export const SITE = 'https://docs.witnyx.dev';

/** The folder of the site, docs/site: each check's default root. */
export const SITE_DIR = fileURLToPath(new URL('..', import.meta.url));

/** Every file under `dir` whose name ends with one of `endings`, relative to `dir`, with `/` separators, sorted. */
export function files(dir, endings) {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && endings.some((ending) => entry.name.endsWith(ending)))
    .map((entry) => relative(dir, join(entry.parentPath, entry.name)).split(sep).join('/'))
    .sort();
}

const NAMED = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", colon: ':', sol: '/', bsol: '\\', period: '.', lpar: '(',
  rpar: ')', tab: '\t', newline: '\n',
};

/** Decodes the character references a URL can hide behind; any other reference stays as written. */
export function decodeEntities(text) {
  return text.replace(/&(?:#(\d+)|#[xX]([0-9a-fA-F]+)|([a-zA-Z]+));?/g, (reference, decimal, hex, name) => {
    if (name !== undefined) return Object.hasOwn(NAMED, name.toLowerCase()) ? NAMED[name.toLowerCase()] : reference;
    const code = decimal !== undefined ? Number(decimal) : parseInt(hex, 16);
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : reference;
  });
}

const COMMENT = /<!--[\s\S]*?(?:-->|$)/g;
const START_TAG = /<([a-zA-Z][a-zA-Z0-9:-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/g;
const ATTRIBUTE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

/**
 * The start tags of an HTML page, in order, without those in comments: `{ name, attributes, text }`. Names are
 * lower case; `attributes` maps each lower-case name to its decoded value (`''` when it has none; the first wins).
 * `text` is what follows the tag up to the next tag, or, for `script` and `style`, the element's whole content,
 * which is never read for tags.
 */
export function tags(html) {
  const source = html.replace(COMMENT, '');
  const lower = source.toLowerCase();
  const pattern = new RegExp(START_TAG.source, 'g');
  const found = [];
  for (let match = pattern.exec(source); match !== null; match = pattern.exec(source)) {
    const name = match[1].toLowerCase();
    const start = pattern.lastIndex;
    let end;
    if (name === 'script' || name === 'style') {
      end = lower.indexOf(`</${name}`, start);
      if (end < 0) end = source.length;
      pattern.lastIndex = end;
    } else {
      end = source.indexOf('<', start);
      if (end < 0) end = source.length;
    }
    found.push({ name, attributes: attributes(match[2]), text: source.slice(start, end) });
  }
  return found;
}

function attributes(text) {
  const map = new Map();
  for (const [, name, doubleQuoted, singleQuoted, unquoted] of text.matchAll(ATTRIBUTE)) {
    const key = name.toLowerCase();
    if (!map.has(key)) map.set(key, decodeEntities(doubleQuoted ?? singleQuoted ?? unquoted ?? ''));
  }
  return map;
}

/** The CSS with each comment replaced by a space. Strings stay as they are, even when they contain `/*`. */
export function stripCssComments(css) {
  return css.replace(/"(?:[^"\\\n]|\\[\s\S])*"|'(?:[^'\\\n]|\\[\s\S])*'|\/\*[\s\S]*?(?:\*\/|$)/g, (token) =>
    token.startsWith('/*') ? ' ' : token,
  );
}

/**
 * Prints the result of a check and returns its exit code. With no problem it prints `passed` and returns 0;
 * otherwise it prints every problem and their number to standard error and returns 1.
 */
export function report(name, { problems, passed }) {
  if (problems.length === 0) {
    console.log(passed);
    return 0;
  }
  for (const problem of problems) console.error(problem);
  console.error(`${name}: ${problems.length} ${problems.length === 1 ? 'problem' : 'problems'}`);
  return 1;
}

/**
 * Whether the module at `url` (pass `import.meta.url`) is the script node was started with, as `import.meta.main`
 * says from Node 24.2 on. Scripts use this guard instead, so that an older Node does not load them, print nothing
 * and exit 0.
 */
export function isMain(url, argv = process.argv) {
  if (!argv[1]) return false;
  try {
    return realpathSync(fileURLToPath(url)) === realpathSync(argv[1]);
  } catch {
    return false;
  }
}

/** Where the JSON Schemas' `$id`s point: the website host, which redirects /schemas/* to this site. */
export const SCHEMA_BASE = 'https://witnyx.dev/schemas/';

/** The eight schemas the CLI bundles, by the name `witnyx schema` takes, in Schemas.NAMES order (DocsSiteCompleteTest). */
export const SCHEMA_KINDS = ['report', 'error', 'config', 'init', 'help', 'upload', 'diff', 'vex'];
