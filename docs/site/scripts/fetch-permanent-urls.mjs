// Fetches every line of permanent-urls.txt from the live site (docs spec section 13, step 8). Each address must
// answer 200, or one permanent redirect (301 or 308) to the same address with a trailing slash, which answers 200.
// A line with an #anchor also needs an element with that id on the page. --base fetches the same paths from
// another host, such as the preview: node scripts/fetch-permanent-urls.mjs --base https://preview.witnyx-docs.pages.dev
// It uses the network, so no CI job runs it; run it by hand after a deployment.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SITE, SITE_DIR, isMain, tags } from './shared.mjs';

/** The default time one fetch may take, in milliseconds. */
export const TIMEOUT_MS = 15000;

/** What is wrong with one line of permanent-urls.txt, fetched with `fetchImpl` from `base`. */
export async function problemsOf(line, base = SITE, fetchImpl = fetch, timeoutMs = TIMEOUT_MS) {
  const [address, anchor] = (base + line.slice(SITE.length)).split('#');
  const get = (url) => fetchImpl(url, { redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
  try {
    let response = await get(address);
    let final = address;
    if (response.status === 301 || response.status === 308) {
      await response.body?.cancel();
      const location = new URL(response.headers.get('location') ?? '', address).href;
      if (location !== `${address}/`) return [`${line}: ${response.status} to ${location}, not to ${address}/`];
      response = await get(location);
      final = location;
    }
    if (response.status !== 200) {
      await response.body?.cancel();
      return [`${line}: ${final} answered ${response.status}`];
    }
    if (anchor === undefined) {
      await response.body?.cancel();
      return [];
    }
    const html = await response.text();
    if (!tags(html).some(({ attributes }) => attributes.get('id') === anchor)) {
      return [`${line}: ${final} has no element with id "${anchor}"`];
    }
    return [];
  } catch (error) {
    const code = error.cause?.code ? ` (${error.cause.code})` : '';
    return [`${line}: ${error.message}${code}`];
  }
}

/** Fetches every line of the site's permanent-urls.txt from `base`; prints the result and returns the exit code. */
export async function main(argv = process.argv.slice(2), root = SITE_DIR, fetchImpl = fetch, timeoutMs = TIMEOUT_MS) {
  const wrong = argv.length !== 0 && !(argv.length === 2 && argv[0] === '--base' && argv[1] !== '');
  if (wrong) {
    console.error('usage: node scripts/fetch-permanent-urls.mjs [--base URL]');
    return 2;
  }
  const base = argv.length === 2 ? argv[1].replace(/\/+$/, '') : SITE;
  const urls = readFileSync(join(root, 'permanent-urls.txt'), 'utf8')
    .split('\n').map((l) => l.trim()).filter((l) => l !== '' && !l.startsWith('#'));
  const problems = [];
  for (const url of urls) problems.push(...(await problemsOf(url, base, fetchImpl, timeoutMs)));
  if (problems.length === 0) {
    console.log(`All ${urls.length} permanent URLs answer from ${base}.`);
    return 0;
  }
  for (const problem of problems) console.error(problem);
  console.error(`fetch-permanent-urls: ${problems.length} ${problems.length === 1 ? 'problem' : 'problems'}`);
  return 1;
}

if (isMain(import.meta.url)) process.exitCode = await main();
