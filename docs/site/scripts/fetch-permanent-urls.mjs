// Fetches every line of permanent-urls.txt from the live site (docs spec section 13, step 8). Each address must
// answer 200, or one permanent redirect (301 or 308) to the same address with a trailing slash, which answers 200.
// A line with an #anchor also needs an element with that id on the page. --base fetches the same paths from
// another host, such as the preview: node scripts/fetch-permanent-urls.mjs --base https://preview.witnyx-docs.pages.dev
// It uses the network, so no CI job runs it; run it by hand after a deployment.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SITE, SITE_DIR, isMain, tags } from './shared.mjs';

/** What is wrong with one line of permanent-urls.txt, fetched with `fetchImpl` from `base`. */
export async function problemsOf(line, base = SITE, fetchImpl = fetch) {
  const [address, anchor] = (base + line.slice(SITE.length)).split('#');
  let response = await fetchImpl(address, { redirect: 'manual' });
  let final = address;
  if (response.status === 301 || response.status === 308) {
    const location = new URL(response.headers.get('location') ?? '', address).href;
    if (location !== `${address}/`) return [`${line}: ${response.status} to ${location}, not to ${address}/`];
    response = await fetchImpl(location, { redirect: 'manual' });
    final = location;
  }
  if (response.status !== 200) return [`${line}: ${final} answered ${response.status}`];
  if (anchor !== undefined) {
    const html = await response.text();
    if (!tags(html).some(({ attributes }) => attributes.get('id') === anchor)) {
      return [`${line}: ${final} has no element with id "${anchor}"`];
    }
  }
  return [];
}

/** Fetches every line of the site's permanent-urls.txt from `base`; prints the result and returns the exit code. */
export async function main(argv = process.argv.slice(2), root = SITE_DIR, fetchImpl = fetch) {
  const base = argv[0] === '--base' && argv[1] ? argv[1].replace(/\/+$/, '') : SITE;
  const urls = readFileSync(join(root, 'permanent-urls.txt'), 'utf8').split('\n').map((l) => l.trim()).filter(Boolean);
  const problems = [];
  for (const url of urls) problems.push(...(await problemsOf(url, base, fetchImpl)));
  if (problems.length === 0) {
    console.log(`All ${urls.length} permanent URLs answer from ${base}.`);
    return 0;
  }
  for (const problem of problems) console.error(problem);
  console.error(`fetch-permanent-urls: ${problems.length} ${problems.length === 1 ? 'problem' : 'problems'}`);
  return 1;
}

if (isMain(import.meta.url)) process.exitCode = await main();
