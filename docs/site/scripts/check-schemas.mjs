// Checks the JSON Schemas the build serves (plan M4b): each of the seven is at dist/schemas/<kind>/v1.json, byte for
// byte the generated file src/generated/schemas/<kind>-v1.json, and its $id is the address the website redirects
// here, https://witnyx.dev/schemas/<kind>/v1.json. Run it after `pnpm build` (`pnpm check`).
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SCHEMA_BASE, SCHEMA_KINDS, SITE_DIR, isMain, report } from './shared.mjs';

/** What is wrong with the served schemas of the site in `root`. */
export function check(root) {
  const problems = [];
  for (const kind of SCHEMA_KINDS) {
    const served = join(root, 'dist', 'schemas', kind, 'v1.json');
    const generated = join(root, 'src', 'generated', 'schemas', `${kind}-v1.json`);
    if (!existsSync(served)) {
      problems.push(`dist/schemas/${kind}/v1.json not found`);
      continue;
    }
    const body = readFileSync(served, 'utf8');
    if (!existsSync(generated) || body !== readFileSync(generated, 'utf8')) {
      problems.push(`dist/schemas/${kind}/v1.json differs from src/generated/schemas/${kind}-v1.json`);
    }
    let id;
    try {
      id = JSON.parse(body).$id;
    } catch {
      problems.push(`dist/schemas/${kind}/v1.json is not JSON`);
      continue;
    }
    if (id !== `${SCHEMA_BASE}${kind}/v1.json`) problems.push(`dist/schemas/${kind}/v1.json has $id ${id}`);
  }
  return { problems, passed: `All ${SCHEMA_KINDS.length} schemas are in dist/schemas/ with their $id.` };
}

/** Checks the site in `root` (docs/site by default), prints the result and returns the exit code. */
export function main(root = SITE_DIR) {
  return report('check-schemas', check(root));
}

if (isMain(import.meta.url)) process.exitCode = main();
