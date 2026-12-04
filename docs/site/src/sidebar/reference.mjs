// The items of the sidebar group "Reference" (see index.mjs).
export default [
  {
    label: 'Commands',
    items: [
      { label: 'All commands', slug: 'reference/commands' },
      { label: 'check', slug: 'reference/commands/check' },
      { label: 'diff', slug: 'reference/commands/diff' },
      { label: 'init', slug: 'reference/commands/init' },
      { label: 'cache update', slug: 'reference/commands/cache-update' },
      { label: 'vex export', slug: 'reference/commands/vex-export' },
      { label: 'vex import', slug: 'reference/commands/vex-import' },
      { label: 'schema', slug: 'reference/commands/schema' },
      { label: 'version', slug: 'reference/commands/version' },
      { label: 'mcp', slug: 'reference/commands/mcp' },
      { label: 'upload', slug: 'reference/commands/upload' },
    ],
  },
  { label: 'Configuration file', slug: 'config' },
  { label: 'Exit codes', slug: 'reference/exit-codes' },
  { label: 'Error codes', slug: 'reference/errors' },
  { label: 'Report formats', slug: 'reference/report-formats' },
  {
    label: 'JSON schemas',
    items: [
      { label: 'Report', slug: 'reference/schemas/report' },
      { label: 'Error document', slug: 'reference/schemas/error' },
      { label: 'Configuration file', slug: 'reference/schemas/config' },
      { label: 'Init plan', slug: 'reference/schemas/init' },
      { label: 'Command reference', slug: 'reference/schemas/help' },
      { label: 'Upload document', slug: 'reference/schemas/upload' },
      { label: 'Diff document', slug: 'reference/schemas/diff' },
      { label: 'VEX summary', slug: 'reference/schemas/vex' },
    ],
  },
];
