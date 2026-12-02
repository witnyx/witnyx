import type { APIRoute, GetStaticPaths } from 'astro';

// The six JSON Schemas at /schemas/<kind>/v1.json, byte for byte the files DocsGenerator writes. Their $id is
// https://witnyx.dev/schemas/<kind>/v1.json; the website redirects /schemas/* there to here (M4b, M5).
const SCHEMAS = import.meta.glob<string>('../../../generated/schemas/*-v1.json', {
  query: '?raw',
  import: 'default',
  eager: true,
});

export const getStaticPaths = (() =>
  Object.entries(SCHEMAS).map(([path, body]) => ({
    params: { kind: path.slice(path.lastIndexOf('/') + 1, -'-v1.json'.length) },
    props: { body },
  }))) satisfies GetStaticPaths;

export const GET: APIRoute = ({ props }) =>
  new Response(props.body as string, { headers: { 'Content-Type': 'application/schema+json' } });
