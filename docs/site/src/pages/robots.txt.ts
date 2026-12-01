import type { APIRoute } from 'astro';

// Launch mode (DOCS_LAUNCH=1) allows crawling and names the sitemap. Every other build disallows everything.
const launch = process.env.DOCS_LAUNCH === '1';

export const GET: APIRoute = ({ site }) => {
  const body = launch
    ? `User-agent: *\nAllow: /\n\nSitemap: ${new URL('sitemap-index.xml', site).href}\n`
    : 'User-agent: *\nDisallow: /\n';
  return new Response(body, { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
};
