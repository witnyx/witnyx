// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';
import { sidebar } from './src/sidebar/index.mjs';

// Launch mode (DOCS_LAUNCH=1) is for the build that is deployed. Every other build carries the noindex meta tag,
// and src/pages/robots.txt.ts disallows crawling.
const launch = process.env.DOCS_LAUNCH === '1';

export default defineConfig({
  site: 'https://docs.witnyx.dev',
  trailingSlash: 'ignore',
  integrations: [
    starlight({
      title: 'Witnyx docs',
      description:
        'How to install, run and configure witnyx, the command-line release security check for software sold in the EU.',
      logo: {
        light: './src/assets/brand/lockup-light.svg',
        dark: './src/assets/brand/lockup-dark.svg',
        replacesTitle: true,
      },
      favicon: '/favicon.svg',
      head: launch ? [] : [{ tag: 'meta', attrs: { name: 'robots', content: 'noindex' } }],
      customCss: ['./src/styles/brand.css', './src/styles/site.css'],
      components: { Footer: './src/components/Footer.astro' },
      plugins: [starlightLinksValidator()],
      sidebar,
    }),
  ],
});
