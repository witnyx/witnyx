import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { check, cssProblems, cssUrls, foreign, htmlProblems, main, srcsetUrls } from './check-no-third-party.mjs';

function folder(t, tree) {
  const root = mkdtempSync(join(tmpdir(), 'rl-docs-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [path, text] of Object.entries(tree)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const PAGE = 'https://docs.witnyx.dev/guides/offline/index.html';

test('foreign accepts the site itself and data URIs', () => {
  for (const url of ['/_astro/a.js', 'a.png', '../x.css', '#_top', '', 'https://docs.witnyx.dev/fonts/a.woff2', ' /a.js ', "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'/%3E"]) {
    assert.equal(foreign(url, PAGE), false, url);
  }
});

test('foreign catches other hosts, other schemes and protocol-relative URLs', () => {
  for (const url of ['https://cdn.example.com/a.js', 'http://docs.witnyx.dev/a.js', '//cdn.example.com/a.js', '\\\\cdn.example.com/a.js', ' https://cdn.example.com/a.js', 'https://docs.witnyx.dev.example.com/a.js', 'javascript:alert(1)', 'http://[bad']) {
    assert.equal(foreign(url, PAGE), true, url);
  }
});

test('srcsetUrls reads the URL of each candidate', () => {
  assert.deepEqual(srcsetUrls('a.png 1x, https://cdn.example.com/b.png 2x'), ['a.png', 'https://cdn.example.com/b.png']);
  assert.deepEqual(srcsetUrls(' a.png,b.png 100w ,, c.png'), ['a.png,b.png', 'c.png']);
  assert.deepEqual(srcsetUrls('a.png, //cdn.example.com/b.png'), ['a.png', '//cdn.example.com/b.png']);
});

test('cssUrls finds url(), @import strings and image-set() strings, but not in comments', () => {
  const css = [
    '/* url(https://in.comment.example/a.png) */',
    '@import "https://a.example/a.css";',
    "@import url('https://b.example/b.css');",
    '.x { background: url(  https://c.example/c.png  ) }',
    '.y { background: url("data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\'/%3E") }',
    '.z { background-image: image-set("https://d.example/d.png" 1x, url(e.png) 2x) }',
    '.w { background: url(h\\74tps://f.example/f.png) }',
  ].join('\n');
  assert.deepEqual(cssUrls(css), [
    { kind: 'url()', url: 'https://b.example/b.css' },
    { kind: 'url()', url: 'https://c.example/c.png' },
    { kind: 'url()', url: "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'/%3E" },
    { kind: 'url()', url: 'e.png' },
    { kind: 'url()', url: 'https://f.example/f.png' },
    { kind: '@import', url: 'https://a.example/a.css' },
    { kind: 'image-set()', url: 'https://d.example/d.png' },
  ]);
});

test('cssProblems reports what a stylesheet loads from another host', () => {
  const css = "@import 'https://fonts.example.com/a.css'; @font-face { src: url(/fonts/Inter-Regular.woff2) } .a { mask: url(//cdn.example.com/m.svg) }";
  assert.deepEqual(cssProblems(css, 'https://docs.witnyx.dev/_astro/common.css'), [
    'url() loads //cdn.example.com/m.svg',
    '@import loads https://fonts.example.com/a.css',
  ]);
});

test('htmlProblems catches every kind of resource from another host', () => {
  const cases = {
    '<script src="https://cdn.example.com/a.js"></script>': '<script src> loads https://cdn.example.com/a.js',
    '<img src="https://cdn.example.com/a.png">': '<img src> loads https://cdn.example.com/a.png',
    '<img src="/a.png" srcset="/a.png 1x, https://cdn.example.com/a@2x.png 2x">': '<img srcset> loads https://cdn.example.com/a@2x.png',
    '<picture><source src="https://cdn.example.com/a.webm"></picture>': '<source src> loads https://cdn.example.com/a.webm',
    '<picture><source srcset="https://cdn.example.com/a.avif"></picture>': '<source srcset> loads https://cdn.example.com/a.avif',
    '<link rel="stylesheet" href="https://fonts.example.com/css">': '<link href> loads https://fonts.example.com/css',
    '<link rel="icon" href="//cdn.example.com/favicon.ico">': '<link href> loads //cdn.example.com/favicon.ico',
    '<link rel="preconnect" href="https://fonts.example.com">': '<link href> loads https://fonts.example.com',
    '<link rel="alternate stylesheet" href="https://cdn.example.com/b.css">': '<link href> loads https://cdn.example.com/b.css',
    '<iframe src="https://video.example.com/embed/1"></iframe>': '<iframe src> loads https://video.example.com/embed/1',
    '<video src="https://cdn.example.com/a.mp4"></video>': '<video src> loads https://cdn.example.com/a.mp4',
    '<video poster="https://cdn.example.com/a.jpg"></video>': '<video poster> loads https://cdn.example.com/a.jpg',
    '<audio src="https://cdn.example.com/a.mp3"></audio>': '<audio src> loads https://cdn.example.com/a.mp3',
    '<video><track src="https://cdn.example.com/a.vtt"></video>': '<track src> loads https://cdn.example.com/a.vtt',
    '<embed src="https://cdn.example.com/a.swf">': '<embed src> loads https://cdn.example.com/a.swf',
    '<object data="https://cdn.example.com/a.pdf"></object>': '<object data> loads https://cdn.example.com/a.pdf',
    '<input type="image" src="https://cdn.example.com/go.png">': '<input src> loads https://cdn.example.com/go.png',
    '<svg><image href="https://cdn.example.com/a.png"/></svg>': '<image href> loads https://cdn.example.com/a.png',
    '<svg><use xlink:href="https://cdn.example.com/s.svg#i"/></svg>': '<use xlink:href> loads https://cdn.example.com/s.svg#i',
    '<base href="https://cdn.example.com/">': '<base href> loads https://cdn.example.com/',
    '<a href="/x" ping="https://track.example.com/p">x</a>': '<a ping> loads https://track.example.com/p',
    '<style>@import "https://fonts.example.com/a.css";</style>': '<style> @import loads https://fonts.example.com/a.css',
    '<style>body { background: url(https://cdn.example.com/bg.png) }</style>': '<style> url() loads https://cdn.example.com/bg.png',
    '<div style="background: url(&quot;https://cdn.example.com/bg.png&quot;)"></div>': '<div style> url() loads https://cdn.example.com/bg.png',
    '<SCRIPT SRC=https&colon;//cdn.example.com/a.js></SCRIPT>': '<script src> loads https://cdn.example.com/a.js',
  };
  for (const [html, problem] of Object.entries(cases)) {
    assert.deepEqual(htmlProblems(html, PAGE), [problem], html);
  }
});

test('htmlProblems allows links, meta tags, and the canonical, alternate and sitemap links', () => {
  const html = [
    '<link rel="canonical" href="https://docs.witnyx.dev/guides/offline/"/>',
    '<link rel="sitemap" href="/sitemap-index.xml"/>',
    '<link rel="alternate" type="application/rss+xml" href="https://feeds.example.com/rss.xml">',
    '<link rel="stylesheet" href="/_astro/common.css">',
    '<link rel="shortcut icon" href="/favicon.svg" type="image/svg+xml"/>',
    '<meta property="og:url" content="https://docs.witnyx.dev/guides/offline/"/>',
    '<meta property="og:image" content="https://cdn.example.com/card.png"/>',
    '<a href="https://eur-lex.europa.eu/eli/reg/2024/2847/oj">The Act</a>',
    '<script type="module" src="/_astro/page.js"></script>',
    '<img src="/_astro/lockup-light.svg" alt="Witnyx">',
    '<!-- <script src="https://cdn.example.com/old.js"></script> -->',
    '<pre><code>&lt;script src="https://cdn.example.com/a.js"&gt;&lt;/script&gt;</code></pre>',
    '<script>const html = \'<img src="https://cdn.example.com/a.png">\';</script>',
  ].join('\n');
  assert.deepEqual(htmlProblems(html, PAGE), []);
});

test('check scans the HTML and CSS files of dist and names the file of each problem', (t) => {
  const root = folder(t, {
    'dist/index.html': '<link rel="stylesheet" href="/_astro/common.css"><script src="https://cdn.example.com/a.js"></script>',
    'dist/guides/offline/index.html': '<img srcset="//cdn.example.com/a.png 2x">',
    'dist/_astro/common.css': "@font-face { src: url('https://fonts.example.com/inter.woff2') }",
    'dist/pagefind/pagefind-ui.css': '.pagefind-ui { background: url(data:image/png;base64,AAAA) }',
    'dist/_astro/page.js': 'fetch("https://cdn.example.com/a.json")',
    'dist/favicon.svg': '<svg><image href="https://cdn.example.com/a.png"/></svg>',
  });
  assert.deepEqual(check(root).problems, [
    "dist/_astro/common.css: url() loads https://fonts.example.com/inter.woff2",
    'dist/guides/offline/index.html: <img srcset> loads //cdn.example.com/a.png',
    'dist/index.html: <script src> loads https://cdn.example.com/a.js',
  ]);
});

test('check passes a build that loads everything from the site, and needs the build', (t) => {
  const root = folder(t, {
    'dist/index.html': '<link rel="canonical" href="https://docs.witnyx.dev/"><script src="/_astro/a.js"></script>',
    'dist/_astro/common.css': '@font-face { src: url(/fonts/Inter-Regular.woff2) }',
  });
  assert.deepEqual(check(root), {
    problems: [],
    passed: 'No page or stylesheet in dist/ loads anything from another host (1 HTML file, 1 CSS file).',
  });
  assert.deepEqual(check(folder(t, {})).problems, ['dist/ not found: run pnpm build first']);
});

test('main returns 0 for a clean build and 1 for a build that loads from another host', (t) => {
  t.mock.method(console, 'log', () => {});
  const err = t.mock.method(console, 'error', () => {});
  assert.equal(main(folder(t, { 'dist/index.html': '<p>Hello</p>' })), 0);
  assert.equal(main(folder(t, { 'dist/index.html': '<img src="https://cdn.example.com/a.png">' })), 1);
  assert.deepEqual(
    err.mock.calls.map((call) => call.arguments[0]),
    ['dist/index.html: <img src> loads https://cdn.example.com/a.png', 'check-no-third-party: 1 problem'],
  );
});
