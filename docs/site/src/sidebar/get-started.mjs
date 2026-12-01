// The items of the sidebar group "Get started" (see index.mjs).
export default [
  { label: 'Install', slug: 'install' },
  { label: 'Your first check', slug: 'first-check' },
  {
    label: 'Use in CI',
    items: [
      { label: 'GitHub Actions', slug: 'ci/github-actions' },
      { label: 'GitLab CI', slug: 'ci/gitlab' },
      { label: 'Jenkins', slug: 'ci/jenkins' },
      { label: 'Docker', slug: 'ci/docker' },
    ],
  },
  { label: 'Build from source', slug: 'build-from-source' },
];
