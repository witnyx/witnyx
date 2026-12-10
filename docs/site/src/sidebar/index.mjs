import getStarted from './get-started.mjs';
import guides from './guides.mjs';
import findings from './findings.mjs';
import reference from './reference.mjs';
import concepts from './concepts.mjs';
import cloud from './cloud.mjs';

// The sidebar groups in their order. Each module exports the group's Starlight sidebar items
// ({ label, slug } or { label, items: [...] }). A group with no items is left out.
const groups = [
  { label: 'Get started', items: getStarted },
  { label: 'Guides', items: guides },
  { label: 'Findings', items: findings },
  { label: 'Reference', items: reference },
  { label: 'Concepts', items: concepts },
  { label: 'Your own server', items: cloud },
];

export const sidebar = groups.filter((group) => group.items.length > 0);
