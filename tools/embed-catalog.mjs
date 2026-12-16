// Copies taskbook-catalog.json into fd13-worker.js, between the two TB_CATALOG markers.
// Run it after every change to the catalog:  node tools/embed-catalog.mjs
import { readFileSync, writeFileSync } from 'node:fs';
const root = new URL('../', import.meta.url);
const cat = JSON.parse(readFileSync(new URL('taskbook-catalog.json', root), 'utf8'));
const w = readFileSync(new URL('fd13-worker.js', root), 'utf8');
const a = '// TB_CATALOG:BEGIN', b = '// TB_CATALOG:END';
const i = w.indexOf(a), j = w.indexOf(b);
if (i < 0 || j < 0) throw new Error('markers not found');
const out = w.slice(0, i) + a + '\nconst TB_CATALOG = ' + JSON.stringify(cat) + ';\n' + w.slice(j);
writeFileSync(new URL('fd13-worker.js', root), out);
console.log('Catalog embedded:', cat.totals);
