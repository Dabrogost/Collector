import fs from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const distDir = resolve(rootDir, 'dist');

const manifest = JSON.parse(await fs.readFile(resolve(distDir, 'manifest.json'), 'utf8'));
if (manifest.manifest_version !== 3) {
  throw new Error(`Expected manifest_version 3, got ${manifest.manifest_version}`);
}

const iconEntries = [
  ...Object.entries(manifest.icons || {}),
  ...Object.entries(typeof manifest.action?.default_icon === 'object' ? manifest.action.default_icon : {}),
];

const required = [
  'manifest.json',
  manifest.background?.service_worker,
  manifest.side_panel?.default_path,
  'sidepanel/styles.css',
  'sidepanel/app.js',
  'hooks/main-hooks.js',
  ...new Set(iconEntries.map(([, rel]) => rel)),
].filter(Boolean);

for (const rel of required) {
  await fs.access(resolve(distDir, rel));
}

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
for (const [sizeKey, rel] of iconEntries) {
  const expected = Number(sizeKey);
  const buf = await fs.readFile(resolve(distDir, rel));
  if (buf.length < 24 || !buf.subarray(0, 8).equals(PNG_SIG) || buf.toString('ascii', 12, 16) !== 'IHDR') {
    throw new Error(`Icon ${rel} is not a valid PNG`);
  }
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  if (width !== expected || height !== expected) {
    throw new Error(`Icon ${rel} has dimensions ${width}x${height}, expected ${expected}x${expected}`);
  }
}

const sw = await fs.readFile(resolve(distDir, manifest.background.service_worker), 'utf8');

// Strip comments and string/template literals to audit executable code
let codeOnly = '';
let i = 0;
while (i < sw.length) {
  const ch = sw[i];
  const next = sw[i + 1];
  if (ch === '/' && next === '/') {
    i += 2;
    while (i < sw.length && sw[i] !== '\n') i += 1;
    continue;
  }
  if (ch === '/' && next === '*') {
    i += 2;
    while (i < sw.length && !(sw[i] === '*' && sw[i + 1] === '/')) i += 1;
    i += 2;
    continue;
  }
  if (ch === "'" || ch === '"' || ch === '`') {
    const q = ch;
    i += 1;
    while (i < sw.length) {
      if (sw[i] === '\\') {
        i += 2;
        continue;
      }
      if (sw[i] === q) {
        i += 1;
        break;
      }
      i += 1;
    }
    codeOnly += ' "" ';
    continue;
  }
  codeOnly += ch;
  i += 1;
}

const execHits = {
  window: (codeOnly.match(/\bwindow\b/g) || []).length,
  document: (codeOnly.match(/\bdocument\b/g) || []).length,
  createObjectURL: (codeOnly.match(/URL\.createObjectURL/g) || []).length,
  showDirectoryPicker: (codeOnly.match(/\bshowDirectoryPicker\b/g) || []).length,
};

const rawHits = {
  createObjectURL: (sw.match(/URL\.createObjectURL/g) || []).length,
  showDirectoryPicker: (sw.match(/\bshowDirectoryPicker\b/g) || []).length,
  fflate: (sw.match(/\bfflate\b/g) || []).length,
};

console.log(`Manifest & dist files verified (${required.length}): ${required.join(', ')}`);
console.log('SW executable hits:', JSON.stringify(execHits));
console.log('SW raw forbidden hits:', JSON.stringify(rawHits));

if (execHits.window || execHits.document || execHits.createObjectURL || execHits.showDirectoryPicker) {
  throw new Error(`Forbidden browser-window API found in executable SW code: ${JSON.stringify(execHits)}`);
}
if (rawHits.createObjectURL || rawHits.showDirectoryPicker || rawHits.fflate) {
  throw new Error(`Forbidden exporter/URL API found in SW bundle: ${JSON.stringify(rawHits)}`);
}
