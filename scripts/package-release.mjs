import { createHash } from 'node:crypto';
import { mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { zipSync } from 'fflate';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const distDir = resolve(rootDir, 'dist');
const releaseDir = resolve(rootDir, 'release');
const FIXED_MTIME = new Date('2026-01-01T00:00:00Z');

async function collectFiles(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const fullPath = resolve(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectFiles(fullPath)));
    } else if (entry.isFile()) {
      files.push(fullPath);
    }
  }
  return files;
}

async function readJson(filePath, label) {
  try {
    return JSON.parse(await readFile(filePath, 'utf8'));
  } catch (err) {
    throw new Error(`Unable to read ${label} (${filePath}): ${err.message}`);
  }
}

async function main() {
  const pkg = await readJson(resolve(rootDir, 'package.json'), 'package.json');
  const manifest = await readJson(
    resolve(distDir, 'manifest.json'),
    'dist/manifest.json (run npm run build first)',
  );

  const pkgVersion = String(pkg?.version || '').trim();
  const manifestVersion = String(manifest?.version || '').trim();
  if (!pkgVersion || !manifestVersion) {
    throw new Error(`Missing version field (package.json: "${pkgVersion}", dist/manifest.json: "${manifestVersion}").`);
  }
  if (pkgVersion !== manifestVersion) {
    throw new Error(`Version mismatch: package.json is "${pkgVersion}" but dist/manifest.json is "${manifestVersion}".`);
  }

  const allFiles = await collectFiles(distDir);
  if (allFiles.length === 0) {
    throw new Error('dist/ is empty. Run npm run build first.');
  }

  const relativeFiles = allFiles
    .map((absPath) => ({
      absPath,
      relPath: relative(distDir, absPath).split('\\').join('/'),
    }))
    .sort((a, b) => a.relPath.localeCompare(b.relPath));

  const zipInput = {};
  for (const { absPath, relPath } of relativeFiles) {
    const bytes = new Uint8Array(await readFile(absPath));
    zipInput[relPath] = [bytes, { mtime: FIXED_MTIME }];
  }

  const zipped = zipSync(zipInput, { level: 9 });
  const sha256 = createHash('sha256').update(zipped).digest('hex');

  const zipFilename = `collector-v${pkgVersion}.zip`;
  const zipPath = resolve(releaseDir, zipFilename);
  const checksumPath = resolve(releaseDir, 'SHA256SUMS.txt');

  await rm(releaseDir, { recursive: true, force: true });
  await mkdir(releaseDir, { recursive: true });
  await writeFile(zipPath, zipped);
  await writeFile(checksumPath, `${sha256}  ${zipFilename}\n`, 'utf8');

  console.log(`Packaged ${relativeFiles.length} files -> release/${zipFilename} (${zipped.byteLength} bytes)`);
  console.log(`Checksum written -> release/SHA256SUMS.txt`);
  console.log(`SHA-256: ${sha256}`);
}

main().catch((err) => {
  console.error('Package failed:', err.message);
  process.exit(1);
});
