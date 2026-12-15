import { mkdir, rm, copyFile, stat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = __dirname;
const srcDir = resolve(rootDir, 'src');
const distDir = resolve(rootDir, 'dist');

async function build() {
  await rm(distDir, { recursive: true, force: true });
  await mkdir(resolve(distDir, 'background'), { recursive: true });
  await mkdir(resolve(distDir, 'hooks'), { recursive: true });
  await mkdir(resolve(distDir, 'icons'), { recursive: true });
  await mkdir(resolve(distDir, 'sidepanel'), { recursive: true });

  const staticCopies = [
    ['manifest.json', 'manifest.json'],
    ['icons/icon-16.png', 'icons/icon-16.png'],
    ['icons/icon-32.png', 'icons/icon-32.png'],
    ['icons/icon-48.png', 'icons/icon-48.png'],
    ['icons/icon-128.png', 'icons/icon-128.png'],
    ['sidepanel/index.html', 'sidepanel/index.html'],
    ['sidepanel/styles.css', 'sidepanel/styles.css'],
  ];

  for (const [fromRel, toRel] of staticCopies) {
    await copyFile(resolve(srcDir, fromRel), resolve(distDir, toRel));
  }

  const bundles = [
    {
      entry: 'background/sw.js',
      outfile: 'background/sw.js',
      format: 'esm',
    },
    {
      entry: 'sidepanel/app.js',
      outfile: 'sidepanel/app.js',
      format: 'esm',
    },
    {
      entry: 'hooks/main-hooks.js',
      outfile: 'hooks/main-hooks.js',
      format: 'iife',
    },
  ];

  for (const b of bundles) {
    await esbuild.build({
      entryPoints: [resolve(srcDir, b.entry)],
      outfile: resolve(distDir, b.outfile),
      bundle: true,
      platform: 'browser',
      target: 'chrome120',
      format: b.format,
      minify: false,
      sourcemap: false,
    });
  }

  const outputs = [
    'manifest.json',
    'icons/icon-16.png',
    'icons/icon-32.png',
    'icons/icon-48.png',
    'icons/icon-128.png',
    'background/sw.js',
    'hooks/main-hooks.js',
    'sidepanel/index.html',
    'sidepanel/styles.css',
    'sidepanel/app.js',
  ];

  console.log('Build succeeded -> dist/');
  for (const rel of outputs) {
    const info = await stat(resolve(distDir, rel));
    console.log(`  dist/${rel} (${info.size} bytes)`);
  }
}

build().catch((err) => {
  console.error('Build failed:', err);
  process.exit(1);
});
