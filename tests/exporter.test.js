import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { writeFilesToDirectory } from '../src/sidepanel/exporter.js';

function createMockRootDir({ delayMs = 5, failOn = null } = {}) {
  const dirCalls = new Map();
  const writtenFiles = new Map();
  const completionOrder = [];
  let inFlight = 0;
  let maxInFlight = 0;

  function makeDir(prefix = '') {
    const subdirs = new Map();
    return {
      async getDirectoryHandle(name) {
        const key = prefix ? `${prefix}/${name}` : name;
        dirCalls.set(key, (dirCalls.get(key) || 0) + 1);
        if (!subdirs.has(name)) {
          subdirs.set(name, makeDir(key));
        }
        return subdirs.get(name);
      },
      async getFileHandle(fileName) {
        const relPath = prefix ? `${prefix}/${fileName}` : fileName;
        return {
          async createWritable() {
            let buffered = null;
            return {
              async write(data) {
                inFlight += 1;
                if (inFlight > maxInFlight) maxInFlight = inFlight;
                await new Promise((r) => setTimeout(r, delayMs));
                if (failOn && relPath === failOn) {
                  throw new Error(`disk full on ${relPath}`);
                }
                buffered = data;
              },
              async close() {
                inFlight -= 1;
                if (buffered !== null) {
                  writtenFiles.set(relPath, buffered);
                  completionOrder.push(relPath);
                }
              },
            };
          },
        };
      },
    };
  }

  return {
    root: makeDir(''),
    dirCalls,
    writtenFiles,
    completionOrder,
    getMaxInFlight: () => maxInFlight,
  };
}

describe('exporter.js writeFilesToDirectory', () => {
  it('caches subdir handles, parallelizes within concurrency cap, reports monotonic progress, and writes README.md then INDEX.json last', async () => {
    const mock = createMockRootDir({ delayMs: 12 });
    const files = new Map([
      ['INDEX.json', '{"schemaVersion":1}'],
      ['README.md', '# Capture'],
      ['meta.json', '{}'],
      ['network/requests.har', '{}'],
      ['network/bodies/a.json', '1'],
      ['network/bodies/b.json', '2'],
      ['network/bodies/c.json', '3'],
      ['scripts/s1.js', 'a'],
      ['scripts/s2.js', 'b'],
      ['scripts/s3.js', 'c'],
      ['scripts/s4.js', 'd'],
      ['scripts/s5.js', 'e'],
    ]);

    const progress = [];
    await writeFilesToDirectory(mock.root, files, {
      concurrency: 4,
      onProgress: (p) => progress.push(p),
    });

    // Subdirectory handles resolved strictly once each
    assert.equal(mock.dirCalls.get('network'), 1);
    assert.equal(mock.dirCalls.get('network/bodies'), 1);
    assert.equal(mock.dirCalls.get('scripts'), 1);

    // Every file written with exact content
    assert.equal(mock.writtenFiles.size, files.size);
    for (const [k, v] of files.entries()) {
      assert.equal(mock.writtenFiles.get(k), v);
    }

    // Parallelized, strictly bounded by concurrency
    assert.ok(mock.getMaxInFlight() > 1, `expected parallel writes, got maxInFlight=${mock.getMaxInFlight()}`);
    assert.ok(mock.getMaxInFlight() <= 4, `exceeded concurrency cap: ${mock.getMaxInFlight()}`);

    // Sentinels written strictly last in order
    assert.deepEqual(mock.completionOrder.slice(-2), ['README.md', 'INDEX.json']);

    // Progress reports 0/N through N/N monotonically
    assert.equal(progress[0].written, 0);
    assert.equal(progress[0].total, files.size);
    assert.equal(progress[progress.length - 1].written, files.size);
    assert.equal(progress.length, files.size + 1);
    for (let i = 1; i < progress.length; i += 1) {
      assert.equal(progress[i].written, i);
      assert.equal(progress[i].total, files.size);
    }
  });

  it('stops scheduling new writes, skips sentinels, and rejects on write failure', async () => {
    const mock = createMockRootDir({ delayMs: 5, failOn: 'scripts/fail.js' });
    const files = new Map([
      ['README.md', '# Capture'],
      ['INDEX.json', '{}'],
      ['scripts/fail.js', 'boom'],
      ['scripts/s1.js', '1'],
      ['scripts/s2.js', '2'],
      ['scripts/s3.js', '3'],
      ['scripts/s4.js', '4'],
      ['scripts/s5.js', '5'],
      ['scripts/s6.js', '6'],
    ]);

    await assert.rejects(
      () => writeFilesToDirectory(mock.root, files, { concurrency: 2 }),
      /disk full on scripts\/fail\.js/,
    );

    assert.equal(mock.writtenFiles.has('README.md'), false);
    assert.equal(mock.writtenFiles.has('INDEX.json'), false);
    assert.ok(mock.writtenFiles.size < files.size - 2);
  });
});
