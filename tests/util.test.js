import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  sha256Hex,
  base64ToBytes,
  bytesToBase64,
  sanitizeHostname,
  sanitizePathSegment,
  sanitizeFilename,
  sanitizeRunLabel,
  formatSessionTimestamp,
  truncateString,
  safeSerialize,
  generateSessionId,
  formatBytes,
  formatDuration,
} from '../src/shared/util.js';

describe('util.js', () => {
  it('computes SHA-256 hex digest for strings and Uint8Array', async () => {
    const hash1 = await sha256Hex('abc');
    assert.equal(
      hash1,
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );

    const bytes = new TextEncoder().encode('abc');
    const hash2 = await sha256Hex(bytes);
    assert.equal(hash2, hash1);
  });

  it('round-trips base64 encode and decode for large buffers', () => {
    const size = 120_000;
    const input = new Uint8Array(size);
    for (let i = 0; i < size; i += 1) {
      input[i] = i & 0xff;
    }
    const b64 = bytesToBase64(input);
    const decoded = base64ToBytes(b64);
    assert.equal(decoded.length, size);
    assert.deepEqual(decoded, input);
    assert.equal(base64ToBytes('').length, 0);
    assert.equal(bytesToBase64(new Uint8Array(0)), '');
  });

  it('sanitizes hostnames safely', () => {
    assert.equal(sanitizeHostname('https://Sub.Example.COM:8443/path?x=1'), 'sub.example.com');
    assert.equal(sanitizeHostname('../../evil..host'), 'evil.host');
    assert.equal(sanitizeHostname('CON'), '_CON'.toLowerCase());
    assert.equal(sanitizeHostname(''), 'unknown-host');
    assert.ok(sanitizeHostname('a'.repeat(150)).length <= 100);
  });

  it('sanitizes filenames and path segments against traversal and Windows reserved names', () => {
    assert.equal(sanitizePathSegment('../foo/bar:baz*qux?'), 'foo_bar_baz_qux');
    assert.equal(sanitizePathSegment('..'), 'unnamed');
    assert.equal(sanitizePathSegment('NUL'), '_NUL');

    assert.equal(sanitizeFilename('https://cdn.example.com/a/b/player.min.js?v=123#hash'), 'player.min.js');
    assert.equal(sanitizeFilename('CON.txt'), '_CON.txt');
    assert.equal(sanitizeFilename(''), 'unnamed');
    const longName = sanitizeFilename(`${'x'.repeat(120)}.bundle.js`, 64);
    assert.ok(longName.length <= 64);
    assert.ok(longName.endsWith('.js'));
  });

  it('formats session timestamps in YYYY-MM-DD_HH-mm-ss', () => {
    const ts = Date.UTC(2026, 4, 9, 8, 5, 3);
    assert.equal(formatSessionTimestamp(ts, { utc: true }), '2026-05-09_08-05-03');
  });

  it('truncates strings strictly within maxLen', () => {
    assert.equal(truncateString('hello', 10), 'hello');
    const cut = truncateString('abcdefghij', 5);
    assert.equal(cut.length, 5);
    assert.equal(cut, 'abcd…');
    assert.equal(truncateString('abc', 0), '');
  });

  it('safeSerialize handles circular references, maxDepth, maxKeys, maxStringLength, getters, and DOM-like objects', () => {
    const circular = { a: 1 };
    circular.self = circular;
    const resCirc = safeSerialize(circular);
    assert.equal(resCirc.a, 1);
    assert.equal(resCirc.self, '[Circular]');

    const deep = { l1: { l2: { l3: { l4: 'too-deep' } } } };
    const resDeep = safeSerialize(deep, { maxDepth: 3 });
    assert.equal(resDeep.l1.l2.l3, '[MaxDepth Object]');

    const wide = {};
    for (let i = 0; i < 80; i += 1) wide[`k${i}`] = i;
    const resWide = safeSerialize(wide, { maxKeys: 50 });
    assert.equal(Object.keys(resWide).length, 50);
    assert.equal(resWide.__truncatedKeys, 31);

    const longStr = 'z'.repeat(1500);
    const resStr = safeSerialize({ text: longStr }, { maxStringLength: 1000 });
    assert.equal(resStr.text.length, 1000);

    const throwingObj = {};
    Object.defineProperty(throwingObj, 'boom', {
      enumerable: true,
      get() {
        throw new Error('access denied');
      },
    });
    const resThrow = safeSerialize(throwingObj);
    assert.match(resThrow.boom, /^\[Thrown: access denied\]$/);

    const domLike = { nodeType: 1, nodeName: 'DIV', tagName: 'DIV' };
    assert.equal(safeSerialize(domLike), '[Skipped DIV]');
  });

  it('formats ids, bytes, and durations', () => {
    assert.match(generateSessionId(), /^sess_/);
    assert.equal(formatBytes(512), '512 B');
    assert.equal(formatBytes(2048), '2.0 KB');
    assert.equal(formatDuration(450), '450 ms');
    assert.equal(formatDuration(65_000), '1m 5s');
  });

  it('sanitizes optional run labels cleanly', () => {
    assert.equal(sanitizeRunLabel('  Baseline Run!  '), 'baseline-run');
    assert.equal(sanitizeRunLabel('no_hooks'), 'no_hooks');
    assert.equal(sanitizeRunLabel('***'), '');
    assert.equal(sanitizeRunLabel('CON'), '');
    assert.equal(sanitizeRunLabel(''), '');
    assert.ok(sanitizeRunLabel('a'.repeat(64)).length <= 32);
  });
});
