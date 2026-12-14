import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { generateSummaryMarkdown } from '../src/shared/summary.js';
import { buildBundleFiles } from '../src/sidepanel/exporter.js';

describe('summary.js & bundle layout', () => {
  const sampleData = {
    session: {
      id: 'sess_sum_1',
      hostname: 'video.example.com',
      url: 'https://video.example.com/watch?v=1',
      title: 'Watch Video',
      startedAt: Date.UTC(2026, 4, 1, 12, 0, 0),
      endedAt: Date.UTC(2026, 4, 1, 12, 0, 15),
      status: 'completed',
      options: { mainHooks: true, maxBodyMb: 3, skipBinaryMedia: true },
      counts: { snapshots: 1 },
    },
    requests: [
      {
        requestId: 'req-1',
        url: 'https://video.example.com/watch?v=1',
        method: 'GET',
        status: 200,
        resourceType: 'Document',
        mimeType: 'text/html',
        isThirdParty: false,
        tags: ['document'],
        wallTime: 1700000000,
        bodyHash: '1111111111112222222222223333333333334444444444445555555555556666',
      },
      {
        requestId: 'req-2',
        url: 'https://ads.doubleclick.net/vast.xml',
        method: 'GET',
        status: 200,
        resourceType: 'XHR',
        mimeType: 'application/xml',
        isThirdParty: true,
        tags: ['xhr/fetch', 'ad/tracker-keyword'],
        initiator: {
          type: 'script',
          url: 'https://video.example.com/player.js',
          lineNumber: 42,
          stack: [{ functionName: 'loadAds', url: 'https://video.example.com/player.js', lineNumber: 42, columnNumber: 10 }],
        },
        wallTime: 1700000001,
        bodyHash: 'aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
      },
      {
        requestId: 'req-3',
        url: 'https://cdn.stream.net/hls/master.m3u8',
        method: 'GET',
        status: 200,
        resourceType: 'Fetch',
        mimeType: 'application/vnd.apple.mpegurl',
        isThirdParty: true,
        tags: ['xhr/fetch', 'manifest'],
        initiator: {
          type: 'script',
          url: 'https://video.example.com/player.js',
          lineNumber: 99,
          stack: [{ functionName: 'startStream', url: 'https://video.example.com/player.js', lineNumber: 99, columnNumber: 5 }],
        },
        wallTime: 1700000002,
        bodyHash: 'bbbb1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
      },
    ],
    bodiesByHash: new Map([
      ['1111111111112222222222223333333333334444444444445555555555556666', { hash: '1111111111112222222222223333333333334444444444445555555555556666', ext: 'html', content: '<html></html>', size: 13 }],
      ['aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222', { hash: 'aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222', ext: 'xml', content: '<VAST/>', size: 7 }],
      ['bbbb1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222', { hash: 'bbbb1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222', ext: 'm3u8', content: '#EXTM3U\n', size: 8 }],
      ['cccc1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222', { hash: 'cccc1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222', ext: 'js', content: 'eval("x")', size: 9 }],
    ]),
    scripts: [
      {
        scriptId: '10',
        url: '',
        hash: 'cccc1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
        isEval: true,
        isInline: false,
        isBlob: false,
        length: 9,
        executionContextId: 1,
      },
    ],
    events: [
      {
        kind: 'exception',
        level: 'error',
        timestamp: 1700000003000,
        text: 'TypeError: adBlockDetected',
        stackFrames: [{ functionName: 'check', url: 'https://video.example.com/player.js', lineNumber: 15, columnNumber: 3 }],
      },
      {
        kind: 'mutation',
        hookType: 'dom_insert',
        timestamp: 1700000003100,
        data: { tag: 'div', id: 'paywall-modal', overlayLike: true },
      },
    ],
    initialHtml: { html: '<!doctype html><html><body>initial</body></html>' },
    latestSnapshot: {
      renderedHtml: '<!doctype html><html><body>rendered</body></html>',
      cdpTree: { nodeId: 1, nodeName: '#document' },
      overlays: {
        candidates: [
          {
            tag: 'div',
            selector: '#paywall-modal',
            reasons: ['fixed_high_z', 'ad_overlay_keyword'],
            computed: { position: 'fixed', zIndex: '9999' },
            rect: { viewportCoverageRatio: 0.6 },
          },
        ],
      },
      globals: {
        count: 2,
        globals: [
          { key: '__playerConfig', type: 'object', ctor: 'Object', preview: { hls: true } },
          { key: 'initAds', type: 'function', ctor: null, preview: '[Function initAds]' },
        ],
      },
      storage: { cookies: [{ name: 'ab', value: '1' }], localStorage: { items: {} }, sessionStorage: { items: {} } },
    },
  };

  it('generates summary.md with all 8 required SPEC sections', () => {
    const md = generateSummaryMarkdown(sampleData);

    assert.match(md, /## 1\. Capture Metadata/);
    assert.match(md, /## 2\. Third-Party Domains/);
    assert.match(md, /ads\.doubleclick\.net/);
    assert.match(md, /## 3\. Manifest & Media Endpoints/);
    assert.match(md, /master\.m3u8/);
    assert.match(md, /## 4\. Top Script Initiators/);
    assert.match(md, /player\.js/);
    assert.match(md, /## 5\. Inline \/ Eval \/ Dynamic Scripts/);
    assert.match(md, /eval\/VM/);
    assert.match(md, /## 6\. Detected Overlays & Ad Candidates/);
    assert.match(md, /#paywall-modal/);
    assert.match(md, /## 7\. Non-Native Window Globals/);
    assert.match(md, /__playerConfig/);
    assert.match(md, /## 8\. Console Errors & Exceptions/);
    assert.match(md, /TypeError: adBlockDetected/);
  });

  it('builds the complete SPEC export bundle file map', () => {
    const bundle = buildBundleFiles(sampleData);
    assert.ok(bundle.rootFolderName.startsWith('video.example.com/'));

    const expectedPaths = [
      'meta.json',
      'summary.md',
      'dom/initial.html',
      'dom/rendered.html',
      'dom/cdp-tree.json',
      'dom/overlays.json',
      'dom/mutations.jsonl',
      'network/requests.har',
      'network/requests.jsonl',
      'network/bodies/111111111111.html',
      'network/bodies/aaaa1111bbbb.xml',
      'network/bodies/bbbb1111bbbb.m3u8',
      'scripts/index.json',
      'scripts/cccc1111bbbb_eval.js',
      'runtime/console.jsonl',
      'runtime/globals.json',
      'runtime/storage.json',
    ];

    for (const path of expectedPaths) {
      assert.ok(bundle.files.has(path), `Missing expected bundle file: ${path}`);
    }

    const reqLines = bundle.files.get('network/requests.jsonl').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(reqLines.length, 3);
    assert.deepEqual(Object.keys(reqLines[0]), [
      'id',
      'url',
      'method',
      'status',
      'resourceType',
      'mime',
      'isThirdParty',
      'tags',
      'initiatorStack',
      'bodyHash',
    ]);
  });

  it('escapes backticks in summary cells, formats undefined globals, and adds helpful HTML fallback comments', () => {
    const md = generateSummaryMarkdown({
      session: sampleData.session,
      events: [{ kind: 'exception', level: 'error', text: 'bad `token` | pipe', stackFrames: [] }],
      latestSnapshot: { globals: { count: 1, globals: [{ key: 'undefKey', type: 'undefined', preview: undefined }] } },
    });
    assert.match(md, /bad 'token' \\\| pipe/);
    assert.match(md, /`undefKey`: `undefined`/);

    const emptyBundle = buildBundleFiles({ session: sampleData.session });
    assert.match(emptyBundle.files.get('dom/initial.html'), /Reload & Record/);
    assert.match(emptyBundle.files.get('dom/rendered.html'), /Rendered DOM HTML was not captured/);
  });

  it('unmasks underlying site script initiator when wrapped by a chrome-extension:// hook', () => {
    const md = generateSummaryMarkdown({
      session: sampleData.session,
      requests: [
        {
          requestId: 'req-ext-wrap',
          url: 'https://rr5.googlevideo.com/videoplayback?id=1',
          method: 'POST',
          status: 200,
          resourceType: 'Fetch',
          mimeType: 'application/octet-stream',
          isThirdParty: true,
          tags: ['xhr/fetch', 'media-api'],
          initiator: {
            type: 'script',
            url: 'chrome-extension://mnjggcdmjocbbbhaepdhchncahnbgone/js/document.js',
            stack: [
              { functionName: 'fetch', url: 'chrome-extension://mnjggcdmjocbbbhaepdhchncahnbgone/js/document.js', lineNumber: 1, columnNumber: 100 },
              { functionName: 'loadChunk', url: 'https://www.youtube.com/s/player/base.js', lineNumber: 444, columnNumber: 12 },
            ],
          },
        },
      ],
    });
    assert.match(md, /https:\/\/www\.youtube\.com\/s\/player\/base\.js:444:12/);
    assert.doesNotMatch(md, /mnjggcdmjocbbbhaepdhchncahnbgone/);
  });
});
