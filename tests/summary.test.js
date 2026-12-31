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
      'INDEX.json',
      'README.md',
      'meta.json',
      'summary.md',
      'dom/initial.html',
      'dom/rendered.html',
      'dom/cdp-tree.json',
      'dom/overlays.json',
      'dom/mutations.jsonl',
      'filters/suggested-rules.txt',
      'network/kill-tree.json',
      'network/requests.har',
      'network/requests.jsonl',
      'network/bodies/111111111111.html',
      'network/bodies/aaaa1111bbbb.xml',
      'network/bodies/bbbb1111bbbb.m3u8',
      'scripts/index.json',
      'scripts/cccc1111bbbb_eval.js',
      'runtime/console.jsonl',
      'runtime/globals.json',
      'runtime/privacy-intel.json',
      'runtime/storage.json',
    ];

    for (const path of expectedPaths) {
      assert.ok(bundle.files.has(path), `Missing expected bundle file: ${path}`);
    }

    const reqLines = bundle.files.get('network/requests.jsonl').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(reqLines.length, 3);
    assert.deepEqual(Object.keys(reqLines[0]), [
      'id',
      'ts',
      'url',
      'method',
      'status',
      'failed',
      'errorText',
      'blockedReason',
      'resourceType',
      'mime',
      'isThirdParty',
      'tags',
      'initiatorStack',
      'bodyHash',
      'bodyFile',
      'hasPostData',
      'postDataSize',
      'targetSessionId',
      'remoteIPAddress',
      'securitySubject',
      'redirectChainLength',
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

  it('collapses repeated media endpoints, flags obfuscated scripts, includes Sections 9-10, and exports screenshot/ws/targets', () => {
    const richData = {
      ...sampleData,
      requests: [
        ...sampleData.requests,
        {
          requestId: 'req-chunk-1',
          url: 'https://cdn.stream.net/videoplayback?range=0-100',
          method: 'POST',
          status: 200,
          resourceType: 'Fetch',
          mimeType: 'application/octet-stream',
          isThirdParty: true,
          tags: ['xhr/fetch', 'media-api'],
          initiator: { type: 'script', url: 'https://video.example.com/player.js', lineNumber: 12, stack: [] },
        },
        {
          requestId: 'req-chunk-2',
          url: 'https://cdn.stream.net/videoplayback?range=101-200',
          method: 'POST',
          status: 200,
          resourceType: 'Fetch',
          mimeType: 'application/octet-stream',
          isThirdParty: true,
          tags: ['xhr/fetch', 'media-api'],
          initiator: { type: 'script', url: 'https://video.example.com/player.js', lineNumber: 12, stack: [] },
        },
      ],
      bodiesByHash: new Map([
        ...sampleData.bodiesByHash,
        ['shot1111222233334444555566667777888899990000aaaabbbbccccddddeeee', { hash: 'shot1111222233334444555566667777888899990000aaaabbbbccccddddeeee', ext: 'webp', content: new Uint8Array([1, 2, 3]), size: 3 }],
      ]),
      scripts: [
        ...sampleData.scripts,
        {
          scriptId: 'sc-obf',
          url: 'https://ads.doubleclick.net/obf.js',
          hash: 'cccc1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
          length: 5000,
          obfuscationScore: 75,
          obfuscationSignals: ['hex_identifiers', 'encoded_escapes', 'dynamic_eval'],
        },
      ],
      events: [
        ...sampleData.events,
        { sessionId: 'sess_sum_1', kind: 'target', action: 'attached', childSessionId: 'child-1', targetType: 'iframe', url: 'https://ads.doubleclick.net/frame.html', timestamp: 1700000003200 },
        { sessionId: 'sess_sum_1', kind: 'ws', wsEvent: 'created', requestId: 'ws-1', url: 'wss://live.example.com/ws', timestamp: 1700000003300 },
        { sessionId: 'sess_sum_1', kind: 'ws', wsEvent: 'frame_received', requestId: 'ws-1', opcode: 1, payload: '{"ad":true}', timestamp: 1700000003400 },
        { sessionId: 'sess_sum_1', kind: 'hook', hookType: 'set_interval', data: { delay: 1000 }, timestamp: 1700000003500 },
        { sessionId: 'sess_sum_1', kind: 'hook', hookType: 'window_open', data: { url: 'https://pop.example/' }, timestamp: 1700000003600 },
      ],
      latestSnapshot: {
        ...sampleData.latestSnapshot,
        screenshotHash: 'shot1111222233334444555566667777888899990000aaaabbbbccccddddeeee',
        screenshotExt: 'webp',
        overlays: {
          ...sampleData.latestSnapshot.overlays,
          scrollLock: { locked: true, html: { overflow: 'hidden' }, body: { overflow: 'hidden' } },
          globalClickListeners: [{ target: 'document', type: 'click', scriptUrl: 'https://ads.doubleclick.net/pop.js' }],
        },
      },
    };

    const md = generateSummaryMarkdown(richData);
    assert.match(md, /\| 2 \| POST \| 200 \| xhr\/fetch, media-api \| `https:\/\/cdn\.stream\.net\/videoplayback/);
    assert.match(md, /### Flagged Obfuscated Scripts/);
    assert.match(md, /\| 75 \| hex_identifiers, encoded_escapes, dynamic_eval \|/);
    assert.match(md, /## 9\. Child Targets, WebSockets & SSE/);
    assert.match(md, /wss:\/\/live\.example\.com\/ws/);
    assert.match(md, /## 10\. Ad-Block Filter & Scriptlet Leads/);
    assert.match(md, /\|\|ads\.doubleclick\.net\^/);
    assert.match(md, /example\.com##html,body:style\(overflow: auto !important\)/);
    assert.match(md, /no-setInterval-if/);
    assert.match(md, /no-window-open-if/);

    const bundle = buildBundleFiles(richData);
    assert.ok(bundle.files.has('dom/screenshot.webp'));
    assert.ok(bundle.files.has('network/websockets.jsonl'));
    assert.ok(bundle.files.has('runtime/targets.json'));
  });

  it('merges OOPIF attached + navigated/updated events so targets.json and summary.md show navigated URLs', () => {
    const data = {
      ...sampleData,
      events: [
        { sessionId: 'sess_sum_1', kind: 'target', action: 'attached', childSessionId: 'child-oopif', targetId: 'tgt-1', targetType: 'iframe', url: '', timestamp: 100 },
        { sessionId: 'sess_sum_1', kind: 'target', action: 'navigated', childSessionId: 'child-oopif', targetType: 'iframe', url: 'https://tpc.googlesyndication.com/sodar/5k7CCto5.html', timestamp: 200 },
      ],
    };
    const md = generateSummaryMarkdown(data);
    assert.match(md, /\*\*Child Targets \(OOPIFs \/ Workers\):\*\* 1/);
    assert.match(md, /https:\/\/tpc\.googlesyndication\.com\/sodar\/5k7CCto5\.html/);

    const bundle = buildBundleFiles(data);
    const targets = JSON.parse(bundle.files.get('runtime/targets.json'));
    assert.equal(targets.length, 1);
    assert.equal(targets[0].url, 'https://tpc.googlesyndication.com/sodar/5k7CCto5.html');
  });

  it('unmasks internal MAIN-world hook frames, separates blocked vs unblocked ad leads, and sorts dynamic scripts by size', () => {
    const data = {
      session: sampleData.session,
      requests: [
        {
          requestId: 'req-blocked-ad',
          url: 'https://googleads.g.doubleclick.net/pagead/id?x=1',
          method: 'GET',
          status: null,
          failed: true,
          errorText: 'net::ERR_BLOCKED_BY_CLIENT',
          blockedReason: 'other',
          resourceType: 'XHR',
          isThirdParty: true,
          tags: ['xhr/fetch', 'ad/tracker-keyword'],
          initiator: {
            type: 'script',
            url: '__devtools_re_collector_internal__/main-hooks.js',
            stack: [
              { functionName: 'fetch', url: '__devtools_re_collector_internal__/main-hooks.js', lineNumber: 201, columnNumber: 25 },
              { functionName: 'sendAd', url: 'https://video.example.com/app.js', lineNumber: 88, columnNumber: 4 },
            ],
          },
        },
        {
          requestId: 'req-leaked-ad',
          url: 'https://www.google.com/pagead/lvz?evtid=123',
          method: 'GET',
          status: 200,
          failed: false,
          resourceType: 'Image',
          isThirdParty: true,
          tags: ['ad/tracker-keyword'],
        },
        {
          requestId: 'req-failed-media',
          url: 'https://rr1.googlevideo.com/videoplayback?id=1',
          method: 'GET',
          status: null,
          failed: true,
          errorText: 'net::ERR_TUNNEL_CONNECTION_FAILED',
          resourceType: 'Fetch',
          isThirdParty: true,
          tags: ['xhr/fetch', 'media-api'],
          initiator: {
            type: 'script',
            url: '__devtools_re_collector_internal__/main-hooks.js',
            stack: [
              { functionName: 'fetch', url: '__devtools_re_collector_internal__/main-hooks.js', lineNumber: 201, columnNumber: 25 },
              { functionName: 'fetchChunk', url: 'https://video.example.com/player.js', lineNumber: 320, columnNumber: 9 },
            ],
          },
        },
      ],
      scripts: [
        { scriptId: 's-tiny', url: '', hash: '111111111111', isEval: true, length: 2 },
        { scriptId: 's-big', url: '', hash: '222222222222', isEval: true, length: 65000 },
      ],
      events: [],
    };

    const md = generateSummaryMarkdown(data);
    // Internal hook frame must be unmasked to real site scripts
    assert.doesNotMatch(md, /__devtools_re_collector_internal__/);
    assert.match(md, /https:\/\/video\.example\.com\/player\.js:320:9/);
    assert.match(md, /https:\/\/video\.example\.com\/app\.js/);
    // Media failure shows errorText instead of '-'
    assert.match(md, /\| 1 \| GET \| ERR_TUNNEL_CONNECTION_FAILED \|/);
    // Capture metadata counts blocked and other failed
    assert.match(md, /1 blocked by client, 1 other failed/);
    // Section 10 separates unblocked leak from already-blocked domain
    assert.match(md, /Unblocked Ad\/Tracker Endpoints/);
    assert.match(md, /https:\/\/www\.google\.com\/pagead\/lvz/);
    assert.match(md, /Already Blocked by Client/);
    assert.match(md, /https:\/\/googleads\.g\.doubleclick\.net\/pagead\/id/);
    assert.doesNotMatch(md, /\|\|googleads\.g\.doubleclick\.net\^/);
    assert.match(md, /\|\|www\.google\.com\^/);
    // Section 5 puts largest dynamic script before tiny stub
    assert.ok(md.indexOf('`s-big`') < md.indexOf('`s-tiny`'));

    // requests.jsonl and HAR include failed / errorText / blockedReason
    const bundle = buildBundleFiles(data);
    const reqLines = bundle.files.get('network/requests.jsonl').trim().split('\n').map(JSON.parse);
    const blockedLine = reqLines.find((r) => r.id === 'req-blocked-ad');
    assert.equal(blockedLine.failed, true);
    assert.equal(blockedLine.errorText, 'net::ERR_BLOCKED_BY_CLIENT');
    assert.equal(blockedLine.blockedReason, 'other');

    const har = JSON.parse(bundle.files.get('network/requests.har'));
    const blockedHar = har.log.entries.find((e) => e.request.url.includes('doubleclick'));
    assert.equal(blockedHar._blockedReason, 'other');
  });

  it('deduplicates Section 5 scripts by hash and ignores data:/1P-document URLs in Section 10 ad endpoints', () => {
    const md = generateSummaryMarkdown({
      session: sampleData.session,
      requests: [
        {
          requestId: 'req-blocked',
          url: 'https://id.rlcdn.com/472486.gif',
          method: 'GET',
          status: null,
          failed: true,
          errorText: 'net::ERR_BLOCKED_BY_CLIENT',
          resourceType: 'Image',
          isThirdParty: true,
          tags: ['ad/tracker-keyword'],
        },
        {
          requestId: 'req-data',
          url: 'data:text/javascript,const ads=1;',
          method: 'GET',
          status: 200,
          resourceType: 'Script',
          isThirdParty: false,
          tags: ['script', 'ad/tracker-keyword'],
        },
        {
          requestId: 'req-1p-doc',
          url: 'https://www.reddit.com/r/Adblock/comments/123/pharmaceutical_ads/',
          method: 'GET',
          status: 200,
          resourceType: 'Document',
          isThirdParty: false,
          isMainDocument: true,
          tags: ['document', 'ad/tracker-keyword'],
        },
      ],
      scripts: [
        { scriptId: 's1', url: '', hash: 'aaaa11112222', isEval: true, length: 13645, obfuscationScore: 60, obfuscationSignals: ['dynamic_eval', 'control_flow_flattening'] },
        { scriptId: 's2', url: '', hash: 'aaaa11112222', isEval: true, length: 13645, obfuscationScore: 60, obfuscationSignals: ['dynamic_eval', 'control_flow_flattening'] },
      ],
      events: [],
    });

    assert.doesNotMatch(md, /nulltext\/javascript/);
    assert.doesNotMatch(md, /pharmaceutical_ads/);
    assert.equal((md.match(/`aaaa11112222`/g) || []).length, 2); // once in dynamic table, once in flagged table
  });

  it('renders Section 11 privacy intel, exports runtime/adtech.json + runtime/audits.jsonl, and deduplicates cosmetic selectors', () => {
    const richIntelData = {
      ...sampleData,
      requests: [
        ...sampleData.requests,
        {
          requestId: 'req-cname',
          url: 'https://metrics.video.example.com/e',
          method: 'POST',
          status: 200,
          resourceType: 'XHR',
          isThirdParty: false,
          remoteIPAddress: '198.51.100.5',
          securityDetails: { subjectName: 'cname.eulerian.net', issuer: 'DigiCert', sanList: ['cname.eulerian.net'] },
        },
        {
          requestId: 'req-leak',
          url: 'https://tracker.evil.net/collect?uid=secret_visitor_9988',
          method: 'GET',
          status: 200,
          resourceType: 'Image',
          isThirdParty: true,
          responseHeaders: {
            'Set-Cookie': 'sess_track=xyz; Path=/; SameSite=None; Secure',
          },
        },
        {
          requestId: 'req-dga',
          url: 'https://7.athwartwhoafat.com/player/video.example.com/payload.js',
          method: 'GET',
          status: 200,
          resourceType: 'Script',
          isThirdParty: true,
          tags: ['script'],
          initiator: { url: 'https://video.example.com/player.js', stack: [] },
        },
        {
          requestId: 'req-1p-proxy',
          url: 'https://video.example.com/r/ts/rs/tq-forensics/adforensics_basicv3.js',
          method: 'GET',
          status: 200,
          resourceType: 'Script',
          isThirdParty: false,
          tags: ['script'],
        },
        {
          requestId: 'req-ssai-m3u8',
          url: 'https://cdn.stream.net/hls/live-ad.m3u8',
          method: 'GET',
          status: 200,
          resourceType: 'Fetch',
          mimeType: 'application/vnd.apple.mpegurl',
          isThirdParty: true,
          tags: ['xhr/fetch', 'manifest'],
          bodyHash: 'dddd1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
        },
      ],
      bodiesByHash: new Map([
        ...sampleData.bodiesByHash.entries(),
        [
          'dddd1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
          {
            hash: 'dddd1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
            ext: 'm3u8',
            content: '#EXTM3U\n#EXT-X-DATERANGE:ID="maf-1",CLASS="twitch-maf-ad",X-TTV-MAF-AD-PRIMARY-POD="6"\n',
            size: 80,
          },
        ],
      ]),
      events: [
        ...sampleData.events,
        { kind: 'audit', code: 'BounceTrackingIssue', summary: 'sites=tracker.evil.net', timestamp: 1700000003700 },
        {
          kind: 'hook',
          hookType: 'fp_canvas',
          targetSessionId: 'child-1',
          frameUrl: 'https://tracker.evil.net/frame.html',
          data: { api: 'canvas.toDataURL', stack: ['at f (https://tracker.evil.net/fp.js:10:2)'] },
          timestamp: 1700000003800,
        },
        {
          kind: 'hook',
          hookType: 'unpack_atob',
          data: { api: 'atob', length: 90, preview: 'https://7.athwartwhoafat.com/player/video.example.com/', stack: ['at a (https://video.example.com/player.js:2:1)'] },
          timestamp: 1700000003850,
        },
        {
          kind: 'hook',
          hookType: 'bait_probe',
          data: { api: 'getComputedStyle', tag: 'div', id: 'adsbox', stack: ['at b (https://video.example.com/ab.js:22:4)'] },
          timestamp: 1700000003900,
        },
      ],
      latestSnapshot: {
        ...sampleData.latestSnapshot,
        overlays: {
          ...sampleData.latestSnapshot.overlays,
          candidates: [
            ...sampleData.latestSnapshot.overlays.candidates,
            {
              tag: 'div',
              selector: '#paywall-modal',
              reasons: ['fixed_high_z', 'ad_overlay_keyword'],
              computed: { position: 'fixed', zIndex: '9999' },
              rect: { viewportCoverageRatio: 0.6 },
            },
          ],
          trackingElements: {
            pixels: [{ src: 'https://tracker.evil.net/1x1.gif', width: 1, height: 1 }],
            hiddenIframes: [],
            preconnects: [],
          },
        },
        storage: {
          cookies: [{ name: 'vid', value: 'secret_visitor_9988' }],
          localStorage: { items: {} },
          sessionStorage: { items: {} },
        },
        adtech: {
          detectedTrackers: [{ name: 'pbjs', type: 'object' }, { name: 'googletag', type: 'object' }],
          prebid: { version: 'v9.53.2', adUnitCount: 2, bidResponseCount: 3, bidders: ['rubicon', 'appnexus'], userIds: ['id5-sync.com'] },
          consent: { tcf: { cmpId: 10, gdprApplies: true, vendorConsentCount: 42 } },
        },
      },
    };

    const bundle = buildBundleFiles(richIntelData);
    assert.ok(bundle.files.has('filters/suggested-rules.txt'));
    assert.ok(bundle.files.has('network/kill-tree.json'));
    assert.ok(bundle.files.has('runtime/privacy-intel.json'));
    assert.ok(bundle.files.has('runtime/adtech.json'));
    assert.ok(bundle.files.has('runtime/audits.jsonl'));
    assert.ok(bundle.files.has('runtime/unpacked.jsonl'));

    const md = bundle.files.get('summary.md');
    assert.match(md, /## 11\. Fingerprinting, Tracking & Privacy Intelligence/);
    assert.match(md, /incl\. 1 in cross-origin iframes/);
    assert.match(md, /### Rotating \/ DGA Ad-Recovery Domains/);
    assert.match(md, /7\.athwartwhoafat\.com/);
    assert.match(md, /### First-Party Ad-Proxy & Bounce Endpoints/);
    assert.match(md, /\/r\/ts\//);
    assert.match(md, /### HLS \/ DASH SSAI & MAF Ad Markers/);
    assert.match(md, /twitch-maf-ad/);
    assert.match(md, /### Runtime Unpacked Payloads & Workers/);
    assert.match(md, /Prebid\.js v9\.53\.2:/);
    assert.match(md, /https:\/\/tracker\.evil\.net\/fp\.js/);
    assert.match(md, /https:\/\/video\.example\.com\/ab\.js/);
    assert.match(md, /metrics\.video\.example\.com/);
    assert.match(md, /secret_visitor_9988/);
    assert.match(md, /BounceTrackingIssue/);
    assert.match(md, /maxAge=session\)/);
    assert.doesNotMatch(md, /maxAge=sessiond/);
    assert.match(md, /## 12\. Root-Cause Kill Tree & Generated Rules/);
    assert.match(md, /https:\/\/video\.example\.com\/player\.js/);
    // Duplicate cosmetic selector should appear only once
    assert.equal((md.match(/example\.com###paywall-modal/g) || []).length, 1);

    // Cross-origin top-frame hijack navigation renders in Section 1 while keeping initialHostname
    const hijackMd = generateSummaryMarkdown({
      session: {
        ...sampleData.session,
        hostname: 'catflix.mov',
        initialHostname: 'catflix.mov',
        finalHostname: 'heroora.com',
        topNavigations: [
          {
            fromHost: 'catflix.mov',
            toHost: 'heroora.com',
            toUrl: 'https://heroora.com/arrow.html',
            timestamp: 1700000005000,
          },
        ],
      },
      requests: [],
      scripts: [],
      events: [],
    });
    assert.match(hijackMd, /# RE & Ad-Block Summary: catflix\.mov/);
    assert.match(hijackMd, /\*\*Cross-Origin Top-Frame Redirects \(1\):\*\* `catflix\.mov` -> `https:\/\/heroora\.com\/arrow\.html`/);
  });

  it('includes run label, hook mode, and adSlotAudit in meta.json, timestampSegment, and summary.md', () => {
    const bundle = buildBundleFiles({
      session: {
        id: 'sess_labeled',
        url: 'https://example.com/',
        hostname: 'example.com',
        initialHostname: 'example.com',
        label: 'filtered',
        startedAt: Date.UTC(2026, 4, 1, 12, 0, 0),
        endedAt: Date.UTC(2026, 4, 1, 12, 0, 10),
        status: 'completed',
        options: { mainHooks: true, deepHooks: false },
      },
      requests: [],
      scripts: [],
      events: [],
      latestSnapshot: {
        overlays: {
          adSlotAudit: {
            bodyVisible: true,
            adoptedStyleSheetCount: 3,
            visibleCount: 1,
            collapsedCount: 4,
            visibleSamples: [{ selector: '#banner', width: 300, height: 250, display: 'block' }],
            collapsedSamples: [{ selector: '.ad-slot', display: 'none' }],
          },
        },
      },
      sanitize: false,
    });
    assert.match(bundle.timestampSegment, /_filtered$/);
    const meta = JSON.parse(bundle.files.get('meta.json'));
    assert.equal(meta.label, 'filtered');
    const md = bundle.files.get('summary.md');
    assert.match(md, /\*\*Run Label:\*\* `filtered`/);
    assert.match(md, /\*\*MAIN-world Hooks:\*\* Enabled \(Light\)/);
    assert.match(md, /\*\*Ad-Slot Visibility Audit:\*\* 1 visible, 4 collapsed \(body visible: yes, adopted stylesheets: 3\)/);
  });
});
