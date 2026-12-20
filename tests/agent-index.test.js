import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildBundleFiles } from '../src/sidepanel/exporter.js';
import {
  fnv64Hex,
  inferUnpackedExtension,
  extractGqlOperationNames,
} from '../src/shared/agent-index.js';

function makeJwt(payloadObj, headerObj = { alg: 'HS256', typ: 'JWT' }) {
  const b64u = (obj) =>
    Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
  return `${b64u(headerObj)}.${b64u(payloadObj)}.sig_test_123`;
}

describe('agent-index.js & AI exploration bundle artifacts', () => {
  it('computes deterministic fnv64Hex hashes, infers unpacked extensions, and extracts GraphQL operation names', () => {
    const h1 = fnv64Hex('var a = 1;');
    assert.match(h1, /^[0-9a-f]{16}$/);
    assert.equal(h1, fnv64Hex('var a = 1;'));
    assert.notEqual(h1, fnv64Hex('var a = 2;'));

    assert.equal(inferUnpackedExtension('{"ok":true}'), 'json');
    assert.equal(inferUnpackedExtension('<script>alert(1)</script>'), 'html');
    assert.equal(inferUnpackedExtension('var vm = () => {};'), 'js');

    const gqlBody = JSON.stringify([
      { operationName: 'PlaybackAccessToken', variables: {} },
      { operationName: 'AdRequestHandling', variables: {} },
      { operationName: 'PlaybackAccessToken', variables: {} },
    ]);
    assert.deepEqual(extractGqlOperationNames(gqlBody), [
      'PlaybackAccessToken',
      'AdRequestHandling',
    ]);
    assert.deepEqual(extractGqlOperationNames('not json'), []);
  });

  it('exports full unpacked blobs, enriched requests.jsonl, decoded-tokens.jsonl, timeline.jsonl, and INDEX.json', () => {
    const radsJwt = makeJwt({
      iss: 'GrandDAds',
      is_stitched: true,
      duration: 180,
      broadcaster: '427632467',
    });
    const capJwt = makeJwt({
      f: 2,
      n: 'ef9ce451dc7caffb8d3766d659199077',
      exp: 1797379639151,
    });
    const adVerificationsB64 = Buffer.from(
      JSON.stringify({
        Verification: [
          {
            vendor: 'doubleverify.com-omid',
            JavaScriptResource: [{ URI: 'https://www.twitch.tv/r/ts/' }],
          },
        ],
      }),
      'utf8',
    ).toString('base64');
    const fpB64 = Buffer.from(
      JSON.stringify({ vv: 'Google Inc. (NVIDIA RTX 4090)', tz: 'America/New_York' }),
      'utf8',
    ).toString('base64');

    const m3u8Hash = 'aaaa1111222233334444555566667777888899990000aaaabbbbccccddddeeee';
    const scriptHash = 'bbbb1111222233334444555566667777888899990000aaaabbbbccccddddeeee';
    const m3u8Content = [
      '#EXTM3U',
      `#EXT-X-DATERANGE:ID="stitched-ad-1",CLASS="twitch-stitched-ad",X-TV-TWITCH-AD-RADS-TOKEN="${radsJwt}",X-TV-TWITCH-AD-ADVERIFICATIONS="${adVerificationsB64}"`,
      '#EXT-X-DISCONTINUITY',
    ].join('\n');

    const vmPayload =
      'var _vm = ["stagehand","__kernelEventInjected"];' + '/*x*/'.repeat(650);

    const bundle = buildBundleFiles({
      session: {
        id: 'sess_agent_1',
        hostname: 'www.twitch.tv',
        initialHostname: 'www.twitch.tv',
        url: 'https://www.twitch.tv/streamer',
        initialUrl: 'https://www.twitch.tv/',
        finalUrl: 'https://heroora.com/arrow.html',
        finalHostname: 'heroora.com',
        topNavigations: [
          {
            fromHost: 'www.twitch.tv',
            toHost: 'heroora.com',
            toUrl: 'https://heroora.com/arrow.html',
            timestamp: 1700000005000,
          },
        ],
        startedAt: 1700000000000,
        endedAt: 1700000010000,
        status: 'completed',
        options: { mainHooks: true },
      },
      requests: [
        // GraphQL POST with operationName and Set-Cookie
        {
          requestId: 'r-gql',
          url: 'https://gql.twitch.tv/gql',
          method: 'POST',
          status: 200,
          resourceType: 'Fetch',
          mimeType: 'application/json',
          isThirdParty: false,
          tags: ['xhr/fetch'],
          wallTime: 1700000001,
          postData: JSON.stringify([{ operationName: 'PlaybackAccessToken', variables: {} }]),
          responseHeaders: { 'Set-Cookie': 'server_session_id=abc123; Path=/; SameSite=None; Secure' },
          initiator: { url: 'https://assets.twitch.tv/app.js', stack: [] },
        },
        // Cap.js redeem POST containing a JWT in request body
        {
          requestId: 'r-cap',
          url: 'https://edge.catflix.mov/cap/abc/redeem',
          method: 'POST',
          status: 429,
          resourceType: 'Fetch',
          mimeType: 'application/json',
          isThirdParty: true,
          tags: ['xhr/fetch'],
          wallTime: 1700000002,
          postData: JSON.stringify({ token: capJwt }),
          initiator: { url: 'https://catflix.mov/vendor/cap.js', stack: [] },
        },
        // Tracker query param carrying base64 WebGL fingerprint JSON (sent twice -> count: 2)
        {
          requestId: 'r-fp-1',
          url: `https://tort.excuditcycle.cfd/0/abc?ck9=${encodeURIComponent(fpB64)}`,
          method: 'GET',
          status: 200,
          resourceType: 'Fetch',
          mimeType: 'text/plain',
          isThirdParty: true,
          tags: ['xhr/fetch'],
          wallTime: 1700000003,
          initiator: { stack: [{ url: 'https://vh.atheizeparts.com/loader.js', lineNumber: 1, columnNumber: 1 }] },
        },
        {
          requestId: 'r-fp-2',
          url: `https://tort.excuditcycle.cfd/0/abc?ck9=${encodeURIComponent(fpB64)}`,
          method: 'GET',
          status: 200,
          resourceType: 'Fetch',
          mimeType: 'text/plain',
          isThirdParty: true,
          tags: ['xhr/fetch'],
          wallTime: 1700000003.5,
          initiator: { stack: [{ url: 'https://vh.atheizeparts.com/loader.js', lineNumber: 1, columnNumber: 1 }] },
        },
        // Manifest containing stitched ad tags + embedded JWT + base64 OMID JSON
        {
          requestId: 'r-m3u8',
          url: 'https://use22.playlist.ttvnw.net/v1/playlist/ad.m3u8',
          method: 'GET',
          status: 200,
          resourceType: 'Fetch',
          mimeType: 'application/vnd.apple.mpegurl',
          isThirdParty: true,
          tags: ['xhr/fetch', 'manifest'],
          wallTime: 1700000004,
          bodyHash: m3u8Hash,
        },
        // Static image and HLS video chunk: must be excluded from timeline.jsonl
        {
          requestId: 'r-img',
          url: 'https://static-cdn.jtvnw.net/avatar.png',
          method: 'GET',
          status: 200,
          resourceType: 'Image',
          mimeType: 'image/png',
          isThirdParty: true,
          tags: [],
          wallTime: 1700000004.2,
        },
        {
          requestId: 'r-seg',
          url: 'https://c525025a590b.j.cloudfront.hls.ttvnw.net/v1/segment/chunk1.ts',
          method: 'GET',
          status: 200,
          resourceType: 'Fetch',
          mimeType: 'video/mp2t',
          isThirdParty: true,
          tags: ['xhr/fetch', 'media'],
          wallTime: 1700000004.3,
        },
      ],
      bodiesByHash: new Map([
        [m3u8Hash, { hash: m3u8Hash, ext: 'm3u8', content: m3u8Content, size: m3u8Content.length }],
        [scriptHash, { hash: scriptHash, ext: 'js', content: 'console.log(1);', size: 15 }],
      ]),
      scripts: [
        { scriptId: 's1', url: 'https://assets.twitch.tv/app.js', hash: scriptHash, length: 15 },
      ],
      events: [
        // Two identical unpacked events with fullText -> deduplicated into one blob file
        {
          kind: 'hook',
          hookType: 'unpack_text_decoder',
          timestamp: 1700000002500,
          data: {
            api: 'TextDecoder.decode',
            length: vmPayload.length,
            preview: vmPayload.slice(0, 120),
            fullText: vmPayload,
            fullTruncated: false,
            stack: ['at decode (https://catflix.mov/vendor/cap.js:12:4)'],
          },
        },
        {
          kind: 'hook',
          hookType: 'unpack_text_decoder',
          timestamp: 1700000002600,
          data: {
            api: 'TextDecoder.decode',
            length: vmPayload.length,
            preview: vmPayload.slice(0, 120),
            fullText: vmPayload,
            fullTruncated: false,
            stack: ['at decode (https://catflix.mov/vendor/cap.js:12:4)'],
          },
        },
        {
          kind: 'target',
          action: 'attached',
          childSessionId: 'ifr-1',
          targetType: 'iframe',
          url: 'https://s.amazon-adsystem.com/iui3',
          timestamp: 1700000001500,
        },
        // Duplicate audit issue -> emitted once in timeline.jsonl
        { kind: 'audit', code: 'BounceTrackingIssue', summary: 'sites=woolderstrolld.qpon', timestamp: 1700000006000 },
        { kind: 'audit', code: 'BounceTrackingIssue', summary: 'sites=woolderstrolld.qpon', timestamp: 1700000006100 },
      ],
    });

    // 1. Full unpacked blob deduplicated and stripped from JSONL logs
    const blobKeys = Array.from(bundle.files.keys()).filter((k) => k.startsWith('runtime/unpacked-blobs/'));
    assert.equal(blobKeys.length, 1);
    assert.match(blobKeys[0], /^runtime\/unpacked-blobs\/[0-9a-f]{12}\.js$/);
    assert.equal(bundle.files.get(blobKeys[0]), vmPayload);

    const unpackedLines = bundle.files.get('runtime/unpacked.jsonl').trim().split('\n').map(JSON.parse);
    assert.equal(unpackedLines.length, 2);
    assert.equal(unpackedLines[0].data.blobFile, blobKeys[0]);
    assert.equal(unpackedLines[0].data.fullText, undefined);

    const mutLines = bundle.files.get('dom/mutations.jsonl').trim().split('\n').map(JSON.parse);
    assert.equal(mutLines[0].data.blobFile, blobKeys[0]);
    assert.equal(mutLines[0].data.fullText, undefined);

    // 2. Enriched network/requests.jsonl
    const reqLines = bundle.files.get('network/requests.jsonl').trim().split('\n').map(JSON.parse);
    const gqlReq = reqLines.find((r) => r.id === 'r-gql');
    assert.equal(gqlReq.ts, 1700000001000);
    assert.deepEqual(gqlReq.gqlOps, ['PlaybackAccessToken']);
    assert.deepEqual(gqlReq.setCookies, ['server_session_id']);
    assert.match(gqlReq.reqBodyPreview, /PlaybackAccessToken/);

    const m3u8Req = reqLines.find((r) => r.id === 'r-m3u8');
    assert.equal(m3u8Req.bodyFile, 'network/bodies/aaaa11112222.m3u8');

    // 3. runtime/decoded-tokens.jsonl
    assert.ok(bundle.files.has('runtime/decoded-tokens.jsonl'));
    const tokens = bundle.files.get('runtime/decoded-tokens.jsonl').trim().split('\n').map(JSON.parse);
    assert.ok(tokens.some((t) => t.tokenType === 'jwt' && t.field === 'X-TV-TWITCH-AD-RADS-TOKEN' && t.decoded.payload.iss === 'GrandDAds'));
    assert.ok(tokens.some((t) => t.tokenType === 'jwt' && t.sourceKind === 'post_body' && t.decoded.payload.n === 'ef9ce451dc7caffb8d3766d659199077'));
    assert.ok(tokens.some((t) => t.tokenType === 'base64_json' && t.field === 'X-TV-TWITCH-AD-ADVERIFICATIONS' && t.decoded.Verification[0].vendor === 'doubleverify.com-omid'));
    const fpTok = tokens.find((t) => t.tokenType === 'base64_json' && t.field === 'ck9');
    assert.ok(fpTok);
    assert.equal(fpTok.count, 2);
    assert.match(fpTok.decoded.vv, /RTX 4090/);

    // 4. runtime/timeline.jsonl sorted chronologically, excludes static assets/chunks, dedupes audits
    assert.ok(bundle.files.has('runtime/timeline.jsonl'));
    const timeline = bundle.files.get('runtime/timeline.jsonl').trim().split('\n').map(JSON.parse);
    for (let i = 1; i < timeline.length; i += 1) {
      assert.ok(timeline[i].ts >= timeline[i - 1].ts, 'timeline must be sorted ascending by ts');
    }
    assert.ok(timeline.some((e) => e.kind === 'nav' && e.toHost === 'heroora.com'));
    assert.ok(timeline.some((e) => e.kind === 'target' && e.childSessionId === 'ifr-1'));
    assert.ok(timeline.some((e) => e.kind === 'req' && e.bodyFile === 'network/bodies/aaaa11112222.m3u8'));
    assert.ok(timeline.some((e) => e.kind === 'hook' && e.blobFile === blobKeys[0]));
    assert.equal(timeline.filter((e) => e.kind === 'audit' && e.code === 'BounceTrackingIssue').length, 1);
    assert.ok(!timeline.some((e) => e.kind === 'req' && String(e.url).includes('avatar.png')));
    assert.ok(!timeline.some((e) => e.kind === 'req' && String(e.url).includes('chunk1.ts')));

    // 5. Root README.md & INDEX.json
    assert.ok(bundle.files.has('README.md'));
    assert.match(bundle.files.get('README.md'), /Start with `INDEX\.json`\./);
    assert.ok(bundle.files.has('INDEX.json'));
    const index = JSON.parse(bundle.files.get('INDEX.json'));
    const readmeEntry = index.files.find((f) => f.path === 'README.md');
    assert.ok(readmeEntry && readmeEntry.lines > 0 && readmeEntry.bytes > 0);
    assert.equal(index.schemaVersion, 1);
    assert.equal(index.quickStart.decodedTokens, 'runtime/decoded-tokens.jsonl');
    assert.equal(index.quickStart.chronologicalTimeline, 'runtime/timeline.jsonl');
    assert.equal(index.collections.bodies.count, 1);
    assert.equal(index.collections.scripts.count, 1);
    assert.equal(index.collections.unpackedBlobs.count, 1);
    assert.deepEqual(index.highlights.ssaiAdManifestFiles, ['network/bodies/aaaa11112222.m3u8']);
    assert.equal(index.highlights.unpackedBlobFiles[0].file, blobKeys[0]);
    assert.equal(index.highlights.topNavigations.length, 1);
    const reqEntry = index.files.find((f) => f.path === 'network/requests.jsonl');
    assert.ok(reqEntry && reqEntry.lines === 7 && reqEntry.bytes > 0);
  });

  it('surfaces blockedRequests with initiators and trims unpackedBlobFiles to top 5 with API counts in INDEX.json', () => {
    const bundle = buildBundleFiles({
      session: {
        id: 'sess-plex-idx',
        url: 'https://watch.plex.tv/',
        hostname: 'watch.plex.tv',
        initialHostname: 'watch.plex.tv',
        startedAt: 1700000000000,
        endedAt: 1700000005000,
        status: 'completed',
      },
      requests: [
        {
          requestId: 'b1',
          url: 'https://imasdk.googleapis.com/js/sdkloader/ima3.js',
          method: 'GET',
          resourceType: 'Script',
          failed: true,
          errorText: 'net::ERR_BLOCKED_BY_CLIENT',
          initiator: {
            stack: [{ url: 'https://watch.plex.tv/_next/static/chunks/0z0.js', lineNumber: 0, columnNumber: 206467 }],
          },
        },
        {
          requestId: 'b2',
          url: 'https://doubleclick.com/',
          method: 'HEAD',
          resourceType: 'Fetch',
          failed: true,
          errorText: 'net::ERR_BLOCKED_BY_CLIENT',
          initiator: {
            stack: [
              { url: '__devtools_re_collector_internal__/main-hooks.js', lineNumber: 10, columnNumber: 2 },
              { url: 'https://watch.plex.tv/_next/static/chunks/0e64.js', lineNumber: 0, columnNumber: 24891 },
            ],
          },
        },
        {
          requestId: 'b3',
          url: 'https://doubleclick.com/',
          method: 'HEAD',
          resourceType: 'Fetch',
          failed: true,
          errorText: 'net::ERR_BLOCKED_BY_CLIENT',
          initiator: {
            stack: [{ url: 'https://watch.plex.tv/_next/static/chunks/0e64.js', lineNumber: 0, columnNumber: 24891 }],
          },
        },
        {
          requestId: 'b4',
          url: 'https://images.plex.tv/poster.jpg',
          method: 'GET',
          resourceType: 'Image',
          failed: true,
          errorText: 'net::ERR_ABORTED',
        },
      ],
      events: [
        { kind: 'hook', hookType: 'unpack_text_decoder', data: { api: 'TextDecoder.decode', fullText: '{"a":1}' } },
        { kind: 'hook', hookType: 'unpack_text_decoder', data: { api: 'TextDecoder.decode', fullText: '{"b":22}' } },
        { kind: 'hook', hookType: 'unpack_text_decoder', data: { api: 'TextDecoder.decode', fullText: '{"c":333}' } },
        { kind: 'hook', hookType: 'unpack_text_decoder', data: { api: 'TextDecoder.decode', fullText: '{"d":4444}' } },
        {
          kind: 'hook',
          hookType: 'unpack_atob',
          data: {
            api: 'atob',
            fullText: `var payload = "${'x'.repeat(200)}";`,
            stack: ['at https://watch.plex.tv/boot.js:12:5'],
          },
        },
        {
          kind: 'hook',
          hookType: 'unpack_blob_url',
          data: {
            api: 'URL.createObjectURL',
            fullText: `function workerMain() { return "${'y'.repeat(100)}"; }`,
          },
        },
      ],
    });

    const index = JSON.parse(bundle.files.get('INDEX.json'));

    // blockedRequests highlights surface ima3.js and deduplicated HEAD doubleclick.com, skipping ERR_ABORTED image
    assert.equal(index.highlights.blockedRequests.length, 2);
    const dc = index.highlights.blockedRequests.find((r) => r.url === 'https://doubleclick.com/');
    assert.ok(dc);
    assert.equal(dc.method, 'HEAD');
    assert.equal(dc.count, 2);
    assert.equal(dc.initiator, 'https://watch.plex.tv/_next/static/chunks/0e64.js:0:24891');
    const ima = index.highlights.blockedRequests.find((r) => r.url.includes('ima3.js'));
    assert.ok(ima);
    assert.equal(ima.initiator, 'https://watch.plex.tv/_next/static/chunks/0z0.js:0:206467');

    // unpackedBlobsByApi summarizes all 6 blobs; unpackedBlobFiles capped at 5 prioritizing .js over .json
    assert.deepEqual(index.highlights.unpackedBlobsByApi, {
      'TextDecoder.decode': 4,
      atob: 1,
      'URL.createObjectURL': 1,
    });
    assert.equal(index.highlights.unpackedBlobFiles.length, 5);
    assert.ok(index.highlights.unpackedBlobFiles[0].file.endsWith('.js'));
    assert.equal(index.highlights.unpackedBlobFiles[0].api, 'atob');
    assert.equal(index.highlights.unpackedBlobFiles[0].caller, 'https://watch.plex.tv/boot.js');
    assert.ok(index.highlights.unpackedBlobFiles[1].file.endsWith('.js'));
    assert.equal(index.highlights.unpackedBlobFiles[1].api, 'URL.createObjectURL');
  });
});
