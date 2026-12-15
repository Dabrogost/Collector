import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  getHostname,
  getRegistrableDomain,
  isThirdParty,
  shouldCaptureBody,
  inferExtension,
  classifyRequestTags,
  isMediaOrManifestRequest,
  analyzeScriptObfuscation,
} from '../src/shared/classify.js';

describe('classify.js', () => {
  it('extracts hostnames including blob URLs and rejects non-network schemes', () => {
    assert.equal(getHostname('https://CDN.Example.COM/app.js'), 'cdn.example.com');
    assert.equal(getHostname('blob:https://player.example.org/1234-5678'), 'player.example.org');
    assert.equal(getHostname('data:text/plain;base64,SGVsbG8='), '');
    assert.equal(getHostname('about:blank'), '');
    assert.equal(getHostname('not a url'), '');
  });

  it('computes registrable eTLD+1 domain heuristic', () => {
    assert.equal(getRegistrableDomain('sub.a.example.com'), 'example.com');
    assert.equal(getRegistrableDomain('cdn.media.bbc.co.uk'), 'bbc.co.uk');
    assert.equal(getRegistrableDomain('127.0.0.1'), '127.0.0.1');
    assert.equal(getRegistrableDomain('localhost'), 'localhost');
  });

  it('identifies first-party vs third-party requests', () => {
    assert.equal(isThirdParty('https://cdn.example.com/main.js', 'www.example.com'), false);
    assert.equal(isThirdParty('https://static.bbc.co.uk/a.js', 'www.bbc.co.uk'), false);
    assert.equal(isThirdParty('https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js', 'www.example.com'), true);
    assert.equal(isThirdParty('data:text/javascript,alert(1)', 'www.example.com'), false);
  });

  it('filters captured bodies according to MIME allowlist, media/binary blocklist, manifests, and size', () => {
    assert.equal(
      shouldCaptureBody({ url: 'https://a.com/app.js', mimeType: 'application/javascript; charset=utf-8', sizeBytes: 1024 }),
      true,
    );
    assert.equal(
      shouldCaptureBody({ url: 'https://a.com/master.m3u8?token=abc', mimeType: 'application/vnd.apple.mpegurl', sizeBytes: 2048 }),
      true,
    );
    assert.equal(
      shouldCaptureBody({ url: 'https://a.com/manifest.mpd', mimeType: 'application/dash+xml', sizeBytes: 2048 }),
      true,
    );
    assert.equal(
      shouldCaptureBody({ url: 'https://a.com/seg01.ts', mimeType: 'video/mp2t', sizeBytes: 50_000 }),
      false,
    );
    assert.equal(
      shouldCaptureBody({ url: 'https://a.com/font.woff2', mimeType: 'font/woff2', sizeBytes: 50_000 }),
      false,
    );
    assert.equal(
      shouldCaptureBody({ url: 'https://a.com/hero.webp', mimeType: 'image/webp', sizeBytes: 50_000 }),
      false,
    );
    assert.equal(
      shouldCaptureBody({ url: 'https://a.com/huge.js', mimeType: 'application/javascript', sizeBytes: 4 * 1024 * 1024 }),
      false,
    );
    assert.equal(
      shouldCaptureBody({
        url: 'https://a.com/custom.bin',
        mimeType: 'application/octet-stream',
        sizeBytes: 1024,
        skipBinaryMedia: false,
      }),
      true,
    );
  });

  it('infers file extensions accurately', () => {
    assert.equal(inferExtension('application/vnd.apple.mpegurl', 'https://cdn.example/live'), 'm3u8');
    assert.equal(inferExtension('application/dash+xml', 'https://cdn.example/stream'), 'mpd');
    assert.equal(inferExtension('application/json; charset=utf-8', 'https://api.example/config'), 'json');
    assert.equal(inferExtension('text/javascript', 'https://cdn.example/a.js'), 'js');
    assert.equal(inferExtension('text/html', 'https://example.com/'), 'html');
  });

  it('tags ad/tracker keywords, manifests, scripts, XHR/fetch, and media API endpoints', () => {
    const adTags = classifyRequestTags({
      url: 'https://securepubads.g.doubleclick.net/tag/js/gpt.js',
      mimeType: 'application/javascript',
      resourceType: 'Script',
    });
    assert.ok(adTags.includes('script'));
    assert.ok(adTags.includes('ad/tracker-keyword'));

    const mediaApiTags = classifyRequestTags({
      url: 'https://api.example.com/v1/playback/playlist?id=99',
      mimeType: 'application/json',
      resourceType: 'Fetch',
    });
    assert.ok(mediaApiTags.includes('xhr/fetch'));
    assert.ok(mediaApiTags.includes('media-api'));
    assert.equal(isMediaOrManifestRequest({ url: 'https://api.example.com/v1/playback/playlist', tags: mediaApiTags }), true);

    const hlsTags = classifyRequestTags({
      url: 'https://cdn.example.com/hls/index.m3u8',
      mimeType: 'application/vnd.apple.mpegurl',
      resourceType: 'XHR',
    });
    assert.ok(hlsTags.includes('manifest'));
    assert.equal(isMediaOrManifestRequest({ url: 'https://cdn.example.com/hls/index.m3u8', tags: hlsTags }), true);

    // Regression: XHR 204 beacons with text/html MIME or ?video_id= query params must not be tagged document/media-api
    const qoeTags = classifyRequestTags({
      url: 'https://www.youtube.com/api/stats/qoe?video_id=abc&source=youtube',
      mimeType: 'text/html',
      resourceType: 'XHR',
    });
    assert.ok(!qoeTags.includes('document'));
    assert.ok(!qoeTags.includes('media-api'));

    const pageadTags = classifyRequestTags({
      url: 'https://www.youtube.com/pagead/interaction/?source=youtube&video=1',
      mimeType: 'text/html',
      resourceType: 'XHR',
    });
    assert.ok(!pageadTags.includes('media-api'));
    assert.ok(pageadTags.includes('ad/tracker-keyword'));

    const playerTags = classifyRequestTags({
      url: 'https://www.youtube.com/youtubei/v1/player?prettyPrint=false',
      mimeType: 'application/json',
      resourceType: 'Fetch',
    });
    assert.ok(playerTags.includes('media-api'));

    const playbackTags = classifyRequestTags({
      url: 'https://rr5.googlevideo.com/videoplayback?expire=123',
      mimeType: 'application/octet-stream',
      resourceType: 'Fetch',
    });
    assert.ok(playbackTags.includes('media-api'));

    const webmanifestTags = classifyRequestTags({
      url: 'https://www.youtube.com/manifest.webmanifest',
      mimeType: 'application/manifest+json',
      resourceType: 'Other',
    });
    assert.ok(!webmanifestTags.includes('media-api'));

    const pwaManifestTags = classifyRequestTags({
      url: 'https://www.redditstatic.com/shreddit/assets/favicon/manifest.json',
      mimeType: 'application/json',
      resourceType: 'Manifest',
    });
    assert.ok(!pwaManifestTags.includes('media-api'));

    const dataScriptTags = classifyRequestTags({
      url: 'data:text/javascript,const adPixel = "track";',
      mimeType: 'text/javascript',
      resourceType: 'Script',
    });
    assert.ok(!dataScriptTags.includes('ad/tracker-keyword'));

    const firstPartyDocAdSlug = classifyRequestTags({
      url: 'https://www.reddit.com/r/Adblock/comments/1yj6b8m/pharmaceutical_ads/',
      mimeType: 'text/html',
      resourceType: 'Document',
      isThirdParty: false,
    });
    assert.ok(!firstPartyDocAdSlug.includes('ad/tracker-keyword'));

    // HLS /v1/segment/<long-base64-containing-ad>.ts must NOT trigger bare "segment" or substring "-ad-" false positive
    const hlsSegmentTags = classifyRequestTags({
      url: 'https://ed42b80a927c.j.cloudfront.hls.ttvnw.net/v1/segment/CpkB6QXc0f7ZZKq0nhUnAy2z-z4K7BXBoyLxeqqMOwhe_ad_NfQkwoay5blVNoGvoVchZVpohVn-b95AU_KmvwUKxLCkA.ts',
      mimeType: 'video/mp2t',
      resourceType: 'Fetch',
      isThirdParty: true,
    });
    assert.ok(!hlsSegmentTags.includes('ad/tracker-keyword'));

    // Real Segment.io analytics must still match
    const segmentCdnTags = classifyRequestTags({
      url: 'https://cdn.segment.com/analytics.js/v1/abc/analytics.min.js',
      mimeType: 'application/javascript',
      resourceType: 'Script',
      isThirdParty: true,
    });
    assert.ok(segmentCdnTags.includes('ad/tracker-keyword'));

    const segmentIoTags = classifyRequestTags({
      url: 'https://api.segment.io/v1/t',
      mimeType: 'application/json',
      resourceType: 'Fetch',
      isThirdParty: true,
    });
    assert.ok(segmentIoTags.includes('ad/tracker-keyword'));
  });

  it('detects script obfuscation signals and computes bounded score', () => {
    const clean = analyzeScriptObfuscation('export function hello() { return "world"; }');
    assert.equal(clean.score, 0);
    assert.deepEqual(clean.signals, []);

    const obf = analyzeScriptObfuscation(
      'var _0x1a2b,_0x3c4d,_0x5e6f,_0x7a8b,_0x9c0d,_0x1111;debugger;' +
        'eval(atob("YWxlcnQoMSk="));' +
        '\\x61\\x62\\x63\\x64\\x65'.repeat(6),
    );
    assert.ok(obf.score >= 60);
    assert.ok(obf.signals.includes('hex_identifiers'));
    assert.ok(obf.signals.includes('encoded_escapes'));
    assert.ok(obf.signals.includes('dynamic_eval'));
    assert.ok(obf.signals.includes('string_decoding'));
    assert.ok(obf.signals.includes('anti_debug_statement'));

    const cff = analyzeScriptObfuscation(
      'function a(){for(var s=10;s!=42;)if(s==10)s=42;}' +
        'function b(){for(var t=5;t!=99;)if(t==5)t=99;}' +
        'function c(){for(var u=1;u!=7;)if(u==1)u=7;}' +
        'eval(atob("MQ=="));',
    );
    assert.ok(cff.signals.includes('control_flow_flattening'));
    assert.ok(cff.score >= 55);
  });
});
