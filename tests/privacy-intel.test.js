import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  extractCallerScriptFromStack,
  parseSetCookieEntries,
  analyzePrivacyAndTracking,
} from '../src/shared/privacy-intel.js';

describe('privacy-intel.js', () => {
  it('extracts top real page script from stack lines skipping internal and extension wrappers', () => {
    const stack = [
      'Error',
      '    at Object.apply (__devtools_re_collector_internal__/main-hooks.js:120:15)',
      '    at HTMLCanvasElement.wrap (chrome-extension://abcdef/content.js:42:9)',
      '    at collectFp (https://cdn.example.com/fp.js:310:22)',
      '    at boot (https://site.example.com/app.js:12:3)',
    ];
    assert.equal(extractCallerScriptFromStack(stack), 'https://cdn.example.com/fp.js');
    assert.equal(extractCallerScriptFromStack(stack, true), 'https://cdn.example.com/fp.js:310:22');
  });

  it('parses Set-Cookie entries with SameSite, HttpOnly, Secure, and Max-Age days', () => {
    const entries = parseSetCookieEntries({
      'Set-Cookie':
        '_fbp=fb.1.1234567890abcdef; Path=/; Max-Age=7776000; SameSite=None; Secure; HttpOnly\n' +
        'sess=abc; Path=/; SameSite=Lax',
    });
    assert.equal(entries.length, 2);
    assert.equal(entries[0].name, '_fbp');
    assert.equal(entries[0].sameSite, 'none');
    assert.equal(entries[0].secure, true);
    assert.equal(entries[0].httpOnly, true);
    assert.equal(entries[0].maxAgeDays, 90);
    assert.equal(entries[1].name, 'sess');
    assert.equal(entries[1].sameSite, 'lax');
  });

  it('attributes fingerprinting, Privacy Sandbox, write attribution, sendBeacon, pixels, and bait probes', () => {
    const report = analyzePrivacyAndTracking({
      session: { hostname: 'www.example.com' },
      events: [
        {
          kind: 'hook',
          hookType: 'fp_canvas',
          data: {
            api: 'canvas.toDataURL',
            stack: ['at Proxy (__devtools_re_collector_internal__/main-hooks.js:10:5)', 'at fp (https://tracker.net/fp.js:88:12)'],
          },
        },
        {
          kind: 'hook',
          hookType: 'fp_webgl',
          data: {
            api: 'webgl.getParameter',
            paramName: 'UNMASKED_RENDERER_WEBGL',
            stack: ['at gpu (https://tracker.net/fp.js:95:7)'],
          },
        },
        {
          kind: 'hook',
          hookType: 'ps_topics',
          data: {
            api: 'document.browsingTopics',
            stack: ['at run (https://ad.doubleclick.net/topics.js:12:4)'],
          },
        },
        {
          kind: 'hook',
          hookType: 'cookie_write',
          data: {
            name: '_ga',
            sameSite: 'lax',
            valuePreview: 'GA1.2.9988776655',
            stack: ['at ga (https://www.googletagmanager.com/gtag/js:5:10)'],
          },
        },
        {
          kind: 'hook',
          hookType: 'storage_write',
          data: {
            area: 'localStorage',
            key: '_uid2_token',
            valuePreview: 'uid2-secret-value',
            stack: ['at saveId (https://www.example.com/bundle.js:200:3)'],
          },
        },
        {
          kind: 'hook',
          hookType: 'send_beacon',
          data: {
            url: 'https://collector.tracker.net/log',
            dataPreview: '{"event":"view"}',
            stack: ['at ping (https://tracker.net/fp.js:150:8)'],
          },
        },
        {
          kind: 'hook',
          hookType: 'bait_probe',
          data: {
            api: 'getComputedStyle',
            tag: 'div',
            id: 'adsbox',
            className: 'pub_300x250',
            stack: ['at check (https://www.example.com/antiab.js:40:2)'],
          },
        },
      ],
    });

    assert.equal(report.fingerprinting.totalCalls, 3);
    const fpCaller = report.fingerprinting.callers.find((c) => c.script === 'https://tracker.net/fp.js');
    assert.ok(fpCaller);
    assert.equal(fpCaller.count, 2);
    assert.ok(fpCaller.categories.includes('canvas'));
    assert.ok(fpCaller.categories.includes('webgl'));

    const psCaller = report.fingerprinting.callers.find((c) => c.script === 'https://ad.doubleclick.net/topics.js');
    assert.ok(psCaller);
    assert.ok(psCaller.categories.includes('privacy_sandbox'));

    assert.equal(report.writeAttribution.cookieWrites[0].name, '_ga');
    assert.equal(report.writeAttribution.storageWrites[0].key, '_uid2_token');
    assert.equal(report.writeAttribution.beacons[0].kind, 'send_beacon');
    assert.equal(report.antiAdblockProbes[0].callerScript, 'https://www.example.com/antiab.js');
    assert.equal(report.antiAdblockProbes[0].target, '#adsbox');
  });

  it('detects CNAME cloaking via tracker TLS SAN/subject and shared-IP 3P overlap without benign CDN false positives', () => {
    const report = analyzePrivacyAndTracking({
      session: { hostname: 'www.news.com' },
      requests: [
        // CNAME cloaked 1P subdomain whose cert is an Eulerian SAN
        {
          url: 'https://metrics.news.com/collect',
          isThirdParty: false,
          remoteIPAddress: '198.51.100.10',
          securityDetails: {
            subjectName: 'cname.eulerian.net',
            issuer: 'DigiCert',
            sanList: ['*.eulerian.net', 'metrics.news.com'],
          },
        },
        // 1P subdomain sharing IP with blocked 3P tracker
        {
          url: 'https://t.news.com/evt',
          isThirdParty: false,
          remoteIPAddress: '203.0.113.77',
          securityDetails: {
            subjectName: 't.news.com',
            issuer: 'Let\'s Encrypt',
            sanList: ['t.news.com'],
          },
        },
        {
          url: 'https://pixel.adtracker.io/px',
          isThirdParty: true,
          failed: true,
          errorText: 'net::ERR_BLOCKED_BY_CLIENT',
          tags: ['ad/tracker-keyword'],
          remoteIPAddress: '203.0.113.77',
        },
        // Benign CDN 1P subdomain (Fastly SAN, NOT sharing IP with any tracker) must NOT be flagged
        {
          url: 'https://static.news.com/logo.png',
          isThirdParty: false,
          remoteIPAddress: '151.101.1.10',
          securityDetails: {
            subjectName: 'prod.fastly.net',
            issuer: 'GlobalSign',
            sanList: ['*.fastly.net'],
          },
        },
        // Sister CDN (e.g. yimg-like): shares IP with 1P subdomains, 0 blocked, only 1 of 10 ad-tagged -> must NOT be flagged
        {
          url: 'https://edge.news.com/api',
          isThirdParty: false,
          remoteIPAddress: '192.0.2.50',
          securityDetails: { subjectName: '*.news.com', issuer: 'DigiCert', sanList: ['*.news.com'] },
        },
        ...Array.from({ length: 9 }, (_, i) => ({
          url: `https://static-cdn.sister.net/img_${i}.webp`,
          isThirdParty: true,
          tags: [],
          remoteIPAddress: '192.0.2.50',
        })),
        {
          url: 'https://static-cdn.sister.net/ad_sprite.js',
          isThirdParty: true,
          tags: ['script', 'ad/tracker-keyword'],
          remoteIPAddress: '192.0.2.50',
        },
      ],
    });

    const hosts = report.cnameAndInfra.suspects.map((s) => s.host);
    assert.ok(hosts.includes('metrics.news.com'));
    assert.ok(hosts.includes('t.news.com'));
    assert.ok(!hosts.includes('static.news.com'));
    assert.ok(!hosts.includes('edge.news.com'));

    const metricsSuspect = report.cnameAndInfra.suspects.find((s) => s.host === 'metrics.news.com');
    assert.ok(metricsSuspect.reasons.includes('known_cname_tracker_cert'));

    const sharedSuspect = report.cnameAndInfra.suspects.find((s) => s.host === 't.news.com');
    assert.ok(sharedSuspect.reasons.includes('shared_ip_with_3p_tracker'));
    assert.ok(sharedSuspect.relatedThirdParties.includes('pixel.adtracker.io'));
  });

  it('correlates ID exfiltration, redirect chains, Set-Cookie audits, tracking params, Privacy Sandbox headers, and Audits', () => {
    const report = analyzePrivacyAndTracking({
      session: { hostname: 'www.shop.com' },
      requests: [
        // Archived intermediate hop should not emit a duplicate prefix chain
        {
          url: 'https://mid.bounce.net/hop',
          redirected: true,
          isThirdParty: true,
          status: 307,
          redirectChain: [{ url: 'https://www.shop.com/out', status: 302, setCookie: true }],
        },
        {
          url: 'https://sync.adtech.com/bounce?uid=user_token_987654&fbclid=IwAR123abc',
          redirected: false,
          isThirdParty: true,
          status: 200,
          redirectChain: [
            { url: 'https://www.shop.com/out', status: 302, setCookie: true },
            { url: 'https://mid.bounce.net/hop', status: 307, setCookie: false },
          ],
          requestHeaders: { 'Sec-Browsing-Topics': '();p=P0000000000' },
          responseHeaders: {
            'Set-Cookie': '_ad_uid=user_token_987654; Max-Age=31536000; SameSite=None; Secure',
            'Observe-Browsing-Topics': '?1',
          },
        },
        {
          url: 'https://collector.analytics.net/v2/ingest?utm_source=newsletter',
          isThirdParty: true,
          status: 200,
          postData: '{"device":"ls_id_abc123456789"}',
        },
      ],
      latestSnapshot: {
        storage: {
          cookies: [
            { name: '_uid', value: 'user_token_987654' },
            { name: 'short', value: 'abc' },
          ],
          localStorage: {
            items: {
              profile: JSON.stringify({ userId: 'ls_id_abc123456789' }),
              flag: 'true',
            },
          },
          sessionStorage: { items: {} },
        },
        overlays: {
          trackingElements: {
            pixels: [{ src: 'https://ad.doubleclick.net/px.gif', width: 1, height: 1 }],
            hiddenIframes: [{ src: 'https://sync.adtech.com/frame.html', width: 0, height: 0 }],
            preconnects: [{ rel: 'preconnect', href: 'https://ad.doubleclick.net' }],
          },
        },
      },
      events: [
        { kind: 'audit', code: 'CookieIssue', summary: 'cookie=test@adtech.com | WarnSameSiteNoneInsecure' },
        { kind: 'audit', code: 'CookieIssue', summary: 'cookie=test2@adtech.com | WarnSameSiteNoneInsecure' },
      ],
    });

    assert.equal(report.redirectChains.length, 1);
    assert.equal(report.redirectChains[0].hops, 3);
    assert.equal(report.redirectChains[0].crossDomain, true);

    assert.equal(report.setCookieAudit.length, 1);
    assert.equal(report.setCookieAudit[0].name, '_ad_uid');

    assert.equal(report.idExfiltration.length, 2);
    assert.ok(report.idExfiltration.some((x) => x.sourceKey === '_uid' && x.domains.includes('sync.adtech.com')));
    assert.ok(
      report.idExfiltration.some(
        (x) => x.sourceKey === 'profile.userId' && x.domains.includes('collector.analytics.net'),
      ),
    );

    assert.ok(report.trackingParams.some((p) => p.param === 'fbclid' && p.host === 'sync.adtech.com'));
    assert.ok(report.trackingParams.some((p) => p.param === 'utm_source' && p.host === 'collector.analytics.net'));
    assert.equal(report.privacySandboxHeaders.length, 2);
    assert.equal(report.audits.length, 1);
    assert.equal(report.audits[0].count, 2);
    assert.equal(report.domTracking.pixels.length, 1);
    assert.equal(report.domTracking.hiddenIframes.length, 1);
    assert.equal(report.domTracking.preconnects.length, 1);
  });

  it('detects rotating/DGA ad-recovery domains, unpacked payloads, and child OOPIF iframe fingerprinting', () => {
    const report = analyzePrivacyAndTracking({
      session: { hostname: 'www.yahoo.com' },
      requests: [
        {
          url: 'https://7.athwartwhoafat.com/player/www.yahoo.com/6937a9c8.js',
          isThirdParty: true,
          status: 200,
          responseHeaders: {
            'Set-Cookie': 'img_fmjxcvj3h5f5fj1j3c5t5f5hj9=10158913-3243; Path=/; SameSite=None; Secure',
          },
          initiator: { url: 'https://s.yimg.com/obf.js', stack: [] },
        },
        {
          url: 'https://wnsrvbjmeprtfrnfx.ay.delivery/config.js',
          isThirdParty: true,
          failed: true,
          errorText: 'net::ERR_BLOCKED_BY_CLIENT',
        },
        {
          url: 'https://s.yimg.com/static/logo.png',
          isThirdParty: true,
          status: 200,
        },
      ],
      scripts: [{ url: 'https://s.yimg.com/obf.js', obfuscationScore: 65 }],
      events: [
        {
          kind: 'hook',
          hookType: 'fp_webgl',
          targetSessionId: 'child-1',
          frameUrl: 'https://safeframe.googlesyndication.com/frame.html',
          data: { api: 'webgl.getParameter', stack: ['at f (https://ad.evil.net/fp.js:5:1)'] },
        },
        {
          kind: 'hook',
          hookType: 'unpack_atob',
          data: {
            api: 'atob',
            length: 120,
            preview: 'https://7.athwartwhoafat.com/player/www.yahoo.com/boot.js',
            stack: ['at u (https://cdn.example.com/loader.js:11:2)'],
          },
        },
        {
          kind: 'hook',
          hookType: 'worker_spawn',
          data: {
            api: 'Worker',
            url: 'blob:https://www.yahoo.com/1111-2222',
            stack: ['at w (https://cdn.example.com/loader.js:25:4)'],
          },
        },
      ],
    });

    const dgaHosts = report.dgaDomains.map((d) => d.host);
    assert.ok(dgaHosts.includes('7.athwartwhoafat.com'));
    assert.ok(dgaHosts.includes('wnsrvbjmeprtfrnfx.ay.delivery'));
    assert.ok(!dgaHosts.includes('s.yimg.com'));

    const dga7 = report.dgaDomains.find((d) => d.host === '7.athwartwhoafat.com');
    assert.ok(dga7.signals.includes('numeric_subdomain'));
    assert.ok(dga7.signals.includes('publisher_host_in_path'));
    assert.ok(dga7.signals.includes('obfuscated_cookie_name'));
    assert.equal(dga7.publisherPathPattern, '/player/www.yahoo.com/');

    assert.equal(report.fingerprinting.iframeCalls, 1);
    assert.equal(report.fingerprinting.callers[0].fromChildIframe, true);

    assert.equal(report.unpackedPayloads.length, 2);
    assert.equal(report.unpackedPayloads[0].hookType, 'unpack_atob');
    assert.equal(report.unpackedPayloads[1].hookType, 'worker_spawn');
  });

  it('excludes CloudFront/Twitch CDNs and empty-stack worker fetches from DGA, deduplicates bounce chains, and detects 1P ad proxies and SSAI/MAF manifests', () => {
    const m3u8MafHash = '1111aaaa2222bbbb3333cccc4444dddd1111aaaa2222bbbb3333cccc4444dddd';
    const m3u8StitchedHash = '9999aaaa8888bbbb7777cccc6666dddd9999aaaa8888bbbb7777cccc6666dddd';
    const bodiesByHash = new Map([
      [
        m3u8MafHash,
        {
          hash: m3u8MafHash,
          ext: 'm3u8',
          content: [
            '#EXTM3U',
            '#EXT-X-DATERANGE:ID="trigger-1",CLASS="twitch-trigger",START-DATE="2026-12-15T06:52:00Z"',
            '#EXT-X-DATERANGE:ID="maf-ad-1",CLASS="twitch-maf-ad",START-DATE="2026-12-15T06:52:57Z",X-TTV-MAF-AD-PRIMARY-POD="6"',
          ].join('\n'),
        },
      ],
      [
        m3u8StitchedHash,
        {
          hash: m3u8StitchedHash,
          ext: 'm3u8',
          content: [
            '#EXTM3U',
            '#EXT-X-DATERANGE:ID="stitched-1",CLASS="twitch-stitched-ad",SCTE35-OUT=0xFC',
            '#EXT-X-DISCONTINUITY',
          ].join('\n'),
        },
      ],
    ]);

    const report = analyzePrivacyAndTracking({
      session: { hostname: 'www.twitch.tv', url: 'https://www.twitch.tv/streamer' },
      requests: [
        // Benign CloudFront distribution & Twitch HLS edge host with empty worker stack
        {
          url: 'https://d2nvs31859zcd8.cloudfront.net/storyboards/strip-0.jpg',
          isThirdParty: true,
          status: 200,
          initiator: { type: 'script', url: '', stack: [] },
        },
        {
          url: 'https://ed42b80a927c.j.cloudfront.hls.ttvnw.net/connect',
          isThirdParty: true,
          status: 204,
          initiator: { type: 'script', url: '', stack: [] },
        },
        // Repeated identical 3-hop Nielsen bounce chains (2x)
        {
          url: 'https://c7927c2c739b4190.darnuid.imrworldwide.com/?cb=1',
          isThirdParty: true,
          status: 200,
          redirectChain: [
            { url: 'https://secure-sts-prod.imrworldwide.com/cgi-bin/gn?a=1', status: 302 },
            { url: 'https://6dab85cb5d390d0166c1b0bacf888a3e.redinuid.imrworldwide.com/s2s?b=1', status: 302 },
          ],
        },
        {
          url: 'https://c7927c2c739b4190.darnuid.imrworldwide.com/?cb=2',
          isThirdParty: true,
          status: 200,
          redirectChain: [
            { url: 'https://secure-sts-prod.imrworldwide.com/cgi-bin/gn?a=2', status: 302 },
            { url: 'https://6dab85cb5d390d0166c1b0bacf888a3e.redinuid.imrworldwide.com/s2s?b=2', status: 302 },
          ],
        },
        // 1P reverse-proxied ad-forensics script
        {
          url: 'https://www.twitch.tv/r/ts/rs/tq-forensics/adforensics_basicv3.js',
          isThirdParty: false,
          resourceType: 'Script',
          status: 200,
        },
        // 1P -> 3P IAS redirect bounce
        {
          url: 'https://vfw.amazon-adsystem.com/ias/s/skeleton.js',
          isThirdParty: true,
          resourceType: 'Script',
          status: 200,
          tags: ['script', 'ad/tracker-keyword'],
          redirectChain: [
            { url: 'https://www.twitch.tv/r/s/j/rfw/amazon/3072205/96333300/ias/s/skeleton.js', status: 302 },
          ],
        },
        // Manifest requests referencing HLS bodies
        {
          url: 'https://use22.playlist.ttvnw.net/v1/playlist/abc.m3u8',
          isThirdParty: true,
          resourceType: 'Fetch',
          mimeType: 'application/vnd.apple.mpegurl',
          tags: ['xhr/fetch', 'manifest'],
          bodyHash: m3u8MafHash,
        },
        {
          url: 'https://use22.playlist.ttvnw.net/v1/playlist/def.m3u8',
          isThirdParty: true,
          resourceType: 'Fetch',
          mimeType: 'application/vnd.apple.mpegurl',
          tags: ['xhr/fetch', 'manifest'],
          bodyHash: m3u8StitchedHash,
        },
      ],
      bodiesByHash,
    });

    const dgaHosts = report.dgaDomains.map((d) => d.host);
    assert.ok(!dgaHosts.includes('d2nvs31859zcd8.cloudfront.net'));
    assert.ok(!dgaHosts.includes('ed42b80a927c.j.cloudfront.hls.ttvnw.net'));

    assert.equal(report.redirectChains.length, 2);
    const nielsenChain = report.redirectChains.find((c) => c.hops === 3);
    assert.ok(nielsenChain);
    assert.equal(nielsenChain.count, 2);

    assert.ok(report.firstPartyAdProxies.some((p) => p.host === 'www.twitch.tv' && p.prefix === '/r/ts/'));
    assert.ok(
      report.firstPartyAdProxies.some(
        (p) =>
          p.host === 'www.twitch.tv' &&
          p.prefix === '/r/s/j/rfw/' &&
          p.reasons.includes('redirect_to_3p_ad') &&
          p.redirectTargets.includes('vfw.amazon-adsystem.com'),
      ),
    );

    assert.equal(report.ssaiManifests.totalManifestsScanned, 2);
    assert.equal(report.ssaiManifests.manifestsWithAdMarkers, 2);
    assert.equal(report.ssaiManifests.mafDisplayAdCount, 1);
    assert.equal(report.ssaiManifests.cueTriggerCount, 1);
    assert.ok(report.ssaiManifests.stitchedAdCount >= 2);
  });

  it('catches obfuscated malvertising loaders and ephemeral C2 domains while excluding Cloudflare Workers stream hosts and anycast IPs', () => {
    const report = analyzePrivacyAndTracking({
      session: { hostname: 'catflix.mov', initialHostname: 'catflix.mov' },
      requests: [
        // 1P backend sharing Cloudflare anycast IP with static.cloudflareinsights.com
        {
          url: 'https://backend.catflix.mov/api/config',
          isThirdParty: false,
          remoteIPAddress: '186.247.38.42',
          securityDetails: { subjectName: 'catflix.mov', sanList: ['catflix.mov'] },
        },
        {
          url: 'https://static.cloudflareinsights.com/beacon.min.js/vce701823e78c4301a35b7e07294d87301792088814092',
          isThirdParty: true,
          resourceType: 'Script',
          tags: ['script', 'ad/tracker-keyword'],
          remoteIPAddress: '186.247.38.42',
        },
        // Video-stream & API Cloudflare Workers without ad-tech signals must NOT be flagged as DGA
        {
          url: 'https://zcdn3.chandlerjaramillojxcs.workers.dev/play/abc',
          isThirdParty: true,
          resourceType: 'Fetch',
          mimeType: 'application/vnd.apple.mpegurl',
          tags: ['xhr/fetch', 'manifest'],
        },
        {
          url: 'https://epfopf2vba.chandlerjaramillojxcs.workers.dev/3/discover/movie',
          isThirdParty: true,
          resourceType: 'Fetch',
          tags: ['xhr/fetch'],
          initiator: { url: 'https://catflix.mov/worker-origin-rewrite.js', stack: [] },
        },
        {
          url: 'https://sub.vdrk.site/v1/movie/1137888',
          isThirdParty: true,
          resourceType: 'Fetch',
          tags: ['xhr/fetch'],
          initiator: { url: 'https://catflix.mov/worker-origin-rewrite.js', stack: [] },
        },
        // Hostile 3P obfuscated loader + ephemeral TLD C2 chain + BounceTrackingIssue
        {
          url: 'https://vh.atheizeparts.com/r7DcR4iVWnWD/164638',
          isThirdParty: true,
          resourceType: 'Script',
          tags: ['script'],
          initiator: { url: 'https://catflix.mov/_app/immutable/nodes/0.Jf34G0J5.js', stack: [] },
        },
        {
          url: 'https://tort.excuditcycle.cfd/0/Sk8_X0UUPY1RVmew_l2*SqQGy0Zk3pdD',
          isThirdParty: true,
          resourceType: 'Fetch',
          tags: ['xhr/fetch'],
          initiator: { stack: [{ url: 'https://vh.atheizeparts.com/r7DcR4iVWnWD/164638', lineNumber: 1, columnNumber: 1 }] },
        },
        {
          url: 'https://cursive.whorishcropped.rest/aOQBHVKQTK3EKA36',
          isThirdParty: true,
          resourceType: 'Ping',
          tags: [],
          initiator: { stack: [{ url: 'https://vh.atheizeparts.com/r7DcR4iVWnWD/164638', lineNumber: 1, columnNumber: 1 }] },
        },
        {
          url: 'https://yz.woolderstrolld.qpon/cx/SDJniz2BgXSVYljvX',
          isThirdParty: true,
          resourceType: 'Document',
          tags: ['document'],
          initiator: { stack: [{ url: 'https://vh.atheizeparts.com/r7DcR4iVWnWD/164638', lineNumber: 1, columnNumber: 1 }] },
        },
      ],
      scripts: [
        { url: 'https://catflix.mov/vendor/cap.js', obfuscationScore: 40 },
        { url: 'https://vh.atheizeparts.com/r7DcR4iVWnWD/164638', obfuscationScore: 50 },
      ],
      events: [
        { kind: 'audit', code: 'BounceTrackingIssue', summary: 'sites=woolderstrolld.qpon' },
      ],
    });

    assert.equal(report.cnameAndInfra.suspects.length, 0);

    const dgaHosts = report.dgaDomains.map((d) => d.host);
    assert.ok(dgaHosts.includes('vh.atheizeparts.com'));
    assert.ok(dgaHosts.includes('tort.excuditcycle.cfd'));
    assert.ok(dgaHosts.includes('cursive.whorishcropped.rest'));
    assert.ok(dgaHosts.includes('yz.woolderstrolld.qpon'));

    assert.ok(!dgaHosts.includes('zcdn3.chandlerjaramillojxcs.workers.dev'));
    assert.ok(!dgaHosts.includes('epfopf2vba.chandlerjaramillojxcs.workers.dev'));
    assert.ok(!dgaHosts.includes('sub.vdrk.site'));
    assert.ok(!dgaHosts.includes('static.cloudflareinsights.com'));

    const loader = report.dgaDomains.find((d) => d.host === 'vh.atheizeparts.com');
    assert.ok(loader.signals.includes('serves_obfuscated_script'));
    assert.ok(loader.signals.includes('obfuscated_zone_path'));
    assert.ok(loader.signals.includes('spawns_dga_domains'));
  });
});
