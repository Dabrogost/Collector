import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildKillTree } from '../src/shared/kill-tree.js';
import { generateSuggestedFilters } from '../src/shared/filter-gen.js';

describe('kill-tree.js & filter-gen.js', () => {
  it('traces transitive script spawning, child OOPIFs, redirect sync chains, and handles cycles safely', () => {
    const data = {
      session: { hostname: 'www.news.com', url: 'https://www.news.com/article' },
      requests: [
        // Core 1P app script with mixed assets
        {
          url: 'https://www.news.com/_next/static/app.js',
          resourceType: 'Script',
          isThirdParty: false,
          tags: ['script'],
          initiator: { url: 'https://www.news.com/article', stack: [] },
        },
        {
          url: 'https://www.news.com/api/feed',
          resourceType: 'Fetch',
          isThirdParty: false,
          tags: ['xhr/fetch'],
          initiator: { url: 'https://www.news.com/_next/static/app.js', stack: [] },
        },
        // 3P root loader spawns child script, iframe, ad requests, and sync chain (plus cycle edge back to root)
        {
          url: 'https://cdn.adloader.com/boot.js',
          resourceType: 'Script',
          isThirdParty: true,
          tags: ['script'],
          initiator: { url: 'https://www.news.com/article', stack: [] },
        },
        {
          url: 'https://cdn.adloader.com/child.js',
          resourceType: 'Script',
          isThirdParty: true,
          tags: ['script'],
          initiator: { stack: [{ url: 'https://cdn.adloader.com/boot.js', lineNumber: 10, columnNumber: 4 }] },
        },
        // Cycle edge back to boot.js
        {
          url: 'https://cdn.adloader.com/boot.js',
          resourceType: 'Script',
          isThirdParty: true,
          tags: ['script'],
          initiator: { stack: [{ url: 'https://cdn.adloader.com/child.js', lineNumber: 1, columnNumber: 1 }] },
        },
        {
          url: 'https://sync.adloader.com/frame.html',
          resourceType: 'Document',
          isThirdParty: true,
          tags: ['document'],
          initiator: { stack: [{ url: 'https://cdn.adloader.com/child.js', lineNumber: 22, columnNumber: 2 }] },
        },
        {
          url: 'https://bid.tracker.net/openrtb/auction',
          resourceType: 'Fetch',
          isThirdParty: true,
          tags: ['xhr/fetch', 'ad/tracker-keyword'],
          targetSessionId: 'child-ifr-1',
          initiator: { stack: [{ url: 'https://sync.adloader.com/frame.html', lineNumber: 5, columnNumber: 1 }] },
        },
        {
          url: 'https://match.dsp.com/sync',
          resourceType: 'Image',
          isThirdParty: true,
          tags: ['ad/tracker-keyword'],
          redirectChain: [{ url: 'https://rtb.adloader.com/bounce', status: 302 }],
          initiator: { stack: [{ url: 'https://cdn.adloader.com/child.js', lineNumber: 45, columnNumber: 9 }] },
        },
      ],
      scripts: [
        { url: 'https://cdn.adloader.com/child.js', obfuscationScore: 65 },
      ],
      events: [
        {
          kind: 'target',
          action: 'attached',
          childSessionId: 'child-ifr-1',
          targetType: 'iframe',
          url: 'https://sync.adloader.com/frame.html',
          timestamp: 100,
        },
      ],
      privacyIntel: {
        fingerprinting: { callers: [{ script: 'https://cdn.adloader.com/child.js', count: 3 }] },
        writeAttribution: {
          cookieWrites: [{ callerScript: 'https://cdn.adloader.com/boot.js', count: 2 }],
          storageWrites: [],
        },
      },
    };

    const kt = buildKillTree(data);
    assert.ok(kt.roots.length >= 2);
    const top = kt.roots[0];
    assert.equal(top.scriptUrl, 'https://cdn.adloader.com/boot.js');
    assert.equal(top.safeToBlockHint, 'high');
    assert.equal(top.obfuscationScore, 65);
    assert.equal(top.fingerprintingCalls, 3);
    assert.equal(top.cookieWrites, 2);
    assert.equal(top.redirectSyncChains, 1);
    assert.ok(top.totalDownstreamRequests >= 5);
    assert.ok(top.spawnedDomains.includes('bid.tracker.net'));
    assert.ok(top.spawnedIframes.includes('https://sync.adloader.com/frame.html'));

    const appRoot = kt.roots.find((r) => r.scriptUrl.includes('_next/static/app.js'));
    assert.ok(appRoot);
    assert.equal(appRoot.safeToBlockHint, 'caution');
  });

  it('generates 4-tier uBlock Origin / AdGuard rules scoping mixed CDNs to paths and preserving consent params', () => {
    const requests = [
      // Mixed CDN (e.g. www.google.com style): 5 normal + 1 ad path
      ...Array.from({ length: 5 }, (_, i) => ({
        url: `https://cdn.shared.com/recaptcha/lib_${i}.js`,
        isThirdParty: true,
        status: 200,
        tags: ['script'],
      })),
      {
        url: 'https://cdn.shared.com/pagead/lvz?evtid=1',
        isThirdParty: true,
        status: 200,
        tags: ['ad/tracker-keyword'],
      },
      // Dedicated ad tracker domain
      {
        url: 'https://pixel.puretracker.io/collect',
        isThirdParty: true,
        status: 200,
        tags: ['ad/tracker-keyword'],
      },
    ];

    const rulesText = generateSuggestedFilters({
      session: { hostname: 'www.example.com', endedAt: Date.UTC(2026, 4, 1) },
      requests,
      events: [{ kind: 'hook', hookType: 'set_interval', data: { delay: 1000 } }],
      latestSnapshot: {
        adtech: { detectedTrackers: [{ name: '__benjiAdShieldBfa', type: 'object' }] },
        overlays: {
          scrollLock: { locked: true },
          candidates: [
            { selector: '#paywall-modal', reasons: ['fixed_high_z'] },
            { selector: '#paywall-modal', reasons: ['ad_overlay_keyword'] },
          ],
        },
      },
      privacyIntel: {
        dgaDomains: [
          {
            host: '7.athwartwhoafat.com',
            score: 85,
            publisherPathPattern: '/player/www.example.com/',
          },
        ],
        idExfiltration: [
          { sourceKey: '_uid', unblockedCount: 2, domains: ['exfil.tracker.net'] },
        ],
        redirectChains: [
          {
            crossDomain: true,
            chain: [{ url: 'https://rtb.syncpartner.io/api/cksync?id=1', status: 302 }],
          },
        ],
        trackingParams: [
          { param: 'fbclid', host: 'pixel.puretracker.io', count: 3 },
          { param: 'gdpr_consent', host: 'rtb.syncpartner.io', count: 5 },
        ],
        antiAdblockProbes: [{ target: '#ad-unit', api: 'getComputedStyle', count: 2 }],
      },
      killTree: {
        roots: [
          {
            scriptUrl: 'https://www.example.com/_next/static/main.js',
            safeToBlockHint: 'caution',
            totalDownstreamRequests: 50,
            adOrBlockedRequests: 10,
            redirectSyncChains: 0,
            fingerprintingCalls: 0,
            spawnedDomains: [],
          },
          {
            scriptUrl: 'https://ads.loader.net/sdk/boot.js',
            safeToBlockHint: 'high',
            totalDownstreamRequests: 25,
            adOrBlockedRequests: 12,
            redirectSyncChains: 2,
            fingerprintingCalls: 1,
            spawnedDomains: ['a.com', 'b.com'],
          },
        ],
      },
    });

    // Tier 1: DGA host + publisher structural rule + pure tracker + path-scoped mixed CDN (never ||cdn.shared.com^!)
    assert.match(rulesText, /\|\|7\.athwartwhoafat\.com\^\$third-party/);
    assert.match(rulesText, /\*\/player\/www\.example\.com\/\*\$third-party/);
    assert.match(rulesText, /\|\|exfil\.tracker\.net\^\$third-party/);
    assert.match(rulesText, /\|\|rtb\.syncpartner\.io\/api\/cksync\$third-party/);
    assert.match(rulesText, /\|\|pixel\.puretracker\.io\^\$third-party/);
    assert.match(rulesText, /\|\|cdn\.shared\.com\/pagead\/lvz\$third-party,domain=example\.com/);
    assert.doesNotMatch(rulesText, /^\|\|cdn\.shared\.com\^\$third-party$/m);

    // Tier 2: Root loader included, caution 1P app excluded
    assert.match(rulesText, /\|\|ads\.loader\.net\/sdk\/boot\.js\$script,domain=example\.com/);
    assert.doesNotMatch(rulesText, /_next\/static\/main\.js\$script/);

    // Tier 3: fbclid stripped, gdpr_consent NOT stripped
    assert.match(rulesText, /\*\$removeparam=fbclid,domain=example\.com/);
    assert.doesNotMatch(rulesText, /removeparam=gdpr_consent/);

    // Tier 4: scroll-lock, __benjiAdShieldBfa scriptlet, deduplicated cosmetic
    assert.match(rulesText, /example\.com##html,body:style\(overflow: auto !important\)/);
    assert.match(rulesText, /example\.com##\+js\(aopr, __benjiAdShieldBfa\)/);
    assert.equal((rulesText.match(/example\.com###paywall-modal/g) || []).length, 1);
  });

  it('excludes page origin doc URLs, core video players, truncated CSS selectors, and extension noise from suggested rules', () => {
    const kt = buildKillTree({
      session: { hostname: 'www.twitch.tv', url: 'https://www.twitch.tv/streamer' },
      requests: [
        {
          url: 'https://www.twitch.tv/',
          resourceType: 'Script',
          isThirdParty: false,
          tags: ['script'],
          initiator: { url: 'https://www.twitch.tv/', stack: [] },
        },
        {
          url: 'https://api.tracker.net/ping',
          resourceType: 'Fetch',
          isThirdParty: true,
          tags: ['xhr/fetch', 'ad/tracker-keyword'],
          initiator: { url: 'https://www.twitch.tv/', stack: [] },
        },
        {
          url: 'https://assets.twitch.tv/assets/amazon-ivs-wasmworker.min-abc123.js',
          resourceType: 'Script',
          isThirdParty: false,
          tags: ['script'],
          initiator: { url: 'https://www.twitch.tv/streamer', stack: [] },
        },
        {
          url: 'https://ed42b80a927c.j.cloudfront.hls.ttvnw.net/v1/segment/blob1.ts',
          resourceType: 'Fetch',
          isThirdParty: true,
          tags: ['xhr/fetch', 'ad/tracker-keyword'],
          initiator: { stack: [{ url: 'https://assets.twitch.tv/assets/amazon-ivs-wasmworker.min-abc123.js', lineNumber: 1, columnNumber: 1 }] },
        },
        {
          url: 'https://ed42b80a927c.j.cloudfront.hls.ttvnw.net/v1/segment/blob2.ts',
          resourceType: 'Fetch',
          isThirdParty: true,
          tags: ['xhr/fetch', 'ad/tracker-keyword'],
          initiator: { stack: [{ url: 'https://assets.twitch.tv/assets/amazon-ivs-wasmworker.min-abc123.js', lineNumber: 1, columnNumber: 1 }] },
        },
        {
          url: 'https://ed42b80a927c.j.cloudfront.hls.ttvnw.net/v1/segment/blob3.ts',
          resourceType: 'Fetch',
          isThirdParty: true,
          tags: ['xhr/fetch', 'ad/tracker-keyword'],
          initiator: { stack: [{ url: 'https://assets.twitch.tv/assets/amazon-ivs-wasmworker.min-abc123.js', lineNumber: 1, columnNumber: 1 }] },
        },
        // Same loader URL with distinct query strings must collapse into one root
        {
          url: 'https://track.adserver.net/px?1',
          resourceType: 'Image',
          isThirdParty: true,
          tags: ['ad/tracker-keyword'],
          initiator: { stack: [{ url: 'https://www.twitch.tv/r/ts/?s=1', lineNumber: 1, columnNumber: 1 }] },
        },
        {
          url: 'https://track.adserver.net/px?2',
          resourceType: 'Image',
          isThirdParty: true,
          tags: ['ad/tracker-keyword'],
          initiator: { stack: [{ url: 'https://www.twitch.tv/r/ts/?s=2', lineNumber: 1, columnNumber: 1 }] },
        },
      ],
    });

    assert.ok(!kt.roots.some((r) => r.scriptUrl === 'https://www.twitch.tv/'));
    const rtsRoots = kt.roots.filter((r) => r.scriptUrl === 'https://www.twitch.tv/r/ts/');
    assert.equal(rtsRoots.length, 1);
    assert.equal(rtsRoots[0].totalDownstreamRequests, 2);
    const ivsRoot = kt.roots.find((r) => r.scriptUrl.includes('amazon-ivs-wasmworker'));
    assert.ok(ivsRoot);
    assert.equal(ivsRoot.safeToBlockHint, 'caution');

    const rules = generateSuggestedFilters({
      session: { hostname: 'www.twitch.tv', url: 'https://www.twitch.tv/streamer' },
      requests: [],
      latestSnapshot: {
        overlays: {
          candidates: [
            { selector: 'div.wrapper > div.InjectLayout:nth-of-…', reasons: ['ad_overlay_keyword'] },
            { selector: '#seventv-root', reasons: ['fixed_high_z'] },
            { selector: 'div.video-player__default-player', reasons: ['ad_overlay_keyword'] },
            { tag: 'button', selector: 'button.ScCoreButton-sc-ocjdkq-0.jRpFkX', reasons: ['ad_overlay_keyword'], rect: { viewportCoverageRatio: 0.0017 } },
            { tag: 'img', selector: 'span > img.chat-line__message--emote', reasons: ['ad_overlay_keyword'], rect: { viewportCoverageRatio: 0.0002 } },
            { tag: 'div', selector: 'div.stream-display-ad__wrapper_squeezeback', reasons: ['ad_overlay_keyword'], rect: { viewportCoverageRatio: 0.54 } },
          ],
        },
      },
      privacyIntel: {
        antiAdblockProbes: [
          { target: '.adsbox.stream-display-ad__wrapper', api: 'dom_bait_insert', count: 1 },
          { target: '.adsbox.stream-display-ad__wrapper', api: 'getComputedStyle', count: 1 },
        ],
        firstPartyAdProxies: [
          { host: 'www.twitch.tv', prefix: '/r/ts/', count: 12, reasons: ['ad_proxy_path'] },
        ],
      },
      killTree: kt,
    });

    assert.doesNotMatch(rules, /\|\|www\.twitch\.tv\/\$script/);
    assert.doesNotMatch(rules, /amazon-ivs-wasmworker.*\$script/);
    assert.doesNotMatch(rules, /nth-of-…/);
    assert.doesNotMatch(rules, /#seventv-root/);
    assert.doesNotMatch(rules, /video-player__default-player/);
    assert.doesNotMatch(rules, /ScCoreButton-sc-ocjdkq-0/);
    assert.doesNotMatch(rules, /chat-line__message--emote/);
    assert.match(rules, /twitch\.tv##div\.stream-display-ad__wrapper_squeezeback/);
    assert.match(rules, /\|\|www\.twitch\.tv\/r\/ts\/\$domain=twitch\.tv/);
    assert.match(rules, /! Anti-adblock bait targets probed \(\.adsbox\.stream-display-ad__wrapper\)/);
  });

  it('promotes 3P malvertising loaders spawned by 1P bundles as top-level Kill Tree roots with DGA impact and Tier 1/2 rules', () => {
    const privacyIntel = {
      dgaDomains: [
        { host: 'vh.atheizeparts.com', score: 75 },
        { host: 'tort.excuditcycle.cfd', score: 55 },
        { host: 'cursive.whorishcropped.rest', score: 55 },
        { host: 'yz.woolderstrolld.qpon', score: 85 },
      ],
    };

    const requests = [
      {
        url: 'https://catflix.mov/_app/immutable/nodes/0.Jf34G0J5.js',
        resourceType: 'Script',
        isThirdParty: false,
        tags: ['script'],
        initiator: { url: 'https://catflix.mov/', stack: [] },
      },
      {
        url: 'https://vh.atheizeparts.com/r7DcR4iVWnWD/164638',
        resourceType: 'Script',
        isThirdParty: true,
        tags: ['script'],
        initiator: { url: 'https://catflix.mov/_app/immutable/nodes/0.Jf34G0J5.js', stack: [] },
      },
      {
        url: 'https://tort.excuditcycle.cfd/0/abc',
        resourceType: 'Fetch',
        isThirdParty: true,
        tags: ['xhr/fetch'],
        initiator: { stack: [{ url: 'https://vh.atheizeparts.com/r7DcR4iVWnWD/164638', lineNumber: 1, columnNumber: 1 }] },
      },
      {
        url: 'https://cursive.whorishcropped.rest/ping',
        resourceType: 'Ping',
        isThirdParty: true,
        tags: [],
        initiator: { stack: [{ url: 'https://vh.atheizeparts.com/r7DcR4iVWnWD/164638', lineNumber: 1, columnNumber: 1 }] },
      },
      {
        url: 'https://yz.woolderstrolld.qpon/cx/redir',
        resourceType: 'Document',
        isThirdParty: true,
        tags: ['document'],
        initiator: { stack: [{ url: 'https://vh.atheizeparts.com/r7DcR4iVWnWD/164638', lineNumber: 1, columnNumber: 1 }] },
      },
    ];

    const session = { hostname: 'catflix.mov', initialHostname: 'catflix.mov', url: 'https://catflix.mov/' };
    const kt = buildKillTree({ session, requests, privacyIntel });
    const malRoot = kt.roots.find((r) => r.scriptUrl === 'https://vh.atheizeparts.com/r7DcR4iVWnWD/164638');
    assert.ok(malRoot);
    assert.equal(malRoot.safeToBlockHint, 'high');
    assert.equal(malRoot.adOrBlockedRequests, 3);

    const rules = generateSuggestedFilters({ session, requests, privacyIntel, killTree: kt });
    assert.match(rules, /\|\|vh\.atheizeparts\.com\^\$third-party/);
    assert.match(rules, /\|\|vh\.atheizeparts\.com\/r7DcR4iVWnWD\/164638\$script,domain=catflix\.mov/);
    assert.doesNotMatch(rules, /_app\/immutable\/nodes\/0\.Jf34G0J5\.js/);
  });

  it('excludes site navigation landmarks, pointer-events:none decorative overlays, and tiny non-ad fixed bars from Tier 4', () => {
    const rules = generateSuggestedFilters({
      session: { hostname: 'catflix.mov', initialHostname: 'catflix.mov', url: 'https://catflix.mov/' },
      latestSnapshot: {
        overlays: {
          candidates: [
            { tag: 'header', selector: 'header.site-header', reasons: ['fixed_high_z'], rect: { viewportCoverageRatio: 0.025 } },
            { tag: 'nav', selector: 'nav.bottom-tabs', reasons: ['fixed_high_z'], rect: { viewportCoverageRatio: 0.012 } },
            { tag: 'div', selector: 'div.snow', reasons: ['large_viewport_overlay'], computed: { pointerEvents: 'none' }, rect: { viewportCoverageRatio: 0.99 } },
            { tag: 'div', selector: 'div.featured-info', reasons: ['large_viewport_overlay'], rect: { viewportCoverageRatio: 0.51 } },
            { tag: 'div', selector: 'div.fixed.inset-x-0', reasons: ['fixed_high_z'], rect: { viewportCoverageRatio: 0 } },
            // Real large fixed overlay without keyword (e.g. anti-adblock blocker wall) and keyword-matched banner must remain
            { tag: 'div', selector: 'div.adblock-wall-backdrop', reasons: ['fixed_high_z', 'large_viewport_overlay'], rect: { viewportCoverageRatio: 0.9 } },
            { tag: 'header', selector: 'header.sticky-ad-banner', reasons: ['fixed_high_z', 'ad_overlay_keyword'], rect: { viewportCoverageRatio: 0.08 } },
          ],
        },
      },
    });

    assert.doesNotMatch(rules, /header\.site-header/);
    assert.doesNotMatch(rules, /nav\.bottom-tabs/);
    assert.doesNotMatch(rules, /div\.snow/);
    assert.doesNotMatch(rules, /div\.featured-info/);
    assert.doesNotMatch(rules, /div\.fixed\.inset-x-0/);
    assert.match(rules, /catflix\.mov##div\.adblock-wall-backdrop/);
    assert.match(rules, /catflix\.mov##header\.sticky-ad-banner/);
  });

  it('strips matrix params and skips truncated ellipsis, inline HTML:line:col, and CSS paths in Tier 1/2 rules', () => {
    const rules = generateSuggestedFilters({
      session: { hostname: 'www.yahoo.com', initialHostname: 'www.yahoo.com', url: 'https://www.yahoo.com/' },
      privacyIntel: {
        dgaDomains: [
          {
            host: 'ad.doubleclick.net',
            score: 70,
            publisherPathPattern: '/ddm/adj/N1234/B5678;dc_ver=1;dvs13=www.yahoo.com/',
          },
          {
            host: '7.athwartwhoafat.com',
            score: 85,
            publisherPathPattern: '/player/www.yahoo.com/',
          },
        ],
      },
      killTree: {
        roots: [
          {
            scriptUrl: 'https://ad.doubleclick.net/ddm/adj/N1234.yahoo/B5678;dc_ver=1;dvs1=abcdef…',
            safeToBlockHint: 'high',
            totalDownstreamRequests: 10,
            adOrBlockedRequests: 5,
            redirectSyncChains: 0,
            fingerprintingCalls: 0,
            spawnedDomains: ['ad.doubleclick.net'],
          },
          {
            scriptUrl: 'https://cdn.adtech.example/very/long/truncated/path%E2%80%A6',
            safeToBlockHint: 'high',
            totalDownstreamRequests: 10,
            adOrBlockedRequests: 5,
            redirectSyncChains: 0,
            fingerprintingCalls: 0,
            spawnedDomains: ['cdn.adtech.example'],
          },
          {
            scriptUrl: 'https://abc123.safeframe.googlesyndication.com/safeframe/1-0-46/html/container.html:17:-11773',
            safeToBlockHint: 'high',
            totalDownstreamRequests: 6,
            adOrBlockedRequests: 4,
            redirectSyncChains: 0,
            fingerprintingCalls: 0,
            spawnedDomains: ['safeframe.googlesyndication.com'],
          },
          {
            scriptUrl: 'https://cdn.example.net/static/css/199.e51372ddc5.css',
            safeToBlockHint: 'high',
            totalDownstreamRequests: 5,
            adOrBlockedRequests: 3,
            redirectSyncChains: 0,
            fingerprintingCalls: 0,
            spawnedDomains: ['cdn.example.net'],
          },
        ],
      },
    });

    assert.match(rules, /\*\/player\/www\.yahoo\.com\/\*\$third-party/);
    assert.doesNotMatch(rules, /\*\/ddm\/adj\/N1234/);
    assert.match(rules, /\|\|ad\.doubleclick\.net\/ddm\/adj\/N1234\.yahoo\/B5678\$script,domain=yahoo\.com/);
    assert.doesNotMatch(rules, /%E2%80%A6|dc_ver=|…/);
    assert.doesNotMatch(rules, /cdn\.adtech\.example/);
    assert.doesNotMatch(rules, /container\.html/);
    assert.doesNotMatch(rules, /199\.e51372ddc5\.css/);
  });
});
