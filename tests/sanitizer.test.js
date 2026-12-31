import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildBundleFiles } from '../src/sidepanel/exporter.js';
import { sanitizeUrl, redactSensitiveText } from '../src/shared/sanitizer.js';

function makeJwt(payloadObj, headerObj = { alg: 'HS256', typ: 'JWT' }) {
  const b64u = (obj) => Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
  return `${b64u(headerObj)}.${b64u(payloadObj)}.sig_secret_999`;
}

function makeJwe(
  headerObj = { alg: 'RSA-OAEP-256', enc: 'A256GCM' },
  encryptedKey = 'encrypted_key_part_1234',
  iv = 'iv_part_56789012',
  ciphertext = 'ciphertext_secret_abcdef',
  tag = 'auth_tag_secret_xyz123',
) {
  const b64u = (obj) => Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
  return `${b64u(headerObj)}.${encryptedKey}.${iv}.${ciphertext}.${tag}`;
}

describe('sanitizer.js & sanitized bundle export', () => {
  it('sanitizes URLs and scrubs sensitive text markers', () => {
    const jwt = makeJwt({ sub: 'user-42', email: 'alice@example.com' });
    const url = `https://api.example.com/v1/data?token=abc123&sid=sess99&foo=bar&jwt=${jwt}`;
    const cleaned = sanitizeUrl(url);
    assert.match(cleaned, /token=\[REDACTED\]/);
    assert.match(cleaned, /sid=\[REDACTED\]/);
    assert.match(cleaned, /foo=bar/);
    assert.doesNotMatch(cleaned, /abc123/);
    assert.doesNotMatch(cleaned, /sess99/);
    assert.doesNotMatch(cleaned, /sig_secret_999/);

    // Compound sensitive query params vs harmless params
    const compoundUrl =
      'https://sync.example.com/pixel?external_user_id=ext_999&piggybackCookie=pig_888&msToken=ms_777&device_id=dev_666&partner_device_id=pdev_555&dspCookie=dsp_444&.crumb=cr_333&x-signature=xs_222&response.session=rs_111&adx_uid=adx_000&eid_uidapi.com=eid_aaa&auid=auid_bbb&dtm_user_tkn=tkn_ccc&neustarcookieid=ncid_ddd&foo=bar&device=desktop&siteId=12345&client=hawkeye&gpp_sid=-1&adId=6273062';
    const cleanedCompound = sanitizeUrl(compoundUrl);
    for (const secret of [
      'ext_999',
      'pig_888',
      'ms_777',
      'dev_666',
      'pdev_555',
      'dsp_444',
      'cr_333',
      'xs_222',
      'rs_111',
      'adx_000',
      'eid_aaa',
      'auid_bbb',
      'tkn_ccc',
      'ncid_ddd',
    ]) {
      assert.equal(cleanedCompound.includes(secret), false, `Expected "${secret}" to be redacted in ${cleanedCompound}`);
    }
    assert.match(cleanedCompound, /foo=bar/);
    assert.match(cleanedCompound, /device=desktop/);
    assert.match(cleanedCompound, /siteId=12345/);
    assert.match(cleanedCompound, /client=hawkeye/);
    assert.match(cleanedCompound, /gpp_sid=-1/);
    assert.match(cleanedCompound, /adId=6273062/);

    // Compact 5-part JWEs (standard + direct alg:"dir" with empty encrypted key)
    const stdJwe = makeJwe();
    const dirJwe = makeJwe({ alg: 'dir', enc: 'A256GCM' }, '', 'dir_iv_12345678', 'dir_cipher_secret_99', 'dir_tag_secret_88');
    const scrubbedJweText = redactSensitiveText(`std=${stdJwe} dir=${dirJwe}`);
    assert.equal(scrubbedJweText, 'std=[REDACTED_JWE] dir=[REDACTED_JWE]');
    const scrubbedJweUrl = sanitizeUrl(`https://api.example.com/cb?state=${stdJwe}&enc=${dirJwe}&ok=1`);
    assert.match(scrubbedJweUrl, /state=\[REDACTED_JWE\]/);
    assert.match(scrubbedJweUrl, /enc=\[REDACTED_JWE\]/);
    assert.match(scrubbedJweUrl, /ok=1/);
    assert.doesNotMatch(scrubbedJweUrl, /ciphertext_secret_abcdef|dir_cipher_secret_99/);

    const ircText = 'PASS oauth:mysecretirc\r\nNICK real_streamer_fan\r\nUSER realuser 0 * :Real Name\r\n';
    const scrubbedIrc = redactSensitiveText(ircText);
    assert.match(scrubbedIrc, /PASS oauth:\[REDACTED\]/);
    assert.match(scrubbedIrc, /NICK \[REDACTED\]/);
    assert.match(scrubbedIrc, /USER \[REDACTED\]/);
    assert.doesNotMatch(scrubbedIrc, /mysecretirc/);
    assert.doesNotMatch(scrubbedIrc, /real_streamer_fan/);

    const jsonText = JSON.stringify({
      email: 'bob@domain.org',
      displayName: 'BobReal',
      ok: true,
      ext: 'chrome-extension://abcdefghijklmnopabcdefghijklmnop/script.js',
    });
    const scrubbedJson = redactSensitiveText(jsonText);
    assert.doesNotMatch(scrubbedJson, /bob@domain\.org/);
    assert.doesNotMatch(scrubbedJson, /BobReal/);
    assert.doesNotMatch(scrubbedJson, /abcdefghijklmnopabcdefghijklmnop/);
    assert.match(scrubbedJson, /"ok":true/);
    assert.match(scrubbedJson, /redacted-ext-id/);
    assert.strictEqual(new URL('chrome-extension://redacted-ext-id/content.js').hostname, 'redacted-ext-id');

    // Vudu-style JSON string arrays & dotted account key
    const arrayJson = JSON.stringify({
      accountId: ['98588101'],
      userId: ['u_777'],
      'v.accountId': '98588101',
      ok: ['true'],
    });
    const scrubbedArrayJson = redactSensitiveText(arrayJson);
    assert.doesNotMatch(scrubbedArrayJson, /98588101/);
    assert.doesNotMatch(scrubbedArrayJson, /u_777/);
    assert.match(scrubbedArrayJson, /"accountId":\["\[REDACTED\]"\]/);
    assert.match(scrubbedArrayJson, /"userId":\["\[REDACTED\]"\]/);
    assert.match(scrubbedArrayJson, /"v\.accountId":"\[REDACTED\]"/);
    assert.match(scrubbedArrayJson, /"ok":\["true"\]/);
  });

  it('produces a fully sanitized bundle without mutating caller inputs while preserving audit & exfil signals', () => {
    const secretJwt = makeJwt({ sub: 'u_999', email: 'person@gmail.com' });
    const secretJwe = makeJwe(
      { alg: 'RSA-OAEP-256', enc: 'A256GCM' },
      'bundle_enc_key_1',
      'bundle_iv_123456',
      'bundle_jwe_cipher_secret',
      'bundle_jwe_tag_secret',
    );
    const exfilToken = 'super_unique_uid_9876543210';
    const shotBytes = new Uint8Array([1, 2, 3, 4]);
    const manifestText = [
      '#EXTM3U',
      '#EXT-X-DATERANGE:ID="ad-1",CLASS="twitch-stitched-ad",X-TV-TWITCH-AD-TRACKING-TOKEN="keep-marker",START-DATE="2026-01-01T00:00:00Z"',
      `#EXT-X-SESSION-DATA:DATA-ID="tok",VALUE="${secretJwt}"`,
      '#EXTINF:2.0,',
      'https://edge.example.com/seg1.ts',
    ].join('\n');

    const session = {
      id: 'sess-san-1',
      url: `https://www.yahoo.com/?access_token=topsecret_url_tok&tab=news`,
      initialUrl: `https://www.yahoo.com/?access_token=topsecret_url_tok&tab=news`,
      hostname: 'www.yahoo.com',
      initialHostname: 'www.yahoo.com',
      startedAt: 1765800000000,
      endedAt: 1765800010000,
      status: 'completed',
      options: { mainHooks: true },
    };

    const requests = [
      {
        requestId: 'r1',
        url: `https://www.yahoo.com/api/profile?email=user@yahoo.com&keep=1`,
        method: 'POST',
        status: 200,
        resourceType: 'Fetch',
        mimeType: 'application/json',
        isThirdParty: false,
        wallTime: 1765800001,
        requestHeaders: {
          Cookie: 'B=raw_cookie_b; Y=raw_cookie_y',
          Authorization: `Bearer ${secretJwt}`,
          'X-Device-Id': 'dev-secret-111',
          'X-Forwarded-For': '203.0.113.42',
          'X-Crumb': 'crumb_secret_abc',
          'X-Client-Data': 'finch_cohort_xyz',
          'X-Tt-Embed-Token': 'eyJ2Ijox.tiktok_embed_sig',
          'X-Custom-Auth-Token': 'custom_auth_secret',
          'Content-Type': 'application/json',
        },
        responseHeaders: {
          'Set-Cookie': 'SID=set_cookie_secret_val; Domain=.yahoo.com; Path=/; HttpOnly; Secure; SameSite=None',
          'Content-Type': 'application/json',
        },
        postData: JSON.stringify({ email: 'user@yahoo.com', authToken: 'tok_post_xyz', flag: 1 }),
        bodyHash: 'hash_json_1',
        initiator: {
          url: 'chrome-extension://abcdefghijklmnopabcdefghijklmnop/content.js',
          stack: [{ url: 'https://www.yahoo.com/app.js', lineNumber: 1, columnNumber: 1 }],
        },
      },
      {
        requestId: 'r2',
        url: `https://sync.adtracker.example/pixel?u=${exfilToken}&sid=trk_sid_123`,
        method: 'GET',
        status: 200,
        resourceType: 'Image',
        mimeType: 'image/gif',
        isThirdParty: true,
        wallTime: 1765800002,
      },
      {
        requestId: 'r3',
        url: 'https://video.yahoo.com/playlist.m3u8',
        method: 'GET',
        status: 200,
        resourceType: 'XHR',
        mimeType: 'application/vnd.apple.mpegurl',
        isThirdParty: false,
        wallTime: 1765800003,
        bodyHash: 'hash_m3u8_1',
      },
      {
        requestId: 'r4',
        url: 'https://www.google.com/ads/ga-audiences',
        method: 'GET',
        status: 200,
        resourceType: 'Image',
        mimeType: 'image/gif',
        isThirdParty: true,
        wallTime: 1765800004,
      },
      {
        requestId: 'r5',
        url: 'https://vod.provider.plex.tv/ad',
        method: 'GET',
        status: 200,
        resourceType: 'Fetch',
        mimeType: 'application/xml',
        isThirdParty: true,
        wallTime: 1765800005,
        bodyHash: 'hash_xml_1',
      },
      {
        requestId: 'r6',
        url: 'https://api.vudu.com/api2/',
        method: 'POST',
        status: 200,
        resourceType: 'XHR',
        mimeType: 'application/json',
        isThirdParty: true,
        wallTime: 1765800006,
        postData:
          'contentType=application/x-vudu-url-note&query=_type%3DadvertContentStreamingSessionStart%26accountId%3D98588101%26sessionKey%3D1NPR_secret_key_xyz%26adobeEcid%3D73921260518170785237',
        bodyHash: 'hash_vudu_1',
      },
    ];

    const bodiesByHash = new Map([
      [
        'hash_json_1',
        {
          ext: 'json',
          content: JSON.stringify({
            user: { email: 'user@yahoo.com', displayName: 'RealUserName', jwt: secretJwt },
            beaconUrl: 'https://track.example.com/e?device_id=json_dev_999&ok=1',
            ok: true,
          }),
        },
      ],
      [
        'hash_xml_1',
        {
          ext: 'xml',
          content: [
            '<VAST version="3.0">',
            '  <Error><![CDATA[https://vod.provider.plex.tv/ad/err?code=[ERRORCODE]&userId=919300845&msToken=xml_tok_777]]></Error>',
            '  <Impression>https://track.example.com/p?keep=1&amp;external_user_id=xml_ext_888</Impression>',
            '</VAST>',
          ].join('\n'),
        },
      ],
      [
        'hash_vudu_1',
        {
          ext: 'json',
          content: '/*-secure-{"_type":"accountStatus","accountId":["98588101"],"userId":["vudu_uid_555"],"state":["active"]}*/',
        },
      ],
      ['hash_m3u8_1', { ext: 'm3u8', content: manifestText }],
      ['hash_shot_1', { ext: 'webp', content: shotBytes }],
      ['hash_js_1', { ext: 'js', content: `const e = "leak@js.org"; const token = "${secretJwt}"; const keep = 123;` }],
    ]);

    const scripts = [
      {
        scriptId: 's1',
        url: 'https://www.yahoo.com/app.js?sig=mysig123',
        hash: 'hash_js_1',
        length: 60,
      },
    ];

    const events = [
      {
        kind: 'ws',
        wsEvent: 'frame_sent',
        url: 'wss://irc-ws.chat.twitch.tv/',
        payload: 'PASS oauth:ws_secret_987\r\nNICK my_twitch_nick\r\nJOIN #chan',
      },
      {
        kind: 'hook',
        hookType: 'cookie_write',
        frameUrl: 'https://www.yahoo.com/?token=hook_url_secret',
        data: {
          name: 'SID',
          value: 'cookie_hook_secret',
          valuePreview: 'cookie_hook_secret',
          stack: 'Error\n    at chrome-extension://abcdefghijklmnopabcdefghijklmnop/inject.js:1:1',
        },
      },
      {
        kind: 'hook',
        hookType: 'storage_write',
        data: {
          area: 'localStorage',
          key: 'auth_blob',
          valuePreview: 'storage_hook_secret',
        },
      },
      {
        kind: 'hook',
        hookType: 'unpack_atob',
        data: {
          api: 'atob',
          preview: 'email=unpack@example.com',
          fullText: `{"email":"unpack@example.com","jwt":"${secretJwt}","marker":"kept"}`,
        },
      },
      {
        kind: 'console',
        level: 'error',
        text: `Logged in as console_user@yahoo.com with Bearer abcd1234efgh5678`,
        stack: [
          {
            url: 'chrome-extension://abcdefghijklmnopabcdefghijklmnop/proxy.js',
            lineNumber: 1,
            columnNumber: 1,
          },
        ],
        stackFrames: [
          {
            functionName: 'proxyCall',
            url: 'chrome-extension://abcdefghijklmnopabcdefghijklmnop/proxy.js',
            lineNumber: 386,
            columnNumber: 47,
          },
        ],
      },
      {
        kind: 'audit',
        timestamp: 1765800005000,
        code: 'CookieIssue',
        summary: `cookie=SyncRTB4@.pubmatic.com | WarnThirdPartyPhaseout | https://simage2.pubmatic.com/AdServer/Pug?piggybackCookie=audit_pig_secret&external_user_id=audit_ext_secret&msToken=audit_ms_secret&enc=${secretJwe}&gdpr=0`,
        details: {
          cookieName: 'SyncRTB4',
          cookieDomain: '.pubmatic.com',
          url: `https://simage2.pubmatic.com/AdServer/Pug?piggybackCookie=audit_pig_secret&external_user_id=audit_ext_secret&msToken=audit_ms_secret&gdpr=0`,
          blockedURL: `https://blocked.example.com/hit?device_id=audit_dev_secret`,
          warningReasons: ['WarnThirdPartyPhaseout'],
        },
      },
    ];

    const initialHtml = { html: `<html><body>Welcome initial@yahoo.com <!-- ${secretJwe} --></body></html>` };
    const latestSnapshot = {
      renderedHtml: `<html><body>Rendered rendered@yahoo.com <!-- ${secretJwt} ${secretJwe} --></body></html>`,
      screenshotHash: 'hash_shot_1',
      screenshotExt: 'webp',
      storage: {
        cookies: [
          { name: '_uid', value: exfilToken, domain: '.yahoo.com', path: '/' },
          { name: 'tracker_c', value: 'trk_val', domain: '.adtracker.example', path: '/' },
          { name: 'bank_session', value: 'MY_REAL_BANK_COOKIE', domain: '.mybank.com', path: '/' },
          { name: 'NID', value: 'google_domain_cookie', domain: '.google.com', path: '/' },
          { name: 'WWWC', value: 'google_exact_host_cookie', domain: 'www.google.com', path: '/' },
          { name: 'OSID', value: 'GEMINI_PROFILE_COOKIE', domain: 'gemini.google.com', path: '/' },
          { name: 'OSID', value: 'MYACCOUNT_PROFILE_COOKIE', domain: 'myaccount.google.com', path: '/' },
        ],
        localStorage: {
          count: 1,
          items: [{ key: 'profile_uid', value: exfilToken }],
        },
        sessionStorage: {
          count: 1,
          items: { session_secret: 'ss_secret_val' },
        },
        indexedDB: [{ name: 'appdb', stores: [{ name: 'kv', sampleKeys: ['user-email-key'] }] }],
      },
    };

    const bundle = buildBundleFiles({
      session,
      requests,
      bodiesByHash,
      scripts,
      events,
      initialHtml,
      latestSnapshot,
      sanitize: true,
    });

    // Filename suffix & metadata flags
    assert.ok(bundle.timestampSegment.endsWith('_sanitized'));
    assert.ok(bundle.rootFolderName.endsWith('_sanitized'));
    const meta = JSON.parse(bundle.files.get('meta.json'));
    const index = JSON.parse(bundle.files.get('INDEX.json'));
    assert.equal(meta.sanitized, true);
    assert.equal(index.session.sanitized, true);
    assert.equal(meta.counts.hasScreenshot, false);
    assert.equal(bundle.files.has('dom/screenshot.webp'), false);

    // summary.md and README.md mark bundle as sanitized
    const summaryMd = bundle.files.get('summary.md');
    assert.match(summaryMd, /\*\*Sanitized for Sharing:\*\* Yes/);
    assert.match(bundle.files.get('README.md'), /Start with `INDEX\.json`\./);
    assert.match(bundle.files.get('README.md'), /sanitized for sharing/i);
    assert.doesNotMatch(summaryMd, /topsecret_url_tok/);
    assert.doesNotMatch(summaryMd, new RegExp(exfilToken));

    // Cookies filtered to exact observed hosts + parent dot-domains; unrelated subdomains dropped; all values redacted
    const storageJson = JSON.parse(bundle.files.get('runtime/storage.json'));
    assert.equal(storageJson.cookies.length, 4);
    assert.ok(storageJson.cookies.every((c) => c.value === '[REDACTED]'));
    assert.ok(!storageJson.cookies.some((c) => c.domain.includes('mybank.com')));
    assert.ok(!storageJson.cookies.some((c) => c.domain === 'gemini.google.com'));
    assert.ok(!storageJson.cookies.some((c) => c.domain === 'myaccount.google.com'));
    assert.ok(storageJson.cookies.some((c) => c.domain === '.google.com'));
    assert.ok(storageJson.cookies.some((c) => c.domain === 'www.google.com'));
    assert.equal(storageJson.localStorage.items[0].value, '[REDACTED]');
    assert.equal(storageJson.sessionStorage.items.session_secret, '[REDACTED]');
    assert.deepEqual(storageJson.indexedDB[0].stores[0].sampleKeys, []);

    // HAR headers: Cookie names kept, Set-Cookie attributes preserved, Authorization scheme preserved, IP/device/token/crumb redacted
    const har = JSON.parse(bundle.files.get('network/requests.har'));
    const r1Entry = har.log.entries.find((e) => e.request.url.includes('/api/profile'));
    const headerVal = (list, name) => list.find((h) => h.name.toLowerCase() === name.toLowerCase())?.value;
    assert.equal(headerVal(r1Entry.request.headers, 'cookie'), 'B=[REDACTED]; Y=[REDACTED]');
    assert.equal(headerVal(r1Entry.request.headers, 'authorization'), 'Bearer [REDACTED]');
    assert.equal(headerVal(r1Entry.request.headers, 'x-device-id'), '[REDACTED]');
    assert.equal(headerVal(r1Entry.request.headers, 'x-forwarded-for'), '[REDACTED]');
    assert.equal(headerVal(r1Entry.request.headers, 'x-crumb'), '[REDACTED]');
    assert.equal(headerVal(r1Entry.request.headers, 'x-client-data'), '[REDACTED]');
    assert.equal(headerVal(r1Entry.request.headers, 'x-tt-embed-token'), '[REDACTED]');
    assert.equal(headerVal(r1Entry.request.headers, 'x-custom-auth-token'), '[REDACTED]');
    const setCookieVal = headerVal(r1Entry.response.headers, 'set-cookie');
    assert.match(setCookieVal, /^SID=\[REDACTED\]/);
    assert.match(setCookieVal, /SameSite=None/);
    assert.match(setCookieVal, /HttpOnly/);
    assert.doesNotMatch(setCookieVal, /set_cookie_secret_val/);

    // privacyIntel preserves setCookieAudit, ssaiManifests, and idExfiltration with redacted previews
    const privacyIntel = JSON.parse(bundle.files.get('runtime/privacy-intel.json'));
    assert.ok(privacyIntel.setCookieAudit.length > 0);
    assert.equal(privacyIntel.setCookieAudit[0].name, 'SID');
    assert.equal(privacyIntel.setCookieAudit[0].sameSite, 'none');
    assert.equal(privacyIntel.setCookieAudit[0].httpOnly, true);
    assert.ok(privacyIntel.ssaiManifests.stitchedAdCount > 0);
    assert.ok(privacyIntel.idExfiltration.length >= 1);
    assert.equal(privacyIntel.idExfiltration[0].tokenPreview, '[REDACTED]');
    assert.doesNotMatch(JSON.stringify(privacyIntel.idExfiltration), new RegExp(exfilToken));

    // Scrubbing across requests.jsonl, websockets.jsonl, mutations.jsonl, console.jsonl, rendered.html, initial.html, unpacked-blobs, scripts, decoded-tokens
    const reqJsonl = bundle.files.get('network/requests.jsonl');
    assert.doesNotMatch(reqJsonl, /user@yahoo\.com/);
    assert.doesNotMatch(reqJsonl, /tok_post_xyz/);
    assert.doesNotMatch(reqJsonl, /abcdefghijklmnopabcdefghijklmnop/);

    const wsJsonl = bundle.files.get('network/websockets.jsonl');
    assert.doesNotMatch(wsJsonl, /ws_secret_987/);
    assert.doesNotMatch(wsJsonl, /my_twitch_nick/);
    assert.match(wsJsonl, /PASS oauth:\[REDACTED\]/);
    assert.match(wsJsonl, /NICK \[REDACTED\]/);

    const mutationsJsonl = bundle.files.get('dom/mutations.jsonl');
    assert.doesNotMatch(mutationsJsonl, /cookie_hook_secret/);
    assert.doesNotMatch(mutationsJsonl, /storage_hook_secret/);
    assert.doesNotMatch(mutationsJsonl, /hook_url_secret/);
    assert.doesNotMatch(mutationsJsonl, /unpack@example\.com/);
    assert.doesNotMatch(mutationsJsonl, /abcdefghijklmnopabcdefghijklmnop/);

    const consoleJsonl = bundle.files.get('runtime/console.jsonl');
    assert.doesNotMatch(consoleJsonl, /console_user@yahoo\.com/);
    assert.doesNotMatch(consoleJsonl, /abcd1234efgh5678/);
    assert.doesNotMatch(consoleJsonl, /abcdefghijklmnopabcdefghijklmnop/);
    assert.match(consoleJsonl, /redacted-ext-id/);
    assert.doesNotMatch(summaryMd, /abcdefghijklmnopabcdefghijklmnop/);
    assert.match(summaryMd, /redacted-ext-id/);

    assert.doesNotMatch(bundle.files.get('dom/initial.html'), /initial@yahoo\.com/);
    assert.doesNotMatch(bundle.files.get('dom/rendered.html'), /rendered@yahoo\.com/);
    assert.doesNotMatch(bundle.files.get('dom/rendered.html'), /sig_secret_999/);

    // Audit summary & details scrubbed while preserving non-sensitive structure
    const auditsJsonl = bundle.files.get('runtime/audits.jsonl');
    assert.ok(auditsJsonl);
    const auditRecord = JSON.parse(auditsJsonl.trim());
    assert.equal(auditRecord.code, 'CookieIssue');
    assert.equal(auditRecord.details.cookieName, 'SyncRTB4');
    assert.deepEqual(auditRecord.details.warningReasons, ['WarnThirdPartyPhaseout']);
    assert.match(auditRecord.summary, /piggybackCookie=\[REDACTED\]/);
    assert.match(auditRecord.summary, /external_user_id=\[REDACTED\]/);
    assert.match(auditRecord.summary, /msToken=\[REDACTED\]/);
    assert.match(auditRecord.summary, /enc=\[REDACTED_JWE\]/);
    assert.match(auditRecord.summary, /gdpr=0/);
    assert.match(auditRecord.details.blockedURL, /device_id=\[REDACTED\]/);

    // Embedded URLs inside XML CDATA, &amp;-encoded XML, and JSON bodies are scrubbed cleanly
    const xmlBody = bundle.files.get('network/bodies/hash_xml_1.xml');
    assert.ok(xmlBody);
    assert.match(
      xmlBody,
      /<!\[CDATA\[https:\/\/vod\.provider\.plex\.tv\/ad\/err\?code=\[ERRORCODE\]&userId=\[REDACTED\]&msToken=\[REDACTED\]\]\]>/,
    );
    assert.match(
      xmlBody,
      /<Impression>https:\/\/track\.example\.com\/p\?keep=1&amp;external_user_id=\[REDACTED\]<\/Impression>/,
    );
    const jsonBody = bundle.files.get('network/bodies/hash_json_1.json');
    assert.ok(jsonBody);
    assert.match(jsonBody, /device_id=\[REDACTED\]&ok=1/);

    // Vudu nested form-encoded POST body & array-wrapped JSON response
    const vuduBody = bundle.files.get('network/bodies/hash_vudu_1.json');
    assert.ok(vuduBody);
    assert.match(vuduBody, /"_type":"accountStatus"/);
    assert.match(vuduBody, /"state":\["active"\]/);
    assert.match(vuduBody, /"accountId":\["\[REDACTED\]"\]/);
    assert.match(vuduBody, /"userId":\["\[REDACTED\]"\]/);
    assert.match(reqJsonl, /advertContentStreamingSessionStart/);

    // Check every exported text file for leaked raw secrets / JWTs / JWEs / audit URL IDs / body URLs / Vudu IDs / bank cookies / emails
    const forbidden = [
      '98588101',
      '1NPR_secret_key_xyz',
      '73921260518170785237',
      'vudu_uid_555',
      'raw_cookie_b',
      'set_cookie_secret_val',
      'dev-secret-111',
      '203.0.113.42',
      'crumb_secret_abc',
      'finch_cohort_xyz',
      'tiktok_embed_sig',
      'custom_auth_secret',
      'MY_REAL_BANK_COOKIE',
      'GEMINI_PROFILE_COOKIE',
      'MYACCOUNT_PROFILE_COOKIE',
      'google_domain_cookie',
      'google_exact_host_cookie',
      'gemini.google.com',
      'myaccount.google.com',
      'ss_secret_val',
      'user-email-key',
      'sig_secret_999',
      'bundle_jwe_cipher_secret',
      'bundle_jwe_tag_secret',
      'audit_pig_secret',
      'audit_ext_secret',
      'audit_ms_secret',
      'audit_dev_secret',
      '919300845',
      'xml_tok_777',
      'xml_ext_888',
      'json_dev_999',
      'RealUserName',
      'leak@js.org',
      'unpack@example.com',
      'ws_secret_987',
      'my_twitch_nick',
      exfilToken,
    ];
    for (const [path, content] of bundle.files.entries()) {
      if (typeof content !== 'string') continue;
      for (const secret of forbidden) {
        assert.equal(content.includes(secret), false, `Found leaked "${secret}" in ${path}`);
      }
    }

    // Caller inputs must NOT be mutated (re-export raw still has originals)
    assert.equal(latestSnapshot.screenshotHash, 'hash_shot_1');
    assert.equal(latestSnapshot.storage.cookies.length, 7);
    assert.equal(latestSnapshot.storage.cookies[0].value, exfilToken);
    assert.equal(latestSnapshot.storage.localStorage.items[0].value, exfilToken);
    assert.equal(requests[0].requestHeaders.Cookie, 'B=raw_cookie_b; Y=raw_cookie_y');
    assert.ok(bodiesByHash.get('hash_json_1').content.includes('RealUserName'));
    assert.equal(events[1].data.valuePreview, 'cookie_hook_secret');

    const rawBundle = buildBundleFiles({
      session,
      requests,
      bodiesByHash,
      scripts,
      events,
      initialHtml,
      latestSnapshot,
      sanitize: false,
    });
    assert.equal(rawBundle.files.has('dom/screenshot.webp'), true);
    assert.equal(JSON.parse(rawBundle.files.get('meta.json')).sanitized, false);
    assert.equal(rawBundle.timestampSegment.endsWith('_sanitized'), false);
  });
});
