import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildHar } from '../src/shared/har.js';

describe('har.js', () => {
  it('builds a valid HAR 1.2 structure with headers, query params, cookies, timings, and text/binary bodies', () => {
    const session = {
      id: 'sess_test_1',
      hostname: 'example.com',
      url: 'https://example.com/',
      title: 'Example Page',
      startedAt: 1700000000000,
      endedAt: 1700000002500,
    };

    const requests = [
      {
        requestId: 'r2',
        url: 'https://cdn.adnetwork.example/script.js?cb=123',
        method: 'GET',
        status: 200,
        statusText: 'OK',
        protocol: 'h2',
        resourceType: 'Script',
        mimeType: 'application/javascript',
        requestHeaders: { Accept: '*/*' },
        requestHeadersExtra: { Cookie: 'sid=abc; theme=dark' },
        responseHeaders: { 'Content-Type': 'application/javascript' },
        responseHeadersExtra: { 'Set-Cookie': 'tracker=xyz; Path=/; HttpOnly' },
        wallTime: 1700000001.2,
        timestamp: 100.2,
        finishedTimestamp: 100.45,
        timing: {
          dnsStart: 2,
          dnsEnd: 7,
          connectStart: 7,
          connectEnd: 17,
          sslStart: 10,
          sslEnd: 17,
          sendStart: 17,
          sendEnd: 18,
          receiveHeadersEnd: 58,
        },
        encodedDataLength: 512,
        bodyHash: 'aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
        bodySize: 19,
        isThirdParty: true,
        tags: ['script', 'ad/tracker-keyword'],
        initiator: { type: 'parser', url: 'https://example.com/', lineNumber: 12, stack: [] },
      },
      {
        requestId: 'r1',
        url: 'https://example.com/api/ping',
        method: 'POST',
        status: 204,
        statusText: 'No Content',
        protocol: 'h2',
        resourceType: 'Fetch',
        mimeType: 'application/octet-stream',
        requestHeaders: { 'Content-Type': 'application/json' },
        postData: '{"ok":true}',
        responseHeaders: {},
        wallTime: 1700000000.5,
        timestamp: 100.0,
        finishedTimestamp: 100.1,
        encodedDataLength: 0,
        bodyHash: 'bbbb1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
        isThirdParty: false,
        tags: ['xhr/fetch'],
      },
    ];

    const bodiesByHash = new Map([
      [
        'aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
        { hash: 'aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222', content: 'console.log("ad");', size: 18, isText: true },
      ],
      [
        'bbbb1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222',
        { hash: 'bbbb1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222', content: new Uint8Array([1, 2, 3]), size: 3, isText: false },
      ],
    ]);

    const har = buildHar({ session, requests, bodiesByHash });

    assert.equal(har.log.version, '1.2');
    assert.equal(har.log.pages.length, 1);
    assert.equal(har.log.pages[0].pageTimings.onLoad, 2500);
    assert.equal(har.log.entries.length, 2);

    // Chronologically sorted: r1 first, then r2
    const [e1, e2] = har.log.entries;
    assert.equal(e1.request.url, 'https://example.com/api/ping');
    assert.equal(e1.request.httpVersion, 'HTTP/2.0');
    assert.equal(e1.request.bodySize, 11);
    assert.equal(e1.request.postData.text, '{"ok":true}');
    assert.equal(e1.response.content.encoding, 'base64');
    assert.equal(e1.response.content.text, 'AQID');

    assert.equal(e2.request.url, 'https://cdn.adnetwork.example/script.js?cb=123');
    assert.equal(e2.request.httpVersion, 'HTTP/2.0');
    assert.deepEqual(e2.request.queryString, [{ name: 'cb', value: '123' }]);
    assert.equal(e2.request.cookies.length, 2);
    assert.equal(e2.response.cookies[0].name, 'tracker');
    assert.equal(e2.response.content.text, 'console.log("ad");');
    assert.equal(e2.timings.dns, 5);
    assert.equal(e2.timings.connect, 10);
    assert.equal(e2.timings.ssl, 7);
    assert.ok(e2.timings.send >= 0 && e2.timings.wait >= 0 && e2.timings.receive >= 0);
    assert.equal(e2._isThirdParty, true);

    // UTF-8 multi-byte postData size check
    const utf8Har = buildHar({
      session,
      requests: [{ requestId: 'r3', url: 'https://example.com/utf8', method: 'POST', postData: '€', protocol: 'h3' }],
    });
    assert.equal(utf8Har.log.entries[0].request.bodySize, 3);
    assert.equal(utf8Har.log.entries[0].request.httpVersion, 'HTTP/3');
  });
});
