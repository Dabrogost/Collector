import { bytesToBase64 } from './util.js';

const TEXT_ENCODER = new TextEncoder();

function normalizeHttpVersion(proto) {
  const p = String(proto || '').trim().toLowerCase();
  if (!p) return 'HTTP/1.1';
  if (p === 'h2' || p === 'http/2' || p === 'http/2.0') return 'HTTP/2.0';
  if (p === 'h3' || p === 'http/3' || p === 'http/3.0') return 'HTTP/3';
  if (p === 'http/1.1') return 'HTTP/1.1';
  if (p === 'http/1.0') return 'HTTP/1.0';
  return proto;
}

function mergeHeaders(baseHeaders, extraHeaders) {
  const merged = new Map();
  const apply = (obj) => {
    if (!obj || typeof obj !== 'object') return;
    for (const [k, v] of Object.entries(obj)) {
      if (v === undefined || v === null) continue;
      merged.set(k.toLowerCase(), { name: k, value: Array.isArray(v) ? v.join(', ') : String(v) });
    }
  };
  apply(baseHeaders);
  apply(extraHeaders);
  return Array.from(merged.values());
}

function parseQueryString(url) {
  try {
    const parsed = new URL(url);
    const params = [];
    for (const [name, value] of parsed.searchParams.entries()) {
      params.push({ name, value });
    }
    return params;
  } catch {
    return [];
  }
}

function parseRequestCookies(headersList) {
  const cookies = [];
  for (const h of headersList) {
    if (h.name.toLowerCase() !== 'cookie') continue;
    const parts = h.value.split(';');
    for (const part of parts) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const eq = trimmed.indexOf('=');
      if (eq === -1) {
        cookies.push({ name: trimmed, value: '' });
      } else {
        cookies.push({ name: trimmed.slice(0, eq).trim(), value: trimmed.slice(eq + 1).trim() });
      }
    }
  }
  return cookies;
}

function parseResponseCookies(headersList) {
  const cookies = [];
  for (const h of headersList) {
    if (h.name.toLowerCase() !== 'set-cookie') continue;
    const lines = h.value.split(/\r?\n/);
    for (const line of lines) {
      const firstSemi = line.split(';')[0]?.trim();
      if (!firstSemi) continue;
      const eq = firstSemi.indexOf('=');
      if (eq === -1) continue;
      cookies.push({
        name: firstSemi.slice(0, eq).trim(),
        value: firstSemi.slice(eq + 1).trim(),
      });
    }
  }
  return cookies;
}

function computeTimings(req) {
  const t = req.timing;
  const totalSec =
    typeof req.finishedTimestamp === 'number' && typeof req.timestamp === 'number'
      ? Math.max(0, req.finishedTimestamp - req.timestamp)
      : 0;
  const totalMs = totalSec * 1000;

  if (!t || typeof t !== 'object') {
    return {
      timings: {
        blocked: -1,
        dns: -1,
        connect: -1,
        send: 0,
        wait: Math.max(0, Number(totalMs.toFixed(2))),
        receive: 0,
        ssl: -1,
      },
      time: Math.max(0, Number(totalMs.toFixed(2))),
    };
  }

  const dns = t.dnsStart >= 0 && t.dnsEnd >= t.dnsStart ? Number((t.dnsEnd - t.dnsStart).toFixed(2)) : -1;
  const connect = t.connectStart >= 0 && t.connectEnd >= t.connectStart ? Number((t.connectEnd - t.connectStart).toFixed(2)) : -1;
  const ssl = t.sslStart >= 0 && t.sslEnd >= t.sslStart ? Number((t.sslEnd - t.sslStart).toFixed(2)) : -1;
  const send = t.sendStart >= 0 && t.sendEnd >= t.sendStart ? Math.max(0, Number((t.sendEnd - t.sendStart).toFixed(2))) : 0;
  const wait = t.receiveHeadersEnd >= 0 && t.sendEnd >= 0 && t.receiveHeadersEnd >= t.sendEnd
    ? Math.max(0, Number((t.receiveHeadersEnd - t.sendEnd).toFixed(2)))
    : 0;
  const receive = totalMs > 0 && t.receiveHeadersEnd >= 0
    ? Math.max(0, Number((totalMs - t.receiveHeadersEnd).toFixed(2)))
    : 0;

  let blocked = -1;
  if (t.dnsStart >= 0) blocked = Math.max(0, Number(t.dnsStart.toFixed(2)));
  else if (t.connectStart >= 0) blocked = Math.max(0, Number(t.connectStart.toFixed(2)));
  else if (t.sendStart >= 0) blocked = Math.max(0, Number(t.sendStart.toFixed(2)));

  const sumTime = Math.max(
    0,
    Number(
      (
        (blocked > 0 ? blocked : 0) +
        (dns > 0 ? dns : 0) +
        (connect > 0 ? connect : 0) +
        send +
        wait +
        receive
      ).toFixed(2),
    ),
  );

  return {
    timings: { blocked, dns, connect, send, wait, receive, ssl },
    time: Math.max(sumTime, Number(totalMs.toFixed(2))),
  };
}

function estimateHeadersSize(headersList) {
  if (!headersList.length) return -1;
  let size = 0;
  for (const h of headersList) {
    size += h.name.length + h.value.length + 4;
  }
  return size;
}

/**
 * Build a valid HAR 1.2 object from stored session, requests, and bodiesByHash.
 * @param {{ session: object, requests?: object[], bodiesByHash?: Map<string, object> }} params
 */
export function buildHar({ session, requests = [], bodiesByHash = new Map() }) {
  const pageId = session?.id || 'page_1';
  const startedIso = new Date(session?.startedAt || Date.now()).toISOString();

  const sorted = [...requests].sort(
    (a, b) => (a.wallTime || a.timestamp || 0) - (b.wallTime || b.timestamp || 0),
  );

  const entries = sorted.map((req) => {
    const reqHeaders = mergeHeaders(req.requestHeaders, req.requestHeadersExtra);
    const respHeaders = mergeHeaders(req.responseHeaders, req.responseHeadersExtra);
    const { timings, time } = computeTimings(req);
    const bodyRecord = req.bodyHash ? bodiesByHash.get(req.bodyHash) : null;

    const content = {
      size: bodyRecord?.size ?? req.bodySize ?? Math.max(0, Number(req.encodedDataLength) || 0),
      mimeType: req.mimeType || bodyRecord?.mimeType || 'application/octet-stream',
    };

    if (bodyRecord) {
      if (typeof bodyRecord.content === 'string') {
        content.text = bodyRecord.content;
      } else if (bodyRecord.content instanceof Uint8Array || ArrayBuffer.isView(bodyRecord.content)) {
        content.text = bytesToBase64(bodyRecord.content);
        content.encoding = 'base64';
      }
    }

    const httpVersion = normalizeHttpVersion(req.protocol);
    const requestObj = {
      method: req.method || 'GET',
      url: req.url || '',
      httpVersion,
      headers: reqHeaders,
      queryString: parseQueryString(req.url || ''),
      cookies: parseRequestCookies(reqHeaders),
      headersSize: estimateHeadersSize(reqHeaders),
      bodySize: req.postData ? TEXT_ENCODER.encode(req.postData).byteLength : 0,
    };

    if (req.postData) {
      const contentTypeHeader = reqHeaders.find((h) => h.name.toLowerCase() === 'content-type');
      requestObj.postData = {
        mimeType: contentTypeHeader?.value || 'application/x-www-form-urlencoded',
        text: req.postData,
      };
    }

    const responseObj = {
      status: req.status ?? 0,
      statusText: req.statusText || (req.failed ? req.errorText || 'Failed' : ''),
      httpVersion,
      headers: respHeaders,
      cookies: parseResponseCookies(respHeaders),
      content,
      redirectURL:
        respHeaders.find((h) => h.name.toLowerCase() === 'location')?.value || '',
      headersSize: estimateHeadersSize(respHeaders),
      bodySize: Math.max(0, Number(req.encodedDataLength) || 0),
    };

    const startedDateTime = new Date(
      req.wallTime ? req.wallTime * 1000 : (session?.startedAt || Date.now()),
    ).toISOString();

    return {
      pageref: pageId,
      startedDateTime,
      time,
      request: requestObj,
      response: responseObj,
      cache: {},
      timings,
      serverIPAddress: req.remoteIPAddress || '',
      _resourceType: req.resourceType || 'Other',
      _isThirdParty: Boolean(req.isThirdParty),
      _tags: Array.isArray(req.tags) ? req.tags : [],
      _bodyHash: req.bodyHash || null,
      _initiator: req.initiator || null,
      _failed: Boolean(req.failed),
      _errorText: req.errorText || null,
      _blockedReason: req.blockedReason || null,
    };
  });

  const onLoadMs =
    session?.endedAt && session?.startedAt
      ? Math.max(0, session.endedAt - session.startedAt)
      : -1;

  return {
    log: {
      version: '1.2',
      creator: {
        name: 'DevTools RE & Ad-Block Collector',
        version: '1.0.0',
      },
      pages: [
        {
          startedDateTime: startedIso,
          id: pageId,
          title: session?.title || session?.url || session?.hostname || 'Captured Page',
          pageTimings: {
            onContentLoad: -1,
            onLoad: onLoadMs,
          },
        },
      ],
      entries,
    },
  };
}
