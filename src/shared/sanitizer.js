import { getHostname } from './classify.js';

const JWE_RE =
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const EXT_ID_RE = /chrome-extension:\/\/[a-p]{32}\//gi;
const BEARER_OAUTH_RE = /(\b(?:Bearer|OAuth)\s+)[A-Za-z0-9._~+/=-]{8,}/gi;
const IRC_PASS_RE = /(\bPASS\s+(?:oauth:)?)[^\s\r\n"']+/gi;
const IRC_NICK_RE = /((?:^|[\r\n]|\\r\\n|\\n)\s*NICK\s+)[^\s\r\n"'\\]+/gi;
const IRC_USER_RE = /((?:^|[\r\n]|\\r\\n|\\n)\s*USER\s+)([^\r\n"'\\]+)/gi;

const SENSITIVE_QUERY_PARAMS = new Set([
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'auth',
  'oauth',
  'session',
  'session_id',
  'sessionid',
  'sessionkey',
  'session_key',
  'adobeecid',
  'ecid',
  'sid',
  'uid',
  'user_id',
  'userid',
  'unique_id',
  'device_id',
  'deviceid',
  'client_id',
  'clientid',
  'visitor_id',
  'visitorid',
  'account_id',
  'accountid',
  'member_id',
  'memberid',
  'buyeruid',
  'dspuid',
  'partneruserid',
  'uuid',
  'guid',
  'fpid',
  'ppid',
  'ppuid',
  'puid',
  'nuid',
  'xuid',
  'tsig',
  'uid2',
  'uid2t',
  'uidd',
  'uiddt',
  'id5id',
  'tdid',
  'idfa',
  'gaid',
  'aaid',
  'auid',
  'cookie',
  'cookies',
  'crumb',
  '.crumb',
  'email',
  'mail',
  'phone',
  'pass',
  'password',
  'secret',
  'key',
  'api_key',
  'apikey',
  'sig',
  'signature',
  'jwt',
  'cs',
  'cu',
  'client_secret',
  'bearer',
  'csrf',
  'xsrf',
  'nonce',
]);

const SAFE_QUERY_PARAMS = new Set(['gpp_sid']);

const SENSITIVE_PARAM_PATTERNS = [
  /(?:token|crumb|csrf|xsrf|password|passwd|secret|apikey|api[_-]?key|oauth|bearer|signature|email|e-mail|phone)/i,
  /(?:^|[_.-])tkn$/i,
  /(?:^|[_.-]|[a-z])cookie(?:s|id)?$/i,
  /(?:^|[_.-])session(?:[_-]?(?:id|key|token))?$/i,
  /session[_-]?(?:id|key|token)$/i,
  /(?:user|device|visitor|account|member|viewer|subscriber|unique|browser|machine|fp|fingerprint)[_-]?(?:id|uid|guid|uuid|key|hash)$/i,
  /(?:^|[_.-])(?:uid|tuid|puid|ppuid|fpid|uuid|guid|sid)$/i,
  /^eid[_.-]/i,
];

function isSensitiveQueryParam(rawKey) {
  const key = String(rawKey || '').trim();
  if (!key) return false;
  const lower = key.toLowerCase();
  if (SAFE_QUERY_PARAMS.has(lower)) return false;
  if (SENSITIVE_QUERY_PARAMS.has(lower)) return true;
  return SENSITIVE_PARAM_PATTERNS.some((re) => re.test(key));
}

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'x-auth-token',
  'x-oauth-token',
  'x-csrf-token',
  'x-xsrf-token',
  'client-integrity',
  'x-api-key',
  'x-session-id',
  'x-device-id',
  'x-twitch-device-id',
  'x-forwarded-for',
  'cf-connecting-ip',
  'true-client-ip',
  'x-crumb',
  'x-client-data',
  'x-tt-embed-token',
]);

const SENSITIVE_HEADER_NAME_RE =
  /(?:^|[-_])(?:token|crumb|csrf|xsrf|auth|authorization|secret|session)(?:$|[-_])/i;

const SENSITIVE_JSON_KEYS = [
  'password',
  'pass',
  'token',
  'authToken',
  'auth_token',
  'oauth',
  'email',
  'emailAddress',
  'phone',
  'phoneNumber',
  'accessToken',
  'refreshToken',
  'secret',
  'sessionId',
  'session_id',
  'sessionKey',
  'session_key',
  'accountId',
  'account_id',
  'v\\.accountId',
  'userId',
  'deviceId',
  'adobeEcid',
  'ecid',
  'login',
  'username',
  'displayName',
  'viewer',
  'user_id',
  'first_party_user_id',
  'opaque_user_id',
  'unique_id',
  'device_id',
  'cookie',
];

const JSON_KV_RE = new RegExp(
  `("(?:${SENSITIVE_JSON_KEYS.join('|')})"\\s*:\\s*")((?:\\\\.|[^"\\\\])*)(")`,
  'gi',
);
const JSON_ARRAY_KV_RE = new RegExp(
  `("(?:${SENSITIVE_JSON_KEYS.join('|')})"\\s*:\\s*\\[\\s*")((?:\\\\.|[^"\\\\])*)("\\s*\\])`,
  'gi',
);

const FULL_SCRUB_EXTS = new Set(['json', 'html', 'htm', 'm3u8', 'mpd', 'txt', 'xml']);
const LIGHT_SCRUB_EXTS = new Set(['js', 'mjs', 'cjs', 'css']);

const REDACTED_MARKER_RE = /^\[REDACTED(?:_[A-Z]+)?\]$/;

function scrubLightText(text) {
  if (typeof text !== 'string' || !text) return text;
  return text
    .replace(JWE_RE, '[REDACTED_JWE]')
    .replace(JWT_RE, '[REDACTED_JWT]')
    .replace(EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(EXT_ID_RE, 'chrome-extension://[REDACTED_EXT_ID]/');
}

/**
 * Scrub JWTs, emails, extension IDs, IRC credentials, Bearer/OAuth tokens,
 * and JSON string values for sensitive user/auth keys.
 * @param {string} text
 * @returns {string}
 */
export function redactSensitiveText(text) {
  if (typeof text !== 'string' || !text) return text;
  let out = scrubLightText(text);
  out = out.replace(IRC_PASS_RE, '$1[REDACTED]');
  out = out.replace(IRC_NICK_RE, '$1[REDACTED]');
  out = out.replace(IRC_USER_RE, '$1[REDACTED]');
  out = out.replace(BEARER_OAUTH_RE, '$1[REDACTED]');
  out = out.replace(JSON_KV_RE, (full, prefix, val, suffix) => {
    if (!val || REDACTED_MARKER_RE.test(val)) return full;
    return `${prefix}[REDACTED]${suffix}`;
  });
  out = out.replace(JSON_ARRAY_KV_RE, (full, prefix, val, suffix) => {
    if (!val || REDACTED_MARKER_RE.test(val)) return full;
    return `${prefix}[REDACTED]${suffix}`;
  });
  return out;
}

/**
 * Redact sensitive query parameters, inline JWTs, emails, and extension IDs from a URL string.
 * @param {string} rawUrl
 * @returns {string}
 */
export function sanitizeUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) return rawUrl;
  const light = scrubLightText(rawUrl);
  if (!/^https?:\/\//i.test(light)) {
    return light;
  }
  try {
    const u = new URL(light);
    let changed = false;
    for (const [k, v] of Array.from(u.searchParams.entries())) {
      if (isSensitiveQueryParam(k)) {
        if (v && !REDACTED_MARKER_RE.test(v)) {
          u.searchParams.set(k, '[REDACTED]');
          changed = true;
        }
      } else if (v && (JWE_RE.test(v) || JWT_RE.test(v) || EMAIL_RE.test(v))) {
        JWE_RE.lastIndex = 0;
        JWT_RE.lastIndex = 0;
        EMAIL_RE.lastIndex = 0;
        u.searchParams.set(k, scrubLightText(v));
        changed = true;
      }
      JWE_RE.lastIndex = 0;
      JWT_RE.lastIndex = 0;
      EMAIL_RE.lastIndex = 0;
    }
    if (!changed) return light;
    return u
      .toString()
      .replace(/%5BREDACTED%5D/g, '[REDACTED]')
      .replace(/%5BREDACTED_JWE%5D/g, '[REDACTED_JWE]')
      .replace(/%5BREDACTED_JWT%5D/g, '[REDACTED_JWT]')
      .replace(/%5BREDACTED_EMAIL%5D/g, '[REDACTED_EMAIL]');
  } catch {
    return light;
  }
}

/**
 * Redact cookie values while preserving cookie names.
 * @param {string} value
 * @returns {string}
 */
export function redactCookieHeader(value) {
  if (typeof value !== 'string' || !value.trim()) return value;
  return value
    .split(';')
    .map((part) => {
      const trimmed = part.trim();
      if (!trimmed) return '';
      const eq = trimmed.indexOf('=');
      if (eq === -1) return trimmed;
      const name = trimmed.slice(0, eq).trim();
      return `${name}=[REDACTED]`;
    })
    .filter(Boolean)
    .join('; ');
}

function redactSingleSetCookie(line) {
  if (typeof line !== 'string' || !line.trim()) return line;
  const parts = line.split(';');
  const first = parts[0] || '';
  const eq = first.indexOf('=');
  if (eq === -1) return line;
  const name = first.slice(0, eq).trim();
  const attrs = parts.slice(1).map((p) => p.trim()).filter(Boolean);
  return [`${name}=[REDACTED]`, ...attrs].join('; ');
}

/**
 * Redact Set-Cookie value(s) while preserving cookie names and attribute structure.
 * @param {string | string[]} value
 * @returns {string | string[]}
 */
export function redactSetCookieHeader(value) {
  if (Array.isArray(value)) {
    return value.map((item) => redactSingleSetCookie(String(item ?? '')));
  }
  if (typeof value !== 'string') return value;
  return value
    .split(/\r?\n/)
    .map((line) => redactSingleSetCookie(line))
    .join('\n');
}

function redactAuthHeaderValue(value) {
  const str = String(value ?? '').trim();
  const schemeMatch = str.match(/^(Bearer|OAuth|Basic)\s+/i);
  if (schemeMatch) {
    return `${schemeMatch[1]} [REDACTED]`;
  }
  return '[REDACTED]';
}

function sanitizeHeaders(headers) {
  if (!headers || typeof headers !== 'object') return headers;
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (lower === 'cookie') {
      out[k] = Array.isArray(v)
        ? v.map((item) => redactCookieHeader(String(item ?? '')))
        : redactCookieHeader(String(v ?? ''));
    } else if (lower === 'set-cookie') {
      out[k] = redactSetCookieHeader(v);
    } else if (SENSITIVE_HEADERS.has(lower) || SENSITIVE_HEADER_NAME_RE.test(lower)) {
      out[k] = Array.isArray(v)
        ? v.map((item) => redactAuthHeaderValue(item))
        : redactAuthHeaderValue(v);
    } else if (typeof v === 'string') {
      out[k] = redactSensitiveText(v);
    } else if (Array.isArray(v)) {
      out[k] = v.map((item) => (typeof item === 'string' ? redactSensitiveText(item) : item));
    } else {
      out[k] = v;
    }
  }
  return out;
}

function sanitizeInitiator(initiator) {
  if (!initiator || typeof initiator !== 'object') return initiator;
  return {
    ...initiator,
    ...(typeof initiator.url === 'string' ? { url: sanitizeUrl(initiator.url) } : {}),
    ...(Array.isArray(initiator.stack)
      ? {
          stack: initiator.stack.map((frame) =>
            frame && typeof frame === 'object'
              ? {
                  ...frame,
                  ...(typeof frame.url === 'string' ? { url: sanitizeUrl(frame.url) } : {}),
                }
              : frame,
          ),
        }
      : {}),
  };
}

function buildExfilTokenValues(latestSnapshot, idExfiltration) {
  const tokens = new Set();
  if (!Array.isArray(idExfiltration) || idExfiltration.length === 0) return [];
  const candidates = [];
  const storage = latestSnapshot?.storage;
  if (storage && typeof storage === 'object') {
    for (const c of storage.cookies || []) {
      if (typeof c?.value === 'string' && c.value.length >= 8) candidates.push(c.value);
    }
    for (const area of [storage.localStorage, storage.sessionStorage]) {
      const items = area?.items;
      if (Array.isArray(items)) {
        for (const item of items) {
          if (typeof item?.value === 'string' && item.value.length >= 8) candidates.push(item.value);
        }
      } else if (items && typeof items === 'object') {
        for (const v of Object.values(items)) {
          if (typeof v === 'string' && v.length >= 8) candidates.push(v);
        }
      }
    }
  }
  for (const entry of idExfiltration) {
    const preview = String(entry?.tokenPreview || '').replace(/…$/, '');
    const targetLen = Number(entry?.tokenLength) || 0;
    if (!preview) continue;
    for (const val of candidates) {
      if (val.startsWith(preview) && (!targetLen || val.length === targetLen)) {
        tokens.add(val);
      }
    }
  }
  return Array.from(tokens).sort((a, b) => b.length - a.length);
}

function scrubExfilTokens(text, exfilTokens) {
  if (typeof text !== 'string' || !text || !exfilTokens || exfilTokens.length === 0) return text;
  let out = text;
  for (const tok of exfilTokens) {
    if (out.includes(tok)) {
      out = out.split(tok).join('[REDACTED]');
    }
    const enc = encodeURIComponent(tok);
    if (enc !== tok && out.includes(enc)) {
      out = out.split(enc).join('[REDACTED]');
    }
  }
  return out;
}

function scrubFormEncodedBody(text, depth = 0) {
  if (typeof text !== 'string' || !text || depth > 2) return text;
  const trimmed = text.trimStart();
  if (depth === 0 && (trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed.startsWith('<'))) {
    return text;
  }
  if (!text.includes('=')) return text;

  let changed = false;
  const parts = text.split('&');
  const outParts = parts.map((part) => {
    const eq = part.indexOf('=');
    if (eq === -1) return part;
    const rawKey = part.slice(0, eq);
    const rawVal = part.slice(eq + 1);
    if (!rawVal) return part;

    let decodedKey = rawKey;
    try {
      decodedKey = decodeURIComponent(rawKey.replace(/\+/g, ' '));
    } catch {}

    if (isSensitiveQueryParam(decodedKey)) {
      if (REDACTED_MARKER_RE.test(rawVal)) return part;
      changed = true;
      return `${rawKey}=[REDACTED]`;
    }

    if (depth < 2 && /%3d/i.test(rawVal) && /%26/i.test(rawVal)) {
      try {
        const decodedVal = decodeURIComponent(rawVal);
        const scrubbedInner = scrubFormEncodedBody(decodedVal, depth + 1);
        if (scrubbedInner !== decodedVal) {
          changed = true;
          const reencoded = encodeURIComponent(scrubbedInner)
            .replace(/%5BREDACTED%5D/g, '[REDACTED]')
            .replace(/%5BREDACTED_JWT%5D/g, '[REDACTED_JWT]')
            .replace(/%5BREDACTED_JWE%5D/g, '[REDACTED_JWE]');
          return `${rawKey}=${reencoded}`;
        }
      } catch {}
    }

    return part;
  });

  return changed ? outParts.join('&') : text;
}

function sanitizeRequest(req, exfilTokens) {
  if (!req || typeof req !== 'object') return req;
  const out = {
    ...req,
    url: scrubExfilTokens(sanitizeUrl(req.url), exfilTokens),
  };
  if (req.requestHeaders) out.requestHeaders = sanitizeHeaders(req.requestHeaders);
  if (req.requestHeadersExtra) out.requestHeadersExtra = sanitizeHeaders(req.requestHeadersExtra);
  if (req.responseHeaders) out.responseHeaders = sanitizeHeaders(req.responseHeaders);
  if (req.responseHeadersExtra) out.responseHeadersExtra = sanitizeHeaders(req.responseHeadersExtra);
  if (typeof req.postData === 'string') {
    const formScrubbed = scrubFormEncodedBody(req.postData);
    out.postData = scrubExfilTokens(redactSensitiveText(scrubUrlsInText(formScrubbed, exfilTokens)), exfilTokens);
  }
  if (req.initiator) out.initiator = sanitizeInitiator(req.initiator);
  if (Array.isArray(req.redirectChain)) {
    out.redirectChain = req.redirectChain.map((hop) =>
      hop && typeof hop === 'object'
        ? {
            ...hop,
            ...(typeof hop.url === 'string'
              ? { url: scrubExfilTokens(sanitizeUrl(hop.url), exfilTokens) }
              : {}),
            ...(hop.requestHeaders ? { requestHeaders: sanitizeHeaders(hop.requestHeaders) } : {}),
            ...(hop.responseHeaders ? { responseHeaders: sanitizeHeaders(hop.responseHeaders) } : {}),
          }
        : hop,
    );
  }
  return out;
}

function sanitizeStackArray(stack) {
  return stack.map((frame) => {
    if (typeof frame === 'string') return redactSensitiveText(frame);
    if (frame && typeof frame === 'object') {
      return {
        ...frame,
        ...(typeof frame.url === 'string' ? { url: sanitizeUrl(frame.url) } : {}),
      };
    }
    return frame;
  });
}

function scrubUrlsInText(text, exfilTokens) {
  if (typeof text !== 'string' || !text) return text;
  return text.replace(/https?:\/\/(?:(?!\]\]>)[^\s|"'<>\\])+/gi, (match) => {
    if (!match.includes('?')) {
      return scrubExfilTokens(match, exfilTokens);
    }
    const hasHtmlAmp = match.includes('&amp;');
    const decoded = hasHtmlAmp ? match.replace(/&amp;/g, '&') : match;
    const cleaned = sanitizeUrl(decoded);
    if (cleaned === decoded) {
      return scrubExfilTokens(match, exfilTokens);
    }
    let restored = cleaned;
    if (decoded.includes('[')) {
      restored = restored.replace(/%5B([A-Z0-9_]+)%5D/g, '[$1]');
    }
    if (hasHtmlAmp) {
      restored = restored.replace(/&/g, '&amp;');
    }
    return scrubExfilTokens(restored, exfilTokens);
  });
}

function sanitizeAuditDetails(details, exfilTokens) {
  if (!details || typeof details !== 'object') return details;
  const out = { ...details };
  for (const urlField of ['url', 'blockedURL', 'site']) {
    if (typeof out[urlField] === 'string') {
      out[urlField] = scrubExfilTokens(sanitizeUrl(out[urlField]), exfilTokens);
    }
  }
  for (const [k, v] of Object.entries(out)) {
    if (k === 'url' || k === 'blockedURL' || k === 'site') continue;
    if (typeof v === 'string') {
      out[k] = scrubExfilTokens(redactSensitiveText(scrubUrlsInText(v, exfilTokens)), exfilTokens);
    } else if (Array.isArray(v)) {
      out[k] = v.map((item) =>
        typeof item === 'string'
          ? scrubExfilTokens(redactSensitiveText(scrubUrlsInText(item, exfilTokens)), exfilTokens)
          : item,
      );
    }
  }
  return out;
}

function sanitizeEventData(data, hookType, exfilTokens) {
  if (!data || typeof data !== 'object') return data;
  const out = { ...data };
  for (const field of ['payload', 'value', 'valuePreview', 'dataPreview', 'preview', 'fullText', 'text', 'stack', 'message', 'summary']) {
    if (typeof out[field] === 'string') {
      const withUrls = field === 'text' || field === 'message' || field === 'summary'
        ? scrubUrlsInText(out[field], exfilTokens)
        : out[field];
      out[field] = scrubExfilTokens(redactSensitiveText(withUrls), exfilTokens);
    }
  }
  if (Array.isArray(out.stack)) {
    out.stack = sanitizeStackArray(out.stack);
  }
  if (Array.isArray(out.stackFrames)) {
    out.stackFrames = sanitizeStackArray(out.stackFrames);
  }
  for (const urlField of ['url', 'frameUrl', 'sourceUrl']) {
    if (typeof out[urlField] === 'string') {
      out[urlField] = scrubExfilTokens(sanitizeUrl(out[urlField]), exfilTokens);
    }
  }
  if (Array.isArray(out.args)) {
    out.args = out.args.map((a) =>
      typeof a === 'string'
        ? scrubExfilTokens(redactSensitiveText(scrubUrlsInText(a, exfilTokens)), exfilTokens)
        : a,
    );
  }
  if (hookType === 'cookie_write' || hookType === 'storage_write') {
    if ('value' in out) out.value = '[REDACTED]';
    if ('valuePreview' in out) out.valuePreview = '[REDACTED]';
  }
  return out;
}

function sanitizeEvent(ev, exfilTokens) {
  if (!ev || typeof ev !== 'object') return ev;
  const out = { ...ev };
  for (const field of ['payload', 'value', 'valuePreview', 'preview', 'fullText', 'text', 'stack', 'message', 'summary']) {
    if (typeof out[field] === 'string') {
      const withUrls = field === 'text' || field === 'message' || field === 'summary'
        ? scrubUrlsInText(out[field], exfilTokens)
        : out[field];
      out[field] = scrubExfilTokens(redactSensitiveText(withUrls), exfilTokens);
    }
  }
  if (Array.isArray(out.stack)) {
    out.stack = sanitizeStackArray(out.stack);
  }
  if (Array.isArray(out.stackFrames)) {
    out.stackFrames = sanitizeStackArray(out.stackFrames);
  }
  for (const urlField of ['url', 'frameUrl']) {
    if (typeof out[urlField] === 'string') {
      out[urlField] = scrubExfilTokens(sanitizeUrl(out[urlField]), exfilTokens);
    }
  }
  if (Array.isArray(out.args)) {
    out.args = out.args.map((a) =>
      typeof a === 'string'
        ? scrubExfilTokens(redactSensitiveText(scrubUrlsInText(a, exfilTokens)), exfilTokens)
        : a,
    );
  }
  if (ev.details && typeof ev.details === 'object') {
    out.details = sanitizeAuditDetails(ev.details, exfilTokens);
  }
  if (ev.data && typeof ev.data === 'object') {
    out.data = sanitizeEventData(ev.data, ev.hookType, exfilTokens);
  }
  if (ev.kind === 'hook' && (ev.hookType === 'cookie_write' || ev.hookType === 'storage_write')) {
    if ('value' in out) out.value = '[REDACTED]';
    if ('valuePreview' in out) out.valuePreview = '[REDACTED]';
  }
  return out;
}

function sanitizeStorageArea(area) {
  if (!area || typeof area !== 'object') return area;
  const out = { ...area };
  if (Array.isArray(area.items)) {
    out.items = area.items.map((item) =>
      item && typeof item === 'object' ? { ...item, value: '[REDACTED]' } : item,
    );
  } else if (area.items && typeof area.items === 'object') {
    const redactedItems = {};
    for (const k of Object.keys(area.items)) {
      redactedItems[k] = '[REDACTED]';
    }
    out.items = redactedItems;
  }
  return out;
}

function sanitizeJsonStringsDeep(val, depth = 0) {
  if (depth > 40) return val;
  if (typeof val === 'string') return redactSensitiveText(val);
  if (Array.isArray(val)) return val.map((item) => sanitizeJsonStringsDeep(item, depth + 1));
  if (val && typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = sanitizeJsonStringsDeep(v, depth + 1);
    }
    return out;
  }
  return val;
}

function buildObservedHosts(session, requests) {
  const hosts = new Set();
  const addHost = (host) => {
    const clean = String(host || '').trim().replace(/^\.+/, '').toLowerCase();
    if (clean) hosts.add(clean);
  };
  addHost(session?.initialHostname || session?.hostname || getHostname(session?.url || ''));
  addHost(session?.hostname);
  addHost(session?.finalHostname || getHostname(session?.finalUrl || ''));
  addHost(getHostname(session?.url || ''));
  addHost(getHostname(session?.finalUrl || ''));
  for (const nav of session?.topNavigations || []) {
    addHost(nav?.fromHost || getHostname(nav?.fromUrl || ''));
    addHost(nav?.toHost || getHostname(nav?.toUrl || ''));
  }
  for (const req of requests || []) {
    if (req?.url) addHost(getHostname(req.url));
  }
  return hosts;
}

function cookieMatchesObservedHosts(rawDomain, observedHosts) {
  const dom = String(rawDomain || '').trim().toLowerCase();
  if (!dom) return false;
  if (dom.startsWith('.')) {
    const suffix = dom.slice(1);
    if (!suffix) return false;
    for (const host of observedHosts) {
      if (host === suffix || host.endsWith(`.${suffix}`)) return true;
    }
    return false;
  }
  return observedHosts.has(dom);
}

function sanitizeSnapshot(snapshot, session, requests, exfilTokens) {
  if (!snapshot || typeof snapshot !== 'object') return snapshot;
  const out = {
    ...snapshot,
    screenshotHash: null,
  };

  if (typeof snapshot.renderedHtml === 'string') {
    out.renderedHtml = scrubExfilTokens(
      redactSensitiveText(scrubUrlsInText(snapshot.renderedHtml, exfilTokens)),
      exfilTokens,
    );
  }
  if (snapshot.cdpTree !== undefined && snapshot.cdpTree !== null) {
    out.cdpTree = sanitizeJsonStringsDeep(snapshot.cdpTree);
  }
  if (snapshot.overlays && typeof snapshot.overlays === 'object') {
    out.overlays = sanitizeJsonStringsDeep(snapshot.overlays);
  }

  if (snapshot.storage && typeof snapshot.storage === 'object') {
    const observedHosts = buildObservedHosts(session, requests);
    const rawCookies = Array.isArray(snapshot.storage.cookies) ? snapshot.storage.cookies : [];
    const filteredCookies = rawCookies
      .filter((c) => cookieMatchesObservedHosts(c?.domain, observedHosts))
      .map((c) => ({
        ...c,
        value: '[REDACTED]',
      }));

    const sanitizedIdb = Array.isArray(snapshot.storage.indexedDB)
      ? snapshot.storage.indexedDB.map((db) => ({
          ...db,
          ...(Array.isArray(db?.stores)
            ? {
                stores: db.stores.map((st) =>
                  st && typeof st === 'object' ? { ...st, sampleKeys: [] } : st,
                ),
              }
            : {}),
          ...('sampleKeys' in (db || {}) ? { sampleKeys: [] } : {}),
        }))
      : snapshot.storage.indexedDB;

    out.storage = {
      ...snapshot.storage,
      cookies: filteredCookies,
      localStorage: sanitizeStorageArea(snapshot.storage.localStorage),
      sessionStorage: sanitizeStorageArea(snapshot.storage.sessionStorage),
      ...(sanitizedIdb !== undefined ? { indexedDB: sanitizedIdb } : {}),
    };
  }

  return out;
}

function sanitizeBodiesMap(bodiesByHash, exfilTokens) {
  const out = new Map();
  if (!(bodiesByHash instanceof Map)) return out;
  for (const [hash, body] of bodiesByHash.entries()) {
    if (!body || typeof body !== 'object') {
      out.set(hash, body);
      continue;
    }
    const ext = String(body.ext || '').toLowerCase().replace(/^\./, '');
    if (typeof body.content === 'string') {
      let scrubbed = body.content;
      if (FULL_SCRUB_EXTS.has(ext)) {
        scrubbed = scrubExfilTokens(
          redactSensitiveText(scrubUrlsInText(body.content, exfilTokens)),
          exfilTokens,
        );
      } else if (LIGHT_SCRUB_EXTS.has(ext)) {
        scrubbed = scrubLightText(body.content);
      }
      out.set(hash, { ...body, content: scrubbed });
    } else {
      out.set(hash, { ...body });
    }
  }
  return out;
}

/**
 * Pure, non-destructive sanitizer returning cloned and redacted bundle inputs
 * suitable for sharing externally.
 */
export function sanitizeBundleInput({
  session = null,
  requests = [],
  bodiesByHash = new Map(),
  scripts = [],
  events = [],
  initialHtml = null,
  latestSnapshot = null,
  idExfiltration = [],
} = {}) {
  const sanitizedSession = session
    ? {
        ...session,
        sanitized: true,
        ...(typeof session.url === 'string' ? { url: sanitizeUrl(session.url) } : {}),
        ...(typeof session.initialUrl === 'string' ? { initialUrl: sanitizeUrl(session.initialUrl) } : {}),
        ...(typeof session.finalUrl === 'string' ? { finalUrl: sanitizeUrl(session.finalUrl) } : {}),
        ...(Array.isArray(session.topNavigations)
          ? {
              topNavigations: session.topNavigations.map((nav) =>
                nav && typeof nav === 'object'
                  ? {
                      ...nav,
                      ...(typeof nav.fromUrl === 'string' ? { fromUrl: sanitizeUrl(nav.fromUrl) } : {}),
                      ...(typeof nav.toUrl === 'string' ? { toUrl: sanitizeUrl(nav.toUrl) } : {}),
                    }
                  : nav,
              ),
            }
          : {}),
      }
    : { sanitized: true };

  const exfilTokens = buildExfilTokenValues(latestSnapshot, idExfiltration);
  const sanitizedRequests = Array.isArray(requests)
    ? requests.map((req) => sanitizeRequest(req, exfilTokens))
    : [];
  const sanitizedBodies = sanitizeBodiesMap(bodiesByHash, exfilTokens);
  const sanitizedScripts = Array.isArray(scripts)
    ? scripts.map((sc) =>
        sc && typeof sc === 'object'
          ? {
              ...sc,
              ...(typeof sc.url === 'string' ? { url: sanitizeUrl(sc.url) } : {}),
              ...(typeof sc.sourceMapURL === 'string' ? { sourceMapURL: sanitizeUrl(sc.sourceMapURL) } : {}),
            }
          : sc,
      )
    : [];
  const sanitizedEvents = Array.isArray(events)
    ? events.map((ev) => sanitizeEvent(ev, exfilTokens))
    : [];
  const sanitizedInitialHtml = initialHtml
    ? {
        ...initialHtml,
        ...(typeof initialHtml.html === 'string'
          ? {
              html: scrubExfilTokens(
                redactSensitiveText(scrubUrlsInText(initialHtml.html, exfilTokens)),
                exfilTokens,
              ),
            }
          : {}),
      }
    : null;
  const sanitizedSnapshot = sanitizeSnapshot(latestSnapshot, session, requests, exfilTokens);
  const sanitizedIdExfiltration = Array.isArray(idExfiltration)
    ? idExfiltration.map((entry) => ({
        ...entry,
        tokenPreview: '[REDACTED]',
        sampleUrls: Array.isArray(entry.sampleUrls)
          ? entry.sampleUrls.map((u) => scrubExfilTokens(sanitizeUrl(u), exfilTokens))
          : [],
      }))
    : [];

  return {
    session: sanitizedSession,
    requests: sanitizedRequests,
    bodiesByHash: sanitizedBodies,
    scripts: sanitizedScripts,
    events: sanitizedEvents,
    initialHtml: sanitizedInitialHtml,
    latestSnapshot: sanitizedSnapshot,
    idExfiltration: sanitizedIdExfiltration,
  };
}
