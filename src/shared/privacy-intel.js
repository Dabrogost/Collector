import { getHostname, getRegistrableDomain } from './classify.js';
import { truncateString } from './util.js';

const BENIGN_CDN_SUFFIXES = new Set([
  'cloudflare.com',
  'cloudflaressl.com',
  'fastly.net',
  'akamaized.net',
  'akamai.net',
  'akamaihd.net',
  'edgekey.net',
  'edgesuite.net',
  'cloudfront.net',
  'amazonaws.com',
  'azureedge.net',
  'googleusercontent.com',
  'google.com',
  'googleapis.com',
  'gstatic.com',
  'vercel.app',
  'netlify.app',
  'github.io',
]);

const KNOWN_CNAME_TRACKER_RE =
  /(?:eulerian\.net|omtrdc\.net|2o7\.net|adobedc\.net|pardot\.com|actonsoftware\.com|at-o\.net|dnsdelegation\.io|keyade\.com|wizaly\.com|criteo\.com|datadome\.co|braze\.com|segment\.io|s-onetag\.com|tr\.snapchat\.com|wt-eu02\.net|webtrekk\.net|commander1\.com|tagcommander\.com|piano\.io|tinypass\.com|permutive\.app|liveintent\.com|liadm\.com)$/i;

const FP_CATEGORIES = {
  fp_canvas: 'canvas',
  fp_webgl: 'webgl',
  fp_audio: 'audio',
  fp_webrtc: 'webrtc',
  fp_hardware: 'hardware',
  fp_fonts: 'fonts',
  ps_topics: 'privacy_sandbox',
  ps_fledge: 'privacy_sandbox',
};

const WRITE_HOOK_TYPES = new Set([
  'cookie_write',
  'storage_write',
  'send_beacon',
  'pixel_beacon',
  'post_message',
  'broadcast_channel',
]);

const TRACKING_PARAM_NAMES = new Set([
  'fbclid',
  'gclid',
  'dclid',
  'gbraid',
  'wbraid',
  'ttclid',
  'msclkid',
  'yclid',
  'mc_eid',
  'igshid',
  'twclid',
  'li_fat_id',
  'sccid',
  '_gl',
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'uid2',
  'id5',
  'tdid',
  'eids',
  'gdpr_consent',
  'us_privacy',
  'gpp',
  'gpp_sid',
]);

const PRIVACY_SANDBOX_HEADER_NAMES = new Set([
  'observe-browsing-topics',
  'sec-browsing-topics',
  'ad-auction-allowed',
  'sec-ad-auction-fetch',
  'ad-auction-signals',
  'attribution-reporting-register-source',
  'attribution-reporting-register-trigger',
  'attribution-reporting-eligible',
  'attribution-reporting-info',
]);

const JSON_ID_FIELD_NAMES = [
  'id',
  'uid',
  'cid',
  'vid',
  'token',
  'userId',
  'visitorId',
  'deviceId',
  'tdid',
  'id5id',
];

const NON_ID_VALUE_RE = /^(?:true|false|null|undefined|none|default|en|en-us|en_us|https?:\/\/)/i;

const MAJOR_BENIGN_REG_DOMAINS = new Set([
  'google.com',
  'gstatic.com',
  'googleapis.com',
  'googleusercontent.com',
  'youtube.com',
  'ytimg.com',
  'ggpht.com',
  'googlevideo.com',
  'reddit.com',
  'redditstatic.com',
  'redditmedia.com',
  'redd.it',
  'yahoo.com',
  'yimg.com',
  'cloudfront.net',
  'akamaihd.net',
  'akamaized.net',
  'fastly.net',
  'cloudflare.com',
  'jsdelivr.net',
  'unpkg.com',
  'amazonaws.com',
  'azureedge.net',
  'github.com',
  'githubusercontent.com',
  'microsoft.com',
  'apple.com',
  'mozilla.org',
  'w3.org',
]);

const EPHEMERAL_TLDS = new Set([
  'xyz',
  'top',
  'click',
  'buzz',
  'club',
  'cfd',
  'sbs',
  'shop',
  'online',
  'site',
  'live',
  'delivery',
  'rest',
  'icu',
]);

const OBFUSCATED_COOKIE_NAME_RE = /^(?:img_|[a-z]{1,4}_)[a-z0-9]{16,}$/i;

function isInternalOrExtensionUrl(url) {
  const s = String(url || '');
  return (
    !s ||
    s.startsWith('__devtools_re_collector_internal__') ||
    s.startsWith('chrome-extension://')
  );
}

function isBlockedByClient(req) {
  return Boolean(req?.failed) && /ERR_BLOCKED_BY_CLIENT/i.test(String(req?.errorText || ''));
}

function stripLocationSuffix(rawUrl) {
  const s = String(rawUrl || '').trim();
  const match = s.match(/^(.*):(\d+):(\d+)$/);
  return match ? match[1] : s;
}

function parseStackLineLocation(line) {
  const s = String(line || '').trim();
  if (!s || /^Error\b/i.test(s)) return '';
  const parenMatch = s.match(/\((.+)\)$/);
  const candidate = parenMatch ? parenMatch[1] : s.replace(/^at\s+/i, '');
  if (/^(?:native|<anonymous>|eval at\s)/i.test(candidate)) {
    const nestedEval = candidate.match(/\((https?:\/\/[^)]+)\)/);
    return nestedEval ? nestedEval[1] : '';
  }
  return candidate;
}

/**
 * Extract the top non-internal script URL (or location) from an Error stack line array or CDP frame array.
 * @param {Array<string | { url?: string, lineNumber?: number, columnNumber?: number }>} stack
 * @param {boolean} [includeLocation=false]
 * @returns {string}
 */
export function extractCallerScriptFromStack(stack, includeLocation = false) {
  if (!Array.isArray(stack) || stack.length === 0) return '';
  for (const frame of stack) {
    let rawLoc = '';
    if (typeof frame === 'string') {
      rawLoc = parseStackLineLocation(frame);
    } else if (frame && typeof frame === 'object' && frame.url) {
      const hasLine = typeof frame.lineNumber === 'number';
      const hasCol = typeof frame.columnNumber === 'number';
      rawLoc = hasLine
        ? `${frame.url}:${frame.lineNumber}${hasCol ? `:${frame.columnNumber}` : ''}`
        : String(frame.url);
    }
    if (!rawLoc || isInternalOrExtensionUrl(rawLoc)) continue;
    return includeLocation ? rawLoc : stripLocationSuffix(rawLoc);
  }
  return '';
}

/**
 * Parse Set-Cookie header entries from a CDP responseHeaders object.
 * @param {Record<string, string | string[]>} headersObj
 * @returns {Array<{ name: string, value: string, sameSite: string, httpOnly: boolean, secure: boolean, maxAgeDays: number | null }>}
 */
export function parseSetCookieEntries(headersObj) {
  if (!headersObj || typeof headersObj !== 'object') return [];
  const rawValues = [];
  for (const [k, v] of Object.entries(headersObj)) {
    if (k.toLowerCase() !== 'set-cookie' || v === undefined || v === null) continue;
    const str = Array.isArray(v) ? v.join('\n') : String(v);
    for (const line of str.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed) rawValues.push(trimmed);
    }
  }

  const now = Date.now();
  const parsed = [];
  for (const raw of rawValues) {
    const parts = raw.split(';');
    const first = parts[0]?.trim() || '';
    const eqIdx = first.indexOf('=');
    if (eqIdx <= 0) continue;
    const name = first.slice(0, eqIdx).trim();
    const value = first.slice(eqIdx + 1).trim();

    let sameSite = '';
    let httpOnly = false;
    let secure = false;
    let maxAgeDays = null;

    for (let i = 1; i < parts.length; i += 1) {
      const attr = parts[i].trim();
      if (!attr) continue;
      const aEq = attr.indexOf('=');
      const aKey = (aEq === -1 ? attr : attr.slice(0, aEq)).trim().toLowerCase();
      const aVal = aEq === -1 ? '' : attr.slice(aEq + 1).trim();

      if (aKey === 'httponly') httpOnly = true;
      else if (aKey === 'secure') secure = true;
      else if (aKey === 'samesite') sameSite = aVal.toLowerCase();
      else if (aKey === 'max-age') {
        const secs = Number(aVal);
        if (Number.isFinite(secs)) {
          maxAgeDays = Number((secs / 86400).toFixed(1));
        }
      } else if (aKey === 'expires' && maxAgeDays === null) {
        const ts = Date.parse(aVal);
        if (Number.isFinite(ts)) {
          maxAgeDays = Number(((ts - now) / 86400000).toFixed(1));
        }
      }
    }

    parsed.push({ name, value, sameSite, httpOnly, secure, maxAgeDays });
  }
  return parsed;
}

function isLoopbackOrEmptyIp(ip) {
  const s = String(ip || '').trim();
  return !s || s === '::1' || s === '0.0.0.0' || s.startsWith('127.');
}

function isCandidateToken(val) {
  if (typeof val !== 'string') return false;
  const s = val.trim();
  if (s.length < 10 || s.length > 128) return false;
  if (/\s/.test(s) || NON_ID_VALUE_RE.test(s)) return false;
  if (/^\d{1,13}$/.test(s)) return false;
  const distinct = new Set(s).size;
  return distinct >= 6;
}

function collectCandidateTokens(latestSnapshot) {
  const tokens = [];
  const seenVal = new Set();
  const addToken = (sourceType, sourceKey, rawVal) => {
    if (tokens.length >= 150 || typeof rawVal !== 'string') return;
    const trimmed = rawVal.trim();
    if (trimmed.startsWith('{') && trimmed.length < 4096) {
      try {
        const obj = JSON.parse(trimmed);
        if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
          for (const field of JSON_ID_FIELD_NAMES) {
            if (typeof obj[field] === 'string' && isCandidateToken(obj[field])) {
              const v = obj[field].trim();
              if (!seenVal.has(v)) {
                seenVal.add(v);
                tokens.push({ sourceType, sourceKey: `${sourceKey}.${field}`, value: v });
              }
            }
          }
        }
      } catch {
        // Not JSON; fall through to raw check if applicable
      }
      return;
    }
    if (isCandidateToken(trimmed) && !seenVal.has(trimmed)) {
      seenVal.add(trimmed);
      tokens.push({ sourceType, sourceKey, value: trimmed });
    }
  };

  const storage = latestSnapshot?.storage || {};
  for (const c of storage.cookies || []) {
    if (c?.name && c?.value) addToken('cookie', c.name, c.value);
  }
  for (const [k, v] of Object.entries(storage.localStorage?.items || {})) {
    addToken('localStorage', k, v);
  }
  for (const [k, v] of Object.entries(storage.sessionStorage?.items || {})) {
    addToken('sessionStorage', k, v);
  }
  return tokens;
}

function buildFingerprintingReport(events) {
  const byScript = new Map();
  let totalCalls = 0;
  let iframeCalls = 0;

  for (const ev of events) {
    if (ev?.kind !== 'hook') continue;
    const category = FP_CATEGORIES[ev.hookType];
    if (!category) continue;
    totalCalls += 1;
    const fromChildIframe = Boolean(ev.targetSessionId);
    if (fromChildIframe) iframeCalls += 1;

    const script = extractCallerScriptFromStack(ev.data?.stack) || (ev.frameUrl ? `${ev.frameUrl} (inline)` : '(inline/unknown)');
    let entry = byScript.get(script);
    if (!entry) {
      entry = {
        script,
        categories: new Set(),
        apis: new Set(),
        fromChildIframe: false,
        frameUrls: new Set(),
        count: 0,
        samples: [],
      };
      byScript.set(script, entry);
    }
    entry.categories.add(category);
    if (ev.data?.api) entry.apis.add(ev.data.api);
    if (fromChildIframe) {
      entry.fromChildIframe = true;
      if (ev.frameUrl) entry.frameUrls.add(ev.frameUrl);
    }
    entry.count += 1;
    if (entry.samples.length < 50) {
      entry.samples.push({
        hookType: ev.hookType,
        api: ev.data?.api || ev.hookType,
        detail: ev.data?.detail || ev.data?.paramName || '',
        stackTop: extractCallerScriptFromStack(ev.data?.stack, true) || '',
        fromChildIframe,
        frameUrl: ev.frameUrl || '',
      });
    }
  }

  const callers = Array.from(byScript.values())
    .map((item) => ({
      script: item.script,
      categories: Array.from(item.categories),
      apis: Array.from(item.apis),
      fromChildIframe: item.fromChildIframe,
      frameUrls: Array.from(item.frameUrls).slice(0, 10),
      count: item.count,
      samples: item.samples,
    }))
    .sort((a, b) => b.count - a.count);

  return { totalCalls, iframeCalls, callers };
}

function buildWriteAttributionReport(events) {
  const buckets = {
    cookieWrites: new Map(),
    storageWrites: new Map(),
    beacons: new Map(),
    crossContextMessages: new Map(),
  };

  for (const ev of events) {
    if (ev?.kind !== 'hook' || !WRITE_HOOK_TYPES.has(ev.hookType)) continue;
    const fromChildIframe = Boolean(ev.targetSessionId);
    const callerScript = extractCallerScriptFromStack(ev.data?.stack) || (ev.frameUrl ? `${ev.frameUrl} (inline)` : '(inline/unknown)');
    const stackTop = extractCallerScriptFromStack(ev.data?.stack, true) || '';

    let bucket;
    let target;
    let extra = {};

    if (ev.hookType === 'cookie_write') {
      bucket = buckets.cookieWrites;
      target = ev.data?.name || '(cookie)';
      extra = {
        name: target,
        sameSite: ev.data?.sameSite || '',
        valuePreview: truncateString(ev.data?.valuePreview || '', 120),
      };
    } else if (ev.hookType === 'storage_write') {
      bucket = buckets.storageWrites;
      target = `${ev.data?.area || 'storage'}:${ev.data?.key || ''}`;
      extra = {
        area: ev.data?.area || 'localStorage',
        key: ev.data?.key || '',
        valuePreview: truncateString(ev.data?.valuePreview || '', 160),
      };
    } else if (ev.hookType === 'send_beacon' || ev.hookType === 'pixel_beacon') {
      bucket = buckets.beacons;
      target = ev.data?.url || '';
      extra = {
        kind: ev.hookType,
        url: truncateString(target, 300),
        dataPreview: truncateString(ev.data?.dataPreview || '', 200),
      };
    } else {
      bucket = buckets.crossContextMessages;
      target = ev.data?.channel || ev.data?.targetOrigin || '*';
      extra = {
        kind: ev.hookType,
        target,
        dataPreview: truncateString(ev.data?.dataPreview || '', 200),
      };
    }

    const dedupeKey = `${ev.hookType}\0${target}\0${callerScript}`;
    const existing = bucket.get(dedupeKey);
    if (existing) {
      existing.count += 1;
    } else if (bucket.size < 100) {
      bucket.set(dedupeKey, {
        ...extra,
        callerScript,
        stackTop,
        fromChildIframe,
        frameUrl: ev.frameUrl || '',
        count: 1,
      });
    }
  }

  return {
    cookieWrites: Array.from(buckets.cookieWrites.values()).sort((a, b) => b.count - a.count),
    storageWrites: Array.from(buckets.storageWrites.values()).sort((a, b) => b.count - a.count),
    beacons: Array.from(buckets.beacons.values()).sort((a, b) => b.count - a.count),
    crossContextMessages: Array.from(buckets.crossContextMessages.values()).sort((a, b) => b.count - a.count),
  };
}

function buildAntiAdblockProbesReport(events) {
  const grouped = new Map();
  for (const ev of events) {
    if (ev?.kind !== 'hook' || ev.hookType !== 'bait_probe') continue;
    const callerScript = extractCallerScriptFromStack(ev.data?.stack) || '(inline/unknown)';
    const stackTop = extractCallerScriptFromStack(ev.data?.stack, true) || '';
    const api = ev.data?.api || 'bait_probe';
    const target = ev.data?.id
      ? `#${ev.data.id}`
      : ev.data?.className
        ? `.${String(ev.data.className).trim().split(/\s+/).slice(0, 2).join('.')}`
        : `<${ev.data?.tag || 'el'}>`;

    const key = `${callerScript}\0${api}\0${target}`;
    const existing = grouped.get(key);
    if (existing) {
      existing.count += 1;
    } else if (grouped.size < 100) {
      grouped.set(key, {
        callerScript,
        stackTop,
        api,
        target,
        inlineStyle: ev.data?.inlineStyle || '',
        count: 1,
      });
    }
  }
  return Array.from(grouped.values()).sort((a, b) => b.count - a.count);
}

function buildCnameAndInfraReport(session, requests) {
  const pageHost = (session?.hostname || '').toLowerCase();
  const pageReg = getRegistrableDomain(pageHost) || pageHost;
  const thirdPartyStats = new Map();
  for (const req of requests) {
    if (!req?.isThirdParty || !/^https?:\/\//i.test(req?.url || '')) continue;
    const host = getHostname(req.url);
    if (!host) continue;
    let st = thirdPartyStats.get(host);
    if (!st) {
      st = { total: 0, blocked: 0, adTagged: 0 };
      thirdPartyStats.set(host, st);
    }
    st.total += 1;
    if (isBlockedByClient(req)) st.blocked += 1;
    if ((req.tags || []).includes('ad/tracker-keyword')) st.adTagged += 1;
  }

  const ipIndex = new Map();
  const fpSubdomainInfo = new Map();

  for (const req of requests) {
    if (!/^https?:\/\//i.test(req?.url || '')) continue;
    const host = getHostname(req.url);
    if (!host) continue;
    const ip = isLoopbackOrEmptyIp(req.remoteIPAddress) ? '' : String(req.remoteIPAddress).trim();
    const isFpSub =
      !req.isThirdParty &&
      host !== pageHost &&
      host !== pageReg &&
      host !== `www.${pageReg}`;

    if (ip) {
      let ipEntry = ipIndex.get(ip);
      if (!ipEntry) {
        ipEntry = { firstPartySubdomains: new Set(), thirdPartyAdOrBlocked: new Set(), tlsSubjects: new Set() };
        ipIndex.set(ip, ipEntry);
      }
      if (isFpSub) ipEntry.firstPartySubdomains.add(host);
      if (req.isThirdParty) {
        const st = thirdPartyStats.get(host);
        if (st && (st.blocked > 0 || (st.total > 0 && st.adTagged / st.total >= 0.5))) {
          ipEntry.thirdPartyAdOrBlocked.add(host);
        }
      }
      if (req.securityDetails?.subjectName) {
        ipEntry.tlsSubjects.add(req.securityDetails.subjectName);
      }
    }

    if (!isFpSub) continue;

    let info = fpSubdomainInfo.get(host);
    if (!info) {
      info = {
        host,
        remoteIPAddress: ip,
        tlsSubject: req.securityDetails?.subjectName || '',
        tlsIssuer: req.securityDetails?.issuer || '',
        sanList: Array.isArray(req.securityDetails?.sanList) ? req.securityDetails.sanList : [],
        reasons: new Set(),
        relatedThirdParties: new Set(),
      };
      fpSubdomainInfo.set(host, info);
    } else {
      if (!info.remoteIPAddress && ip) info.remoteIPAddress = ip;
      if (!info.tlsSubject && req.securityDetails?.subjectName) {
        info.tlsSubject = req.securityDetails.subjectName;
        info.tlsIssuer = req.securityDetails.issuer || info.tlsIssuer;
        info.sanList = Array.isArray(req.securityDetails.sanList) ? req.securityDetails.sanList : info.sanList;
      }
    }

    const subj = String(req.securityDetails?.subjectName || '').replace(/^\*\./, '').toLowerCase();
    const sans = Array.isArray(req.securityDetails?.sanList) ? req.securityDetails.sanList : [];
    const matchedTrackerSan =
      KNOWN_CNAME_TRACKER_RE.test(subj) ||
      sans.some((s) => KNOWN_CNAME_TRACKER_RE.test(String(s).replace(/^\*\./, '')));
    if (matchedTrackerSan) {
      info.reasons.add('known_cname_tracker_cert');
    } else if (subj) {
      const subjReg = getRegistrableDomain(subj);
      if (subjReg && subjReg !== pageReg && !BENIGN_CDN_SUFFIXES.has(subjReg)) {
        info.reasons.add('third_party_tls_subject');
      }
    }
  }

  for (const [ip, entry] of ipIndex.entries()) {
    if (entry.firstPartySubdomains.size === 0 || entry.thirdPartyAdOrBlocked.size === 0) continue;
    for (const host of entry.firstPartySubdomains) {
      const info = fpSubdomainInfo.get(host);
      if (!info) continue;
      info.remoteIPAddress = info.remoteIPAddress || ip;
      info.reasons.add('shared_ip_with_3p_tracker');
      for (const tp of entry.thirdPartyAdOrBlocked) {
        info.relatedThirdParties.add(tp);
      }
    }
  }

  const suspects = [];
  for (const info of fpSubdomainInfo.values()) {
    if (info.reasons.size === 0) continue;
    suspects.push({
      host: info.host,
      remoteIPAddress: info.remoteIPAddress || '',
      tlsSubject: info.tlsSubject || '',
      tlsIssuer: info.tlsIssuer || '',
      reasons: Array.from(info.reasons),
      relatedThirdParties: Array.from(info.relatedThirdParties).slice(0, 15),
    });
  }

  return { suspects };
}

function buildRedirectChainsReport(requests) {
  const chains = [];
  for (const req of requests) {
    if (req?.redirected) continue;
    if (!Array.isArray(req?.redirectChain) || req.redirectChain.length === 0) continue;
    const fullChain = [
      ...req.redirectChain,
      { url: req.url || '', status: req.status ?? null },
    ];
    const hosts = new Set(
      fullChain.map((h) => getRegistrableDomain(getHostname(h.url))).filter(Boolean),
    );
    chains.push({
      hops: fullChain.length,
      crossDomain: hosts.size > 1,
      finalUrl: truncateString(req.url || '', 240),
      finalStatus: req.status ?? null,
      failed: Boolean(req.failed),
      errorText: req.errorText || null,
      chain: fullChain.map((h) => ({
        url: truncateString(h.url || '', 220),
        status: h.status ?? null,
        setCookie: Boolean(h.setCookie),
      })),
    });
  }

  chains.sort((a, b) => {
    if (Number(b.crossDomain) !== Number(a.crossDomain)) {
      return Number(b.crossDomain) - Number(a.crossDomain);
    }
    return b.hops - a.hops;
  });

  return chains.slice(0, 100);
}

function buildSetCookieAuditReport(requests) {
  const seen = new Map();
  for (const req of requests) {
    const host = getHostname(req?.url || '');
    if (!host) continue;
    const mergedHeaders = {
      ...(req.responseHeaders || {}),
      ...(req.responseHeadersExtra || {}),
    };
    for (const c of parseSetCookieEntries(mergedHeaders)) {
      const notable = Boolean(req.isThirdParty) || c.sameSite === 'none' || (c.maxAgeDays !== null && c.maxAgeDays > 30);
      if (!notable) continue;
      const key = `${host}\0${c.name}`;
      if (!seen.has(key) && seen.size < 150) {
        seen.set(key, {
          host,
          isThirdParty: Boolean(req.isThirdParty),
          name: c.name,
          sameSite: c.sameSite || '',
          httpOnly: c.httpOnly,
          secure: c.secure,
          maxAgeDays: c.maxAgeDays,
        });
      }
    }
  }
  return Array.from(seen.values());
}

function buildIdExfiltrationReport(requests, latestSnapshot) {
  const tokens = collectCandidateTokens(latestSnapshot);
  if (tokens.length === 0) return [];

  const matchesByToken = new Map();
  for (const req of requests) {
    if (!req?.isThirdParty || !/^https?:\/\//i.test(req.url || '')) continue;
    const host = getHostname(req.url);
    if (!host) continue;

    let paramValues = [];
    try {
      const parsed = new URL(req.url);
      paramValues = Array.from(parsed.searchParams.values());
    } catch {
      paramValues = [];
    }
    const postSlice = typeof req.postData === 'string' && req.postData.length > 0 ? req.postData.slice(0, 32768) : '';

    for (const tok of tokens) {
      const matchedInParams =
        tok.value.length >= 12
          ? paramValues.some((v) => v.includes(tok.value))
          : paramValues.some((v) => v === tok.value);
      const matchedInPost =
        tok.value.length >= 12 && postSlice ? postSlice.includes(tok.value) : false;
      if (!matchedInParams && !matchedInPost) continue;

      const tokKey = `${tok.sourceType}\0${tok.sourceKey}\0${tok.value}`;
      let entry = matchesByToken.get(tokKey);
      if (!entry) {
        entry = {
          sourceType: tok.sourceType,
          sourceKey: tok.sourceKey,
          tokenPreview: truncateString(tok.value, 24),
          tokenLength: tok.value.length,
          domains: new Set(),
          blockedCount: 0,
          unblockedCount: 0,
          sampleUrls: new Set(),
        };
        matchesByToken.set(tokKey, entry);
      }
      entry.domains.add(host);
      if (isBlockedByClient(req)) entry.blockedCount += 1;
      else entry.unblockedCount += 1;
      if (entry.sampleUrls.size < 5) {
        entry.sampleUrls.add(truncateString(req.url, 180));
      }
    }
  }

  return Array.from(matchesByToken.values())
    .map((e) => ({
      sourceType: e.sourceType,
      sourceKey: e.sourceKey,
      tokenPreview: e.tokenPreview,
      tokenLength: e.tokenLength,
      domains: Array.from(e.domains),
      blockedCount: e.blockedCount,
      unblockedCount: e.unblockedCount,
      sampleUrls: Array.from(e.sampleUrls),
    }))
    .sort((a, b) => b.unblockedCount - a.unblockedCount || b.domains.length - a.domains.length)
    .slice(0, 60);
}

function buildTrackingParamsReport(requests) {
  const grouped = new Map();
  for (const req of requests) {
    if (!/^https?:\/\//i.test(req?.url || '')) continue;
    const host = getHostname(req.url);
    if (!host) continue;
    let params;
    try {
      params = new URL(req.url).searchParams;
    } catch {
      continue;
    }
    const blocked = isBlockedByClient(req);
    for (const [k, v] of params.entries()) {
      const lower = k.toLowerCase();
      if (!TRACKING_PARAM_NAMES.has(lower)) continue;
      const key = `${lower}\0${host}`;
      const existing = grouped.get(key);
      if (existing) {
        existing.count += 1;
        if (blocked) existing.blockedCount += 1;
      } else if (grouped.size < 100) {
        grouped.set(key, {
          param: lower,
          host,
          count: 1,
          blockedCount: blocked ? 1 : 0,
          sampleValue: truncateString(v, 60),
        });
      }
    }
  }
  return Array.from(grouped.values()).sort((a, b) => b.count - a.count);
}

function buildPrivacySandboxHeadersReport(requests) {
  const grouped = new Map();
  const scanHeaders = (direction, host, headersObj) => {
    if (!headersObj || typeof headersObj !== 'object') return;
    for (const [k, v] of Object.entries(headersObj)) {
      const lower = k.toLowerCase();
      if (!PRIVACY_SANDBOX_HEADER_NAMES.has(lower)) continue;
      const key = `${direction}\0${lower}\0${host}`;
      const existing = grouped.get(key);
      if (existing) {
        existing.count += 1;
      } else if (grouped.size < 100) {
        const valStr = Array.isArray(v) ? v.join(', ') : String(v ?? '');
        grouped.set(key, {
          direction,
          header: lower,
          host,
          count: 1,
          valuePreview: truncateString(valStr, 140),
        });
      }
    }
  };

  for (const req of requests) {
    const host = getHostname(req?.url || '');
    if (!host) continue;
    scanHeaders('request', host, { ...(req.requestHeaders || {}), ...(req.requestHeadersExtra || {}) });
    scanHeaders('response', host, { ...(req.responseHeaders || {}), ...(req.responseHeadersExtra || {}) });
  }
  return Array.from(grouped.values()).sort((a, b) => b.count - a.count);
}

function buildAuditsReport(events) {
  const grouped = new Map();
  for (const ev of events) {
    if (ev?.kind !== 'audit') continue;
    const code = ev.code || 'Unknown';
    let entry = grouped.get(code);
    if (!entry) {
      entry = { code, count: 0, samples: [] };
      grouped.set(code, entry);
    }
    entry.count += 1;
    if (entry.samples.length < 10) {
      entry.samples.push(ev.summary || JSON.stringify(ev.details || {}));
    }
  }
  return Array.from(grouped.values()).sort((a, b) => b.count - a.count);
}

function shannonEntropy(str) {
  if (!str) return 0;
  const counts = new Map();
  for (let i = 0; i < str.length; i += 1) {
    counts.set(str[i], (counts.get(str[i]) || 0) + 1);
  }
  let ent = 0;
  for (const c of counts.values()) {
    const p = c / str.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function buildUnpackedPayloadsReport(events) {
  const dedup = new Map();
  for (const ev of events) {
    if (ev?.kind !== 'hook') continue;
    const isUnpack = String(ev.hookType || '').startsWith('unpack_') || ev.hookType === 'worker_spawn';
    if (!isUnpack) continue;

    const callerScript =
      extractCallerScriptFromStack(ev.data?.stack) || (ev.frameUrl ? `${ev.frameUrl} (inline)` : '(inline/unknown)');
    const rawPreview = ev.data?.preview || ev.data?.url || ev.data?.blobUrl || '';
    const preview = truncateString(rawPreview, 400);
    const key = `${ev.hookType}\0${callerScript}\0${preview.slice(0, 80)}`;
    const existing = dedup.get(key);
    if (existing) {
      existing.count += 1;
    } else if (dedup.size < 100) {
      dedup.set(key, {
        hookType: ev.hookType,
        api: ev.data?.api || ev.hookType,
        callerScript,
        stackTop: extractCallerScriptFromStack(ev.data?.stack, true) || '',
        length: ev.data?.length ?? ev.data?.size ?? rawPreview.length,
        url: ev.data?.url || ev.data?.blobUrl || '',
        mimeType: ev.data?.mimeType || '',
        preview,
        fromChildIframe: Boolean(ev.targetSessionId),
        frameUrl: ev.frameUrl || '',
        count: 1,
      });
    }
  }
  return Array.from(dedup.values()).sort((a, b) => b.length - a.length || b.count - a.count);
}

function buildDgaDomainsReport(session, requests, scripts, events, idExfiltration) {
  const pageHost = (session?.hostname || '').toLowerCase();
  const pageReg = getRegistrableDomain(pageHost) || pageHost;

  const obfuscatedScriptUrls = new Set(
    (scripts || []).filter((s) => (s.obfuscationScore || 0) >= 40 && s.url).map((s) => s.url),
  );

  const obfuscatedCookieHosts = new Set();
  for (const ev of events) {
    if (ev?.kind === 'audit' && ev.code === 'CookieIssue') {
      const cName = ev.details?.cookieName || '';
      const cDom = String(ev.details?.cookieDomain || '').replace(/^\./, '').toLowerCase();
      if (cDom && OBFUSCATED_COOKIE_NAME_RE.test(cName)) {
        obfuscatedCookieHosts.add(cDom);
      }
    }
  }

  const exfilDomains = new Set();
  for (const ex of idExfiltration || []) {
    if (OBFUSCATED_COOKIE_NAME_RE.test(ex.sourceKey || '')) {
      for (const dom of ex.domains || []) exfilDomains.add(dom);
    }
  }

  const hostStats = new Map();
  for (const req of requests) {
    if (!req?.isThirdParty || !/^https?:\/\//i.test(req.url || '')) continue;
    const host = getHostname(req.url);
    if (!host) continue;
    const regDomain = getRegistrableDomain(host) || host;
    if (regDomain === pageReg || MAJOR_BENIGN_REG_DOMAINS.has(regDomain)) continue;

    let entry = hostStats.get(host);
    if (!entry) {
      entry = {
        host,
        regDomain,
        requestCount: 0,
        blockedCount: 0,
        samplePath: '',
        publisherPathPattern: '',
        obfCookie: obfuscatedCookieHosts.has(regDomain) || obfuscatedCookieHosts.has(host),
        obfInitiator: false,
      };
      hostStats.set(host, entry);
    }
    entry.requestCount += 1;
    if (isBlockedByClient(req)) entry.blockedCount += 1;

    try {
      const u = new URL(req.url);
      if (!entry.samplePath && u.pathname) entry.samplePath = truncateString(u.pathname, 140);
      const lowerPath = u.pathname.toLowerCase();
      if (!entry.publisherPathPattern && pageReg) {
        const markers = [pageHost, pageReg].filter(Boolean);
        for (const m of markers) {
          const idx = lowerPath.indexOf(m);
          if (idx > 0) {
            const prefix = u.pathname.slice(0, idx + m.length);
            entry.publisherPathPattern = `${prefix}/`;
            break;
          }
        }
      }
    } catch {}

    const mergedHeaders = { ...(req.responseHeaders || {}), ...(req.responseHeadersExtra || {}) };
    for (const c of parseSetCookieEntries(mergedHeaders)) {
      if (OBFUSCATED_COOKIE_NAME_RE.test(c.name)) {
        entry.obfCookie = true;
        break;
      }
    }

    const initUrl = extractCallerScriptFromStack(req.initiator?.stack) || req.initiator?.url || '';
    if ((initUrl && obfuscatedScriptUrls.has(initUrl)) || req.initiator?.type === 'script' && !initUrl) {
      entry.obfInitiator = true;
    }
  }

  const suspects = [];
  for (const entry of hostStats.values()) {
    const signals = [];
    let score = 0;

    const regParts = entry.regDomain.split('.');
    const regLabel = regParts[0] || '';
    const tld = regParts[regParts.length - 1] || '';
    const labels = entry.host.split('.').slice(0, -1);

    const hasHighEntropy = labels.some((lbl) => {
      if (lbl.length < 10) return false;
      const ent = shannonEntropy(lbl.toLowerCase());
      const consonants = (lbl.match(/[bcdfghjklmnpqrstvwxz]/gi) || []).length;
      const vowels = (lbl.match(/[aeiouy]/gi) || []).length;
      return (
        ent >= 3.6 ||
        /[bcdfghjklmnpqrstvwxz]{5,}/i.test(lbl) ||
        (lbl.length >= 12 && consonants > 0 && vowels / lbl.length < 0.22)
      );
    });
    if (hasHighEntropy) {
      signals.push('high_entropy_label');
      score += 30;
    }

    if (regLabel.length >= 14 && !regLabel.includes('-')) {
      signals.push('long_random_domain');
      score += 15;
    }

    if (/^\d+\./.test(entry.host)) {
      signals.push('numeric_subdomain');
      score += 20;
    }

    if (EPHEMERAL_TLDS.has(tld)) {
      signals.push('ephemeral_tld');
      score += 15;
    }

    if (entry.publisherPathPattern) {
      signals.push('publisher_host_in_path');
      score += 30;
    }

    if (entry.obfCookie) {
      signals.push('obfuscated_cookie_name');
      score += 25;
    }

    if (entry.obfInitiator) {
      signals.push('obfuscated_or_eval_initiator');
      score += 25;
    }

    if (exfilDomains.has(entry.host)) {
      signals.push('id_exfiltration_source');
      score += 25;
    }

    if (score >= 40) {
      suspects.push({
        host: entry.host,
        registrableDomain: entry.regDomain,
        score: Math.min(100, score),
        signals,
        requestCount: entry.requestCount,
        blockedCount: entry.blockedCount,
        samplePath: entry.samplePath,
        publisherPathPattern: entry.publisherPathPattern,
      });
    }
  }

  return suspects.sort((a, b) => b.score - a.score || b.requestCount - a.requestCount).slice(0, 40);
}

/**
 * Compute comprehensive fingerprinting, tracking, CNAME cloaking, DGA/rotating domain, unpacking, exfiltration, and audit intelligence.
 * @param {{ session?: object, requests?: object[], scripts?: object[], events?: object[], latestSnapshot?: object | null }} params
 */
export function analyzePrivacyAndTracking({
  session = null,
  requests = [],
  scripts = [],
  events = [],
  latestSnapshot = null,
} = {}) {
  const trackingElements = latestSnapshot?.overlays?.trackingElements || {};
  const idExfiltration = buildIdExfiltrationReport(requests, latestSnapshot);
  return {
    fingerprinting: buildFingerprintingReport(events),
    writeAttribution: buildWriteAttributionReport(events),
    antiAdblockProbes: buildAntiAdblockProbesReport(events),
    cnameAndInfra: buildCnameAndInfraReport(session, requests),
    redirectChains: buildRedirectChainsReport(requests),
    setCookieAudit: buildSetCookieAuditReport(requests),
    idExfiltration,
    trackingParams: buildTrackingParamsReport(requests),
    privacySandboxHeaders: buildPrivacySandboxHeadersReport(requests),
    audits: buildAuditsReport(events),
    unpackedPayloads: buildUnpackedPayloadsReport(events),
    dgaDomains: buildDgaDomainsReport(session, requests, scripts, events, idExfiltration),
    domTracking: {
      pixels: Array.isArray(trackingElements.pixels) ? trackingElements.pixels : [],
      hiddenIframes: Array.isArray(trackingElements.hiddenIframes) ? trackingElements.hiddenIframes : [],
      preconnects: Array.isArray(trackingElements.preconnects) ? trackingElements.preconnects : [],
    },
  };
}
