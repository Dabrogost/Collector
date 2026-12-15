const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'co.nz', 'org.nz', 'govt.nz',
  'com.br', 'org.br', 'net.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'com.mx', 'org.mx', 'com.tw', 'org.tw',
  'com.hk', 'org.hk', 'com.sg', 'org.sg',
  'co.kr', 'or.kr', 'co.in', 'net.in', 'org.in',
  'co.za', 'org.za', 'com.tr', 'com.ar',
  'com.pl', 'com.ua', 'co.il', 'co.id',
  'com.my', 'com.ph', 'com.vn', 'co.th',
  'eu.org', 'github.io', 'cloudfront.net', 'amazonaws.com',
  'appspot.com', 'pages.dev', 'workers.dev', 'vercel.app',
  'netlify.app', 'herokuapp.com', 'azurewebsites.net',
]);

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

const ALLOWED_MIME_SUBSTRINGS = [
  'javascript',
  'ecmascript',
  'json',
  'html',
  'css',
  'xml',
  'mpegurl',
  'dash+xml',
  'text/plain',
];

const BLOCKED_MIME_PREFIXES = ['image/', 'font/', 'audio/', 'video/'];

const ALLOWED_TEXT_EXTENSIONS = new Set([
  '.m3u8',
  '.mpd',
  '.js',
  '.mjs',
  '.cjs',
  '.json',
  '.css',
  '.html',
  '.htm',
]);

const BLOCKED_BINARY_EXTENSIONS = new Set([
  '.ts', '.m4s', '.mp4', '.webm', '.m4v', '.m4a', '.mp3', '.ogg', '.wav', '.flac', '.aac',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.avif', '.ico', '.bmp', '.tiff',
  '.pdf', '.zip', '.gz', '.br', '.wasm', '.bin', '.exe', '.dll', '.so',
]);

const AD_TRACKER_KEYWORD_RE =
  /(?:^|[./_-])(ad|ads|adserver|adsystem|adservice|adunit|adinteraction|pagead|ptracking|log_event|doubleclick|googlesyndication|googletagmanager|google-analytics|analytics|telemetry|tracker|tracking|pixel|beacon|metrics|prebid|vast|vpaid|ima3|popunder|popup|sponsor|promo|affiliate|fingerprint|fpjs|sentry|datadog|segment\.io|segment\.com|segmentio|segmentapis|mixpanel|amplitude|criteo|taboola|outbrain|pubmatic|rubicon|openx|appnexus|casalemedia|mgid|exoclick|juicyads|trafficjunky)(?:[./_?-]|$)/i;

const MEDIA_API_PATH_RE =
  /(?:videoplayback|youtubei\/v1\/player|timedtext|playlist|manifest|stream|playback|hls|dash|license|widevine|fairplay|playready|mediainfo)/i;

const TELEMETRY_PATH_RE = /(?:\/stats\/|\/ptracking\b|\/pagead\/|\/adinteraction\b|\/log_event\b)/i;

/**
 * Extract lowercase hostname from URL, supporting blob:https://... inner URLs.
 * Returns '' for non-network or invalid URLs (data:, about:, javascript:, etc.).
 * @param {string} url
 * @returns {string}
 */
export function getHostname(url) {
  if (!url || typeof url !== 'string') return '';
  let candidate = url.trim();
  if (candidate.startsWith('blob:')) {
    candidate = candidate.slice(5);
  }
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:' && parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
      return '';
    }
    return parsed.hostname.toLowerCase();
  } catch {
    return '';
  }
}

/**
 * Heuristic eTLD+1 extraction.
 * @param {string} hostname
 * @returns {string}
 */
export function getRegistrableDomain(hostname) {
  const host = String(hostname ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (!host) return '';
  if (host === 'localhost' || IPV4_RE.test(host) || host.includes(':')) {
    return host;
  }
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

/**
 * Compare a request URL against the top-level page hostname.
 * @param {string} requestUrl
 * @param {string} pageHostname
 * @returns {boolean}
 */
export function isThirdParty(requestUrl, pageHostname) {
  const reqHost = getHostname(requestUrl);
  const pageDomain = getRegistrableDomain(pageHostname);
  if (!reqHost || !pageDomain) return false;
  const reqDomain = getRegistrableDomain(reqHost);
  if (!reqDomain) return false;
  return reqDomain !== pageDomain;
}

function getPathname(url) {
  if (!url || typeof url !== 'string') return '';
  let target = url.trim();
  if (target.startsWith('blob:')) target = target.slice(5);
  try {
    return new URL(target, 'https://placeholder.invalid').pathname;
  } catch {
    return target.split('?')[0].split('#')[0];
  }
}

function getPathnameExtension(url) {
  const pathname = getPathname(url).toLowerCase();
  const lastSlash = pathname.lastIndexOf('/');
  const filename = lastSlash === -1 ? pathname : pathname.slice(lastSlash + 1);
  const dotIdx = filename.lastIndexOf('.');
  if (dotIdx <= 0) return '';
  return filename.slice(dotIdx);
}

/**
 * Decide whether to fetch and store a response body.
 * @param {{ url: string, mimeType?: string, sizeBytes?: number | null, maxBodyBytes?: number, skipBinaryMedia?: boolean }} params
 * @returns {boolean}
 */
export function shouldCaptureBody({
  url,
  mimeType = '',
  sizeBytes = null,
  maxBodyBytes = 3 * 1024 * 1024,
  skipBinaryMedia = true,
}) {
  if (typeof sizeBytes === 'number' && Number.isFinite(sizeBytes) && sizeBytes > maxBodyBytes) {
    return false;
  }
  if (!skipBinaryMedia) {
    return true;
  }

  const mime = String(mimeType || '').toLowerCase().split(';')[0].trim();
  const ext = getPathnameExtension(url);

  // Explicit manifest allowlist takes precedence (note: .ts is still blocked below, .m3u8/.mpd allowed)
  if (mime.includes('mpegurl') || mime.includes('dash+xml') || ext === '.m3u8' || ext === '.mpd') {
    return true;
  }

  if (ext && BLOCKED_BINARY_EXTENSIONS.has(ext)) {
    return false;
  }

  for (const prefix of BLOCKED_MIME_PREFIXES) {
    if (mime.startsWith(prefix)) {
      return false;
    }
  }

  for (const sub of ALLOWED_MIME_SUBSTRINGS) {
    if (mime.includes(sub)) {
      return true;
    }
  }

  if (ext && ALLOWED_TEXT_EXTENSIONS.has(ext)) {
    return true;
  }

  return false;
}

/**
 * Infer a clean file extension (without dot) for saving response bodies.
 * @param {string} mimeType
 * @param {string} url
 * @returns {string}
 */
export function inferExtension(mimeType = '', url = '') {
  const mime = String(mimeType || '').toLowerCase().split(';')[0].trim();
  const ext = getPathnameExtension(url);

  if (mime.includes('mpegurl') || ext === '.m3u8') return 'm3u8';
  if (mime.includes('dash+xml') || ext === '.mpd') return 'mpd';
  if (mime.includes('javascript') || mime.includes('ecmascript') || ext === '.js' || ext === '.mjs' || ext === '.cjs') {
    return 'js';
  }
  if (mime.includes('json') || ext === '.json') return 'json';
  if (mime.includes('html') || ext === '.html' || ext === '.htm') return 'html';
  if (mime.includes('css') || ext === '.css') return 'css';
  if (mime.includes('xml') || ext === '.xml') return 'xml';
  if (mime.includes('vtt') || ext === '.vtt') return 'vtt';
  if (mime.startsWith('text/plain') || ext === '.txt') return 'txt';
  if (ext && ext.length <= 6) return ext.slice(1);
  return 'bin';
}

/**
 * Tag a captured request for RE / ad-block classification.
 * @param {{ url: string, mimeType?: string, resourceType?: string, isThirdParty?: boolean }} req
 * @returns {string[]}
 */
export function classifyRequestTags({ url = '', mimeType = '', resourceType = '', isThirdParty: thirdParty = false }) {
  const tags = new Set();
  const mime = String(mimeType || '').toLowerCase();
  const resType = String(resourceType || '').toLowerCase();
  const ext = getPathnameExtension(url);
  const isHttpUrl = /^https?:\/\//i.test(String(url || ''));

  if (resType === 'script' || mime.includes('javascript') || mime.includes('ecmascript') || ext === '.js' || ext === '.mjs') {
    tags.add('script');
  }
  if (resType === 'xhr' || resType === 'fetch') {
    tags.add('xhr/fetch');
  }
  if (
    resType === 'document' ||
    (mime.includes('html') && resType !== 'xhr' && resType !== 'fetch' && resType !== 'ping' && resType !== 'other')
  ) {
    tags.add('document');
  }
  if (resType === 'stylesheet' || mime.includes('css') || ext === '.css') {
    tags.add('stylesheet');
  }
  if (resType === 'websocket' || url.startsWith('ws://') || url.startsWith('wss://')) {
    tags.add('websocket');
  }

  const isManifest =
    mime.includes('mpegurl') || mime.includes('dash+xml') || ext === '.m3u8' || ext === '.mpd';
  if (isManifest) {
    tags.add('manifest');
  }

  if (
    resType === 'media' ||
    mime.startsWith('video/') ||
    mime.startsWith('audio/') ||
    ext === '.ts' ||
    ext === '.m4s' ||
    ext === '.mp4' ||
    ext === '.webm'
  ) {
    tags.add('media');
  }

  const pathname = getPathname(url);
  const isWebAppManifest =
    resType === 'manifest' ||
    ext === '.webmanifest' ||
    /\.webmanifest$/i.test(pathname) ||
    /(?:^|\/)(?:site|app|web)?manifest\.json$/i.test(pathname);
  if (
    !isManifest &&
    !isWebAppManifest &&
    (mime.includes('json') || resType === 'xhr' || resType === 'fetch') &&
    !TELEMETRY_PATH_RE.test(pathname) &&
    MEDIA_API_PATH_RE.test(pathname)
  ) {
    tags.add('media-api');
  }

  if (isHttpUrl && !(resType === 'document' && !thirdParty)) {
    const keywordTestUrl = String(url).replace(/\/[A-Za-z0-9_-]{64,}(?=[/.?]|$)/g, '/<blob>');
    if (AD_TRACKER_KEYWORD_RE.test(keywordTestUrl)) {
      tags.add('ad/tracker-keyword');
    }
  }

  return Array.from(tags);
}

/**
 * Check if a request record is a manifest or media API endpoint.
 * @param {{ url?: string, mimeType?: string, tags?: string[] }} req
 * @returns {boolean}
 */
export function isMediaOrManifestRequest(req) {
  if (!req) return false;
  if (Array.isArray(req.tags) && (req.tags.includes('manifest') || req.tags.includes('media-api'))) {
    return true;
  }
  const mime = String(req.mimeType || '').toLowerCase();
  const ext = getPathnameExtension(req.url || '');
  return mime.includes('mpegurl') || mime.includes('dash+xml') || ext === '.m3u8' || ext === '.mpd';
}

/**
 * Compute lightweight obfuscation heuristics over a bounded prefix (250 KB) of script source.
 * @param {string} [source='']
 * @returns {{ score: number, signals: string[] }}
 */
export function analyzeScriptObfuscation(source = '') {
  if (!source || typeof source !== 'string') {
    return { score: 0, signals: [] };
  }
  const sample = source.length > 250_000 ? source.slice(0, 250_000) : source;
  const signals = [];
  let score = 0;

  const hexIds = sample.match(/\b_0x[a-f0-9]{3,}\b/gi);
  if (hexIds && hexIds.length >= 6) {
    signals.push('hex_identifiers');
    score += 35;
  }

  const escapes = sample.match(/\\x[0-9a-f]{2}|\\u[0-9a-f]{4}/gi);
  if (escapes && escapes.length >= 25) {
    signals.push('encoded_escapes');
    score += 25;
  }

  if (/\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(/.test(sample)) {
    signals.push('dynamic_eval');
    score += 15;
  }

  if (/\batob\s*\(|\bString\.fromCharCode\b/.test(sample)) {
    signals.push('string_decoding');
    score += 15;
  }

  if (/\bdebugger\b\s*;?/.test(sample)) {
    signals.push('anti_debug_statement');
    score += 15;
  }

  const cffStateLoops = sample.match(
    /for\s*\([^;{]*=\s*\d+[^;]*;\s*[a-zA-Z_$][\w$]*\s*!=\s*\d+\s*;\s*\)/g,
  );
  const cffWhileSwitch = /while\s*\(\s*(?:!!\[\]|true|1)\s*\)\s*\{\s*switch\s*\(/.test(sample);
  if ((cffStateLoops && cffStateLoops.length >= 3) || cffWhileSwitch) {
    signals.push('control_flow_flattening');
    score += 25;
  }

  if (sample.length > 10_000) {
    const lineCount = (sample.match(/\n/g) || []).length + 1;
    const avgLineLen = sample.length / lineCount;
    if (avgLineLen > 2000) {
      signals.push('single_line_blob');
      score += 10;
    }
  }

  return {
    score: Math.min(100, score),
    signals,
  };
}
