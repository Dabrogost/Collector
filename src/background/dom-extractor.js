import { base64ToBytes, sha256Hex, truncateString } from '../shared/util.js';
import {
  addSnapshot,
  addEventsBulk,
  getSessionEvents,
  getSessionScripts,
  putBodyIfAbsent,
  updateSession,
  incrementSessionCounts,
} from '../shared/db.js';
import { sendCdp } from './cdp-collector.js';

const INTERNAL_SOURCE_PREFIX = '__devtools_re_collector_internal__/';
const CLICK_LISTENER_TYPES = new Set([
  'click',
  'mousedown',
  'mouseup',
  'pointerdown',
  'touchstart',
  'auxclick',
  'contextmenu',
  'beforeunload',
  'unload',
]);
const OVERLAY_CSS_PROP_RE = /^(?:position|z-index|display|overflow(?:-[xy])?)$/i;

const RENDERED_HTML_EXPRESSION = `(() => {
  const MAX_DEPTH = 64;
  const MAX_BYTES = 12 * 1024 * 1024;
  const VOID_TAGS = new Set([
    'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
    'link', 'meta', 'param', 'source', 'track', 'wbr',
  ]);
  const out = [];
  let totalLen = 0;
  let truncated = false;

  function push(str) {
    if (truncated || !str) return;
    if (totalLen + str.length > MAX_BYTES) {
      out.push(str.slice(0, Math.max(0, MAX_BYTES - totalLen)));
      out.push('\\n<!-- TRUNCATED: MAX_BYTES REACHED -->');
      truncated = true;
      return;
    }
    out.push(str);
    totalLen += str.length;
  }

  function escapeAttr(val) {
    return String(val)
      .replace(/&/g, '&amp;')
      .replace(/"/g, '&quot;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  function escapeText(val) {
    return String(val)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  function serializeNode(node, depth) {
    if (truncated || !node) return;
    if (depth > MAX_DEPTH) {
      push('<!-- MAX_DEPTH -->');
      return;
    }

    switch (node.nodeType) {
      case 9: {
        // Document
        if (node.doctype) {
          const dt = node.doctype;
          const pub = dt.publicId ? ' PUBLIC "' + dt.publicId + '"' : '';
          const sys = dt.systemId ? ' "' + dt.systemId + '"' : '';
          push('<!DOCTYPE ' + dt.name + pub + sys + '>\\n');
        }
        if (node.documentElement) {
          serializeNode(node.documentElement, depth + 1);
        }
        break;
      }
      case 1: {
        // Element
        const tag = (node.tagName || 'div').toLowerCase();
        push('<' + tag);
        if (node.attributes) {
          for (let i = 0; i < node.attributes.length; i += 1) {
            const attr = node.attributes[i];
            push(' ' + attr.name + '="' + escapeAttr(attr.value) + '"');
          }
        }
        push('>');
        if (VOID_TAGS.has(tag)) break;

        if (node.shadowRoot) {
          push('\\n<!-- SHADOW-ROOT (open) -->\\n');
          const srChildren = node.shadowRoot.childNodes;
          for (let i = 0; i < srChildren.length && !truncated; i += 1) {
            serializeNode(srChildren[i], depth + 1);
          }
          push('\\n<!-- /SHADOW-ROOT -->\\n');
        }

        if (tag === 'template' && node.content) {
          push('\\n<!-- TEMPLATE-CONTENT -->\\n');
          serializeNode(node.content, depth + 1);
          push('\\n<!-- /TEMPLATE-CONTENT -->\\n');
        }

        if (tag === 'iframe') {
          const src = node.getAttribute('src') || node.src || '';
          push('\\n<!-- IFRAME src="' + escapeAttr(src) + '" -->\\n');
          let frameDoc = null;
          try {
            frameDoc = node.contentDocument;
          } catch {
            frameDoc = null;
          }
          if (frameDoc && frameDoc.documentElement) {
            serializeNode(frameDoc, depth + 1);
          } else {
            push('<!-- IFRAME content inaccessible (cross-origin or empty) -->');
          }
          push('\\n<!-- /IFRAME -->\\n');
        }

        const rawTextTag = tag === 'script' || tag === 'style' || tag === 'noscript';
        const children = node.childNodes;
        for (let i = 0; i < children.length && !truncated; i += 1) {
          const child = children[i];
          if (rawTextTag && child.nodeType === 3) {
            push(child.nodeValue || '');
          } else {
            serializeNode(child, depth + 1);
          }
        }
        push('</' + tag + '>');
        break;
      }
      case 3: {
        push(escapeText(node.nodeValue || ''));
        break;
      }
      case 8: {
        push('<!--' + String(node.nodeValue || '').replace(/-->/g, '-- >') + '-->');
        break;
      }
      case 11: {
        const children = node.childNodes;
        for (let i = 0; i < children.length && !truncated; i += 1) {
          serializeNode(children[i], depth + 1);
        }
        break;
      }
      default:
        break;
    }
  }

  serializeNode(document, 0);
  return {
    html: out.join(''),
    truncated,
    title: document.title || '',
    url: globalThis.location?.href || '',
    viewport: {
      width: globalThis.innerWidth || 0,
      height: globalThis.innerHeight || 0,
      devicePixelRatio: globalThis.devicePixelRatio || 1,
    },
    userAgent: globalThis.navigator?.userAgent || '',
  };
})()
//# sourceURL=${INTERNAL_SOURCE_PREFIX}rendered-html.js`;

const OVERLAY_SCAN_EXPRESSION = `(() => {
  const INTERNAL_SCAN_SYM = Symbol.for('__devtools_re_collector_internal_scan__');
  const KEYWORD_RE = /(?:^|[^a-z0-9])(ad|ads|adunit|adslot|advert|advertisement|banner|sponsor|overlay|modal|backdrop|popup|popunder|interstitial|paywall|subscribe|cookie-banner|consent|gdpr|blocker)(?:[^a-z0-9]|$)/i;
  const SKIP_TAGS = new Set(['HTML', 'HEAD', 'BODY', 'SCRIPT', 'STYLE', 'LINK', 'META', 'NOSCRIPT', 'BR']);
  const EXT_NOISE_RE = /^(?:seventv|grammarly|lastpass|1password|bitwarden)/i;
  const MAX_SCAN = 25000;
  const MAX_RAW_MATCHES = 2000;
  const MAX_RETURNED = 500;
  const vw = Math.max(1, globalThis.innerWidth || document.documentElement?.clientWidth || 1);
  const vh = Math.max(1, globalThis.innerHeight || document.documentElement?.clientHeight || 1);
  const vpArea = vw * vh;

  function trunc(val, max = 1000) {
    const s = String(val ?? '');
    return s.length <= max ? s : s.slice(0, max - 1) + '…';
  }

  function cssEscape(str) {
    if (globalThis.CSS && typeof globalThis.CSS.escape === 'function') {
      return globalThis.CSS.escape(str);
    }
    return String(str).replace(/[^a-zA-Z0-9_-]/g, '\\\\$&');
  }

  function getClassString(el) {
    if (typeof el.className === 'string') return el.className;
    return el.getAttribute?.('class') || '';
  }

  function readScrollState(el) {
    if (!el) return null;
    const cs = globalThis.getComputedStyle(el);
    return {
      overflow: cs.overflow || '',
      overflowX: cs.overflowX || '',
      overflowY: cs.overflowY || '',
      position: cs.position || '',
      height: cs.height || '',
      touchAction: cs.touchAction || '',
      pointerEvents: cs.pointerEvents || '',
      inlineStyle: trunc(el.getAttribute?.('style') || '', 300),
    };
  }

  globalThis[INTERNAL_SCAN_SYM] = true;
  try {
    const htmlScroll = readScrollState(document.documentElement);
    const bodyScroll = readScrollState(document.body);
    const isOverflowLocked = (s) => Boolean(s && (s.overflow === 'hidden' || s.overflowY === 'hidden' || s.position === 'fixed'));
    const scrollLock = {
      locked: isOverflowLocked(htmlScroll) || isOverflowLocked(bodyScroll),
      html: htmlScroll,
      body: bodyScroll,
    };

  function buildSelector(el) {
    if (!el || el.nodeType !== 1) return '';
    if (el.id) {
      const idSel = '#' + cssEscape(el.id);
      try {
        if (document.querySelectorAll(idSel).length === 1) return idSel;
      } catch {}
    }
    const parts = [];
    let cur = el;
    let depth = 0;
    while (cur && cur.nodeType === 1 && depth < 6) {
      const tag = cur.tagName.toLowerCase();
      if (cur.id) {
        parts.unshift(tag + '#' + cssEscape(cur.id));
        break;
      }
      let seg = tag;
      const clsStr = getClassString(cur).trim();
      if (clsStr) {
        const cls = clsStr.split(/\\s+/).slice(0, 2).map(cssEscape).join('.');
        if (cls) seg += '.' + cls;
      }
      const parent = cur.parentElement;
      if (parent) {
        let sameTagIdx = 1;
        let sameTagCount = 0;
        const siblings = parent.children;
        for (let i = 0; i < siblings.length; i += 1) {
          if (siblings[i].tagName === cur.tagName) {
            sameTagCount += 1;
            if (siblings[i] === cur) sameTagIdx = sameTagCount;
          }
        }
        if (sameTagCount > 1) {
          seg += ':nth-of-type(' + sameTagIdx + ')';
        }
      }
      const candidate = parts.length > 0 ? [seg, ...parts].join(' > ') : seg;
      if (parts.length > 0 && candidate.length > 300) break;
      parts.unshift(seg);
      if (tag === 'body' || tag === 'html') break;
      cur = cur.parentElement;
      depth += 1;
    }
    return parts.join(' > ');
  }

  function collectElements() {
    const list = [];
    const queue = document.documentElement ? [document.documentElement] : [];
    let qi = 0;
    while (qi < queue.length && list.length < MAX_SCAN) {
      const node = queue[qi];
      qi += 1;
      if (!node || node.nodeType !== 1) continue;
      list.push(node);
      if (node.shadowRoot) {
        for (let i = 0; i < node.shadowRoot.children.length; i += 1) {
          queue.push(node.shadowRoot.children[i]);
        }
      }
      for (let i = 0; i < node.children.length; i += 1) {
        queue.push(node.children[i]);
      }
    }
    return list;
  }

  function scoreMatch(reasons, ratio) {
    let score = ratio * 10;
    for (let i = 0; i < reasons.length; i += 1) {
      const r = reasons[i];
      if (r === 'large_viewport_overlay') score += 50;
      else if (r === 'fixed_high_z') score += 35;
      else if (r === 'tag_iframe') score += 20;
      else if (r === 'tag_ins') score += 18;
      else if (r === 'ad_overlay_keyword') score += 10;
    }
    return score;
  }

  const elements = collectElements();
  const matches = [];
  const trackingPixels = [];
  const hiddenIframes = [];
  const adVisibleSamples = [];
  const adCollapsedSamples = [];
  let adVisibleCount = 0;
  let adCollapsedCount = 0;
  const bodyVisible = Boolean(
    document.body &&
    bodyScroll &&
    bodyScroll.display !== 'none' &&
    globalThis.getComputedStyle(document.body).visibility !== 'hidden',
  );
  const adoptedStyleSheetCount = Number(document.adoptedStyleSheets?.length || 0);

  for (let i = 0; i < elements.length; i += 1) {
    const el = elements[i];
    const tag = el.tagName || '';
    if (SKIP_TAGS.has(tag)) continue;

    const cs = globalThis.getComputedStyle(el);
    const position = cs.position || 'static';
    const zParsed = Number.parseInt(cs.zIndex, 10);
    const zIndex = Number.isFinite(zParsed) ? zParsed : 0;
    const display = cs.display || '';
    const visibility = cs.visibility || '';
    const opacity = Number.parseFloat(cs.opacity ?? '1');

    const rect = el.getBoundingClientRect();
    let inShadowDom = false;
    try {
      inShadowDom = typeof globalThis.ShadowRoot === 'function' && el.getRootNode() instanceof globalThis.ShadowRoot;
    } catch {}

    if (tag === 'IMG' && trackingPixels.length < 150) {
      const imgSrc = el.getAttribute('src') || el.currentSrc || '';
      if (imgSrc.startsWith('http://') || imgSrc.startsWith('https://')) {
        const tinyRendered = rect.width >= 1 && rect.width <= 2 && rect.height >= 1 && rect.height <= 2;
        const tinyNatural =
          Boolean(el.complete) &&
          el.naturalWidth >= 1 &&
          el.naturalWidth <= 2 &&
          el.naturalHeight >= 1 &&
          el.naturalHeight <= 2;
        if (tinyRendered || tinyNatural) {
          trackingPixels.push({
            src: trunc(imgSrc, 400),
            width: Math.round(rect.width),
            height: Math.round(rect.height),
            naturalWidth: el.naturalWidth ?? null,
            naturalHeight: el.naturalHeight ?? null,
            inShadowDom,
          });
        }
      }
    } else if (tag === 'IFRAME' && hiddenIframes.length < 100) {
      const frameSrc = el.getAttribute('src') || '';
      if (
        frameSrc &&
        (display === 'none' || visibility === 'hidden' || opacity === 0 || (rect.width <= 2 && rect.height <= 2))
      ) {
        hiddenIframes.push({
          src: trunc(frameSrc, 400),
          width: Math.round(rect.width),
          height: Math.round(rect.height),
          display,
          visibility,
          inShadowDom,
        });
      }
    }

    if (matches.length >= MAX_RAW_MATCHES) continue;

    const ix = Math.max(0, Math.min(rect.right, vw) - Math.max(rect.left, 0));
    const iy = Math.max(0, Math.min(rect.bottom, vh) - Math.max(rect.top, 0));
    const clampedArea = ix * iy;
    const viewportCoverageRatio = Number((clampedArea / vpArea).toFixed(4));

    const reasons = [];
    if ((position === 'fixed' || position === 'sticky') && zIndex >= 100) {
      reasons.push('fixed_high_z');
    }

    const aboveNormalFlow =
      position === 'fixed' || position === 'sticky' || (position === 'absolute' && zIndex >= 10);
    const skipMediaCanvasForLarge =
      (tag === 'CANVAS' || tag === 'VIDEO') && !((position === 'fixed' || position === 'sticky') && zIndex >= 100);
    const visible = display !== 'none' && visibility !== 'hidden' && opacity > 0 && rect.width > 0 && rect.height > 0;
    if (!skipMediaCanvasForLarge && aboveNormalFlow && visible && viewportCoverageRatio > 0.25) {
      reasons.push('large_viewport_overlay');
    }

    if (tag === 'IFRAME' || tag === 'INS') {
      reasons.push('tag_' + tag.toLowerCase());
    }

    const idVal = typeof el.id === 'string' ? el.id : '';
    if (EXT_NOISE_RE.test(tag) || idVal === 'seventv-root' || EXT_NOISE_RE.test(idVal)) continue;
    const classVal = getClassString(el);
    let dataMatch = false;
    if (el.attributes) {
      for (let a = 0; a < el.attributes.length; a += 1) {
        const attr = el.attributes[a];
        if (attr.name.startsWith('data-') && (KEYWORD_RE.test(attr.name) || KEYWORD_RE.test(attr.value))) {
          dataMatch = true;
          break;
        }
      }
    }
    if (KEYWORD_RE.test(idVal) || KEYWORD_RE.test(classVal) || dataMatch) {
      reasons.push('ad_overlay_keyword');
    }

    if (reasons.length === 0) continue;

    const selector = buildSelector(el);
    if (reasons.includes('ad_overlay_keyword') || reasons.includes('tag_ins')) {
      const slotVisible = display !== 'none' && visibility !== 'hidden' && opacity > 0 && rect.width > 0 && rect.height > 0;
      if (slotVisible) {
        adVisibleCount += 1;
        if (adVisibleSamples.length < 15) {
          adVisibleSamples.push({
            selector,
            width: Math.round(rect.width),
            height: Math.round(rect.height),
            display,
          });
        }
      } else {
        adCollapsedCount += 1;
        if (adCollapsedSamples.length < 15) {
          adCollapsedSamples.push({
            selector,
            display,
          });
        }
      }
    }

    matches.push({
      _score: scoreMatch(reasons, viewportCoverageRatio),
      tag: tag.toLowerCase(),
      id: trunc(idVal, 200),
      classes: classVal ? classVal.trim().split(/\\s+/).slice(0, 20) : [],
      selector,
      inShadowDom,
      reasons,
      computed: {
        position,
        zIndex: cs.zIndex,
        display,
        visibility,
        opacity: cs.opacity,
        pointerEvents: cs.pointerEvents || '',
      },
      rect: {
        x: Math.round(rect.x),
        y: Math.round(rect.y),
        width: Math.round(rect.width),
        height: Math.round(rect.height),
        viewportCoverageRatio,
      },
      src: trunc(el.getAttribute('src') || '', 500),
      href: trunc(el.getAttribute('href') || '', 500),
      innerText: trunc((el.innerText || '').trim().replace(/\\s+/g, ' '), 1000),
    });
  }

  const preconnects = [];
  try {
    const linkEls = document.querySelectorAll('link[rel*="preconnect"], link[rel*="dns-prefetch"]');
    const cap = Math.min(linkEls.length, 100);
    for (let i = 0; i < cap; i += 1) {
      const l = linkEls[i];
      preconnects.push({
        rel: trunc(l.getAttribute('rel') || '', 60),
        href: trunc(l.getAttribute('href') || '', 300),
      });
    }
  } catch {}

  matches.sort((a, b) => b._score - a._score);
  const topCandidates = matches.slice(0, MAX_RETURNED).map(({ _score, ...rest }) => rest);

  return {
    scannedCount: elements.length,
    matchCount: topCandidates.length,
    totalRawMatches: matches.length,
    viewport: { width: vw, height: vh },
    scrollLock,
    adSlotAudit: {
      bodyVisible,
      adoptedStyleSheetCount,
      visibleCount: adVisibleCount,
      collapsedCount: adCollapsedCount,
      visibleSamples: adVisibleSamples,
      collapsedSamples: adCollapsedSamples,
    },
    candidates: topCandidates,
    trackingElements: {
      pixels: trackingPixels,
      hiddenIframes,
      preconnects,
    },
  };
  } finally {
    globalThis[INTERNAL_SCAN_SYM] = false;
  }
})()
//# sourceURL=${INTERNAL_SOURCE_PREFIX}overlay-scan.js`;

const GLOBALS_DIFF_EXPRESSION = `(() => {
  const MAX_DEPTH = 3;
  const MAX_KEYS = 50;
  const MAX_ARRAY = 50;
  const MAX_STR = 1000;
  const INTERNAL_SYM = Symbol.for('__devtools_re_collector_internal__');

  function trunc(val, max = MAX_STR) {
    const s = typeof val === 'string' ? val : String(val ?? '');
    return s.length <= max ? s : s.slice(0, max - 1) + '…';
  }

  function isDomOrWin(val) {
    if (!val || typeof val !== 'object') return false;
    if (typeof globalThis.Node === 'function' && val instanceof globalThis.Node) return true;
    if (typeof globalThis.Window === 'function' && val instanceof globalThis.Window) return true;
    let tag = '';
    try { tag = Object.prototype.toString.call(val); } catch { return false; }
    if (
      tag === '[object Window]' ||
      tag === '[object HTMLDocument]' ||
      tag === '[object Document]' ||
      tag === '[object ShadowRoot]' ||
      /^\\[object (HTML|SVG|XML|Text|Comment|DocumentFragment).*\\]$/.test(tag)
    ) {
      return true;
    }
    try {
      if (typeof val.nodeType === 'number' && typeof val.nodeName === 'string') return true;
      if (val.self === val && typeof val.location === 'object') return true;
    } catch { return false; }
    return false;
  }

  function serializeSafe(root) {
    const seen = new WeakSet();
    function walk(val, depth) {
      if (val === null || val === undefined) return val;
      const t = typeof val;
      if (t === 'boolean' || t === 'number') {
        if (Number.isNaN(val)) return '[NaN]';
        if (val === Infinity) return '[Infinity]';
        if (val === -Infinity) return '[-Infinity]';
        return val;
      }
      if (t === 'string') return trunc(val, MAX_STR);
      if (t === 'bigint') return trunc(val.toString(), MAX_STR - 1) + 'n';
      if (t === 'symbol') return trunc(val.toString(), MAX_STR);
      if (t === 'function') return '[Function' + (val.name ? ' ' + val.name : '') + ']';

      if (isDomOrWin(val)) {
        let label = 'DOM/Window';
        try { label = val.tagName || val.nodeName || Object.prototype.toString.call(val); } catch {}
        return '[Skipped ' + trunc(label, 64) + ']';
      }

      if (val instanceof Date) return Number.isNaN(val.getTime()) ? '[Invalid Date]' : val.toISOString();
      if (val instanceof RegExp) return trunc(val.toString(), MAX_STR);
      if (val instanceof Error) return { name: trunc(val.name, 100), message: trunc(val.message, MAX_STR) };
      if (val instanceof ArrayBuffer) return '[ArrayBuffer(' + val.byteLength + ')]';
      if (ArrayBuffer.isView(val)) return '[' + (val.constructor?.name || 'TypedArray') + '(' + val.byteLength + ')]';

      if (seen.has(val)) return '[Circular]';

      if (Array.isArray(val)) {
        if (depth >= MAX_DEPTH) return '[MaxDepth Array(' + val.length + ')]';
        seen.add(val);
        const out = [];
        const limit = Math.min(val.length, MAX_ARRAY);
        for (let i = 0; i < limit; i += 1) {
          try { out.push(walk(val[i], depth + 1)); }
          catch (err) { out.push('[Thrown: ' + trunc(err?.message || err, 120) + ']'); }
        }
        if (val.length > limit) out.push('[+' + (val.length - limit) + ' more items]');
        seen.delete(val);
        return out;
      }

      if (depth >= MAX_DEPTH) {
        let ctor = 'Object';
        try { ctor = val.constructor?.name || 'Object'; } catch {}
        return '[MaxDepth ' + trunc(ctor, 40) + ']';
      }

      seen.add(val);
      let keys;
      try { keys = Object.keys(val); }
      catch { seen.delete(val); return '[Unreadable Object]'; }

      const out = {};
      const hasMore = keys.length > MAX_KEYS;
      const limit = hasMore ? MAX_KEYS - 1 : keys.length;
      for (let i = 0; i < limit; i += 1) {
        const k = keys[i];
        try { out[k] = walk(val[k], depth + 1); }
        catch (err) { out[k] = '[Thrown: ' + trunc(err?.message || err, 120) + ']'; }
      }
      if (hasMore) out.__truncatedKeys = keys.length - limit;
      seen.delete(val);
      return out;
    }
    return walk(root, 0);
  }

  const mountParent = document.documentElement || document.body;
  if (!mountParent) {
    return { error: 'Document root unavailable for globals diff', count: 0, globals: [] };
  }

  let nativeKeys;
  const iframe = document.createElement('iframe');
  iframe[INTERNAL_SYM] = true;
  iframe.style.display = 'none';
  iframe.setAttribute('aria-hidden', 'true');
  try {
    mountParent.appendChild(iframe);
    if (!iframe.contentWindow) {
      return { error: 'Probe iframe contentWindow unavailable', count: 0, globals: [] };
    }
    nativeKeys = new Set(Object.getOwnPropertyNames(iframe.contentWindow));
  } catch (err) {
    return { error: trunc(err?.message || err, 300), count: 0, globals: [] };
  } finally {
    try { iframe.remove(); } catch {}
  }

  const allKeys = Object.getOwnPropertyNames(globalThis);
  const nonNative = [];
  for (let i = 0; i < allKeys.length; i += 1) {
    const key = allKeys[i];
    if (/^\\d+$/.test(key) || nativeKeys.has(key)) continue;
    let val;
    let thrown = null;
    try {
      val = globalThis[key];
    } catch (err) {
      thrown = trunc(err?.message || err, 200);
    }

    let ctor = null;
    if (!thrown && val && typeof val === 'object') {
      try { ctor = val.constructor?.name || null; } catch {}
    }

    nonNative.push({
      key,
      type: thrown ? 'error' : typeof val,
      ctor,
      preview: thrown ? '[Thrown: ' + thrown + ']' : serializeSafe(val),
    });
  }

  return {
    count: nonNative.length,
    globals: nonNative,
  };
})()
//# sourceURL=${INTERNAL_SOURCE_PREFIX}globals-diff.js`;

const STORAGE_DUMP_EXPRESSION = `(async () => {
  function dumpArea(area) {
    const items = {};
    try {
      for (let i = 0; i < area.length; i += 1) {
        const k = area.key(i);
        if (k === null) continue;
        const v = area.getItem(k) || '';
        items[k] = v.length <= 1000 ? v : v.slice(0, 999) + '…';
      }
      return { accessible: true, count: area.length, items };
    } catch (err) {
      return { accessible: false, error: String(err?.message || err), count: 0, items: {} };
    }
  }

  function inspectIdbStores(name, version) {
    return new Promise((resolve) => {
      let done = false;
      const timer = globalThis.setTimeout(() => {
        if (!done) {
          done = true;
          resolve({ name, version: version ?? null, stores: [], timedOut: true });
        }
      }, 250);
      try {
        const req = globalThis.indexedDB.open(name);
        req.onsuccess = () => {
          globalThis.clearTimeout(timer);
          if (done) {
            try { req.result?.close(); } catch {}
            return;
          }
          done = true;
          const db = req.result;
          const stores = db ? Array.from(db.objectStoreNames || []) : [];
          try { db?.close(); } catch {}
          resolve({ name, version: db?.version ?? version ?? null, stores });
        };
        req.onerror = () => {
          globalThis.clearTimeout(timer);
          if (!done) {
            done = true;
            resolve({ name, version: version ?? null, stores: [], error: String(req.error?.message || 'open failed') });
          }
        };
        req.onblocked = () => {
          globalThis.clearTimeout(timer);
          if (!done) {
            done = true;
            resolve({ name, version: version ?? null, stores: [], blocked: true });
          }
        };
      } catch (err) {
        globalThis.clearTimeout(timer);
        if (!done) {
          done = true;
          resolve({ name, version: version ?? null, stores: [], error: String(err?.message || err) });
        }
      }
    });
  }

  async function collectAsyncMeta() {
    const out = { indexedDB: [], caches: [], serviceWorkers: [] };
    try {
      if (globalThis.indexedDB && typeof globalThis.indexedDB.databases === 'function') {
        const dbs = (await globalThis.indexedDB.databases()).slice(0, 25);
        out.indexedDB = await Promise.all(dbs.map((d) => inspectIdbStores(d.name, d.version)));
      }
    } catch {}

    try {
      if (globalThis.caches && typeof globalThis.caches.keys === 'function') {
        const names = (await globalThis.caches.keys()).slice(0, 15);
        for (const name of names) {
          try {
            const cache = await globalThis.caches.open(name);
            const reqs = await cache.keys();
            out.caches.push({
              name,
              count: reqs.length,
              sampleUrls: reqs.slice(0, 30).map((r) => String(r.url || '').slice(0, 300)),
            });
          } catch {}
        }
      }
    } catch {}

    try {
      if (globalThis.navigator?.serviceWorker?.getRegistrations) {
        const regs = await globalThis.navigator.serviceWorker.getRegistrations();
        out.serviceWorkers = regs.slice(0, 20).map((r) => ({
          scope: r.scope || '',
          activeScriptURL: r.active?.scriptURL || '',
          activeState: r.active?.state || '',
          waitingScriptURL: r.waiting?.scriptURL || '',
          installingScriptURL: r.installing?.scriptURL || '',
          updateViaCache: r.updateViaCache || '',
        }));
      }
    } catch {}

    return out;
  }

  const asyncMeta = await Promise.race([
    collectAsyncMeta(),
    new Promise((resolve) =>
      globalThis.setTimeout(() => resolve({ indexedDB: [], caches: [], serviceWorkers: [], timedOut: true }), 1500),
    ),
  ]);

  return {
    origin: globalThis.location?.origin || '',
    localStorage: dumpArea(globalThis.localStorage),
    sessionStorage: dumpArea(globalThis.sessionStorage),
    ...asyncMeta,
  };
})()
//# sourceURL=${INTERNAL_SOURCE_PREFIX}storage-dump.js`;

const DRAIN_HOOKS_EXPRESSION = `(() => {
  const sym = Symbol.for('__devtools_re_collector_hooks_v1__');
  const buf = globalThis[sym];
  if (!buf || typeof buf.drain !== 'function') return { active: false, events: [], dropped: 0 };
  return { active: true, ...buf.drain() };
})()
//# sourceURL=${INTERNAL_SOURCE_PREFIX}drain-hooks.js`;

const ADTECH_DUMP_EXPRESSION = `(async () => {
  const MARKERS = [
    '__benjiAdShieldBfa', '__benjiAdblockTimings', 'admiral', 'blockAdBlock',
    'fuckAdBlock', 'adBlockDetected', 'adshield', 'pbjs', 'googletag', 'apstag',
    '__tcfapi', '__uspapi', '__gpp', 'fbq', 'gtag', 'dataLayer', 'ga', 'ttq',
    '_qevents', 'lintrk', 'obApi', '_taboola', 'criteo_q', 'twq', 'snaptr',
    'rdt', 'pintrk', 'hj', 'FS', 'clarity', 'mixpanel', 'amplitude', 'posthog',
    'Sentry', '__SENTRY__', 'DD_RUM', 'newrelic'
  ];

  function trunc(val, max = 300) {
    const s = String(val ?? '');
    return s.length <= max ? s : s.slice(0, max - 1) + '…';
  }

  function callWithTimeout(fn, timeoutMs = 350) {
    return new Promise((resolve) => {
      let done = false;
      const timer = globalThis.setTimeout(() => {
        if (!done) {
          done = true;
          resolve(null);
        }
      }, timeoutMs);
      try {
        fn((data, ok) => {
          globalThis.clearTimeout(timer);
          if (!done) {
            done = true;
            resolve(ok === false ? null : (data ?? null));
          }
        });
      } catch {
        globalThis.clearTimeout(timer);
        if (!done) {
          done = true;
          resolve(null);
        }
      }
    });
  }

  async function collect() {
    const detectedTrackers = [];
    for (let i = 0; i < MARKERS.length; i += 1) {
      const name = MARKERS[i];
      try {
        const val = globalThis[name];
        if (val !== undefined && val !== null) {
          detectedTrackers.push({ name, type: typeof val });
        }
      } catch {}
    }

    let prebid = null;
    try {
      const pb = globalThis.pbjs;
      if (pb && typeof pb === 'object') {
        const adUnitsRaw = Array.isArray(pb.adUnits) ? pb.adUnits : [];
        const adUnits = adUnitsRaw.slice(0, 30).map((u) => ({
          code: trunc(u?.code || '', 100),
          bidders: Array.isArray(u?.bids)
            ? Array.from(new Set(u.bids.map((b) => b?.bidder).filter(Boolean))).slice(0, 20)
            : [],
        }));
        const allBidders = new Set();
        for (let i = 0; i < adUnits.length; i += 1) {
          for (let j = 0; j < adUnits[i].bidders.length; j += 1) allBidders.add(adUnits[i].bidders[j]);
        }
        let bidResponseCount = 0;
        if (typeof pb.getBidResponses === 'function') {
          try {
            const respObj = pb.getBidResponses();
            if (respObj && typeof respObj === 'object') {
              for (const slot of Object.values(respObj)) {
                if (Array.isArray(slot?.bids)) bidResponseCount += slot.bids.length;
              }
            }
          } catch {}
        }
        let userIds = [];
        if (typeof pb.getUserIdsAsEids === 'function') {
          try {
            const eids = pb.getUserIdsAsEids() || [];
            userIds = eids.slice(0, 20).map((e) => trunc(e?.source || '', 80)).filter(Boolean);
          } catch {}
        } else if (typeof pb.getUserIds === 'function') {
          try {
            userIds = Object.keys(pb.getUserIds() || {}).slice(0, 20);
          } catch {}
        }
        let userSyncConfig = null;
        if (typeof pb.getConfig === 'function') {
          try {
            const us = pb.getConfig('userSync');
            if (us && typeof us === 'object') {
              userSyncConfig = {
                syncEnabled: Boolean(us.syncEnabled),
                userIdsCount: Array.isArray(us.userIds) ? us.userIds.length : 0,
                userIdModules: Array.isArray(us.userIds)
                  ? us.userIds.slice(0, 15).map((u) => trunc(u?.name || '', 60)).filter(Boolean)
                  : [],
              };
            }
          } catch {}
        }
        prebid = {
          version: trunc(pb.version || '', 60),
          installedModules: Array.isArray(pb.installedModules) ? pb.installedModules.slice(0, 60) : [],
          adUnitCount: adUnitsRaw.length,
          adUnits,
          bidders: Array.from(allBidders),
          bidResponseCount,
          userIds,
          userSyncConfig,
        };
      }
    } catch {}

    let googletagSummary = null;
    try {
      const gt = globalThis.googletag;
      if (gt && typeof gt === 'object' && typeof gt.pubads === 'function') {
        const pubads = gt.pubads();
        const rawSlots = typeof pubads?.getSlots === 'function' ? (pubads.getSlots() || []) : [];
        const slots = rawSlots.slice(0, 30).map((s) => ({
          adUnitPath: trunc(typeof s.getAdUnitPath === 'function' ? s.getAdUnitPath() : '', 180),
          elementId: trunc(typeof s.getSlotElementId === 'function' ? s.getSlotElementId() : '', 100),
          targetingKeys: typeof s.getTargetingKeys === 'function' ? (s.getTargetingKeys() || []).slice(0, 20) : [],
          sizes: typeof s.getSizes === 'function'
            ? (s.getSizes() || []).slice(0, 10).map((sz) =>
                typeof sz === 'string' ? sz : (sz?.getWidth ? sz.getWidth() + 'x' + sz.getHeight() : String(sz)),
              )
            : [],
        }));
        const pageTargetingKeys = typeof pubads?.getTargetingKeys === 'function'
          ? (pubads.getTargetingKeys() || []).slice(0, 30)
          : [];
        googletagSummary = {
          apiReady: Boolean(gt.apiReady),
          slotCount: rawSlots.length,
          slots,
          pageTargetingKeys,
        };
      }
    } catch {}

    let apstagSummary = null;
    try {
      const ap = globalThis.apstag;
      if (ap && typeof ap === 'object') {
        apstagSummary = {
          present: true,
          targetingKeys: Array.isArray(ap.targetingKeys) ? ap.targetingKeys.slice(0, 20) : [],
        };
      }
    } catch {}

    const consent = {};
    if (typeof globalThis.__tcfapi === 'function') {
      const tcf = await callWithTimeout((cb) => globalThis.__tcfapi('getTCData', 2, cb), 350);
      consent.tcf = tcf && typeof tcf === 'object'
        ? {
            cmpId: tcf.cmpId ?? null,
            cmpStatus: tcf.cmpStatus || '',
            gdprApplies: Boolean(tcf.gdprApplies),
            tcString: trunc(tcf.tcString || '', 240),
            vendorConsentCount: tcf.vendor?.consents ? Object.values(tcf.vendor.consents).filter(Boolean).length : 0,
            vendorLegitIntCount: tcf.vendor?.legitimateInterests
              ? Object.values(tcf.vendor.legitimateInterests).filter(Boolean).length
              : 0,
          }
        : { present: true };
    }
    if (typeof globalThis.__uspapi === 'function') {
      const usp = await callWithTimeout((cb) => globalThis.__uspapi('getUSPData', 1, cb), 350);
      consent.usp = usp && typeof usp === 'object'
        ? { uspString: trunc(usp.uspString || '', 60) }
        : { present: true };
    }
    if (typeof globalThis.__gpp === 'function') {
      const gpp = await callWithTimeout((cb) => globalThis.__gpp('ping', cb), 350);
      consent.gpp = gpp && typeof gpp === 'object'
        ? {
            cmpId: gpp.cmpId ?? null,
            gppVersion: gpp.gppVersion || '',
            applicableSections: Array.isArray(gpp.applicableSections) ? gpp.applicableSections.slice(0, 15) : [],
            gppString: trunc(gpp.gppString || '', 240),
          }
        : { present: true };
    }

    return {
      detectedTrackers,
      prebid,
      googletag: googletagSummary,
      apstag: apstagSummary,
      consent: Object.keys(consent).length > 0 ? consent : null,
    };
  }

  return Promise.race([
    collect(),
    new Promise((resolve) => globalThis.setTimeout(() => resolve({ timedOut: true, detectedTrackers: [] }), 1500)),
  ]);
})()
//# sourceURL=${INTERNAL_SOURCE_PREFIX}adtech-dump.js`;

async function evalValue(debuggeeOrTabId, expression, fallback = null, { awaitPromise = false } = {}) {
  try {
    const res = await sendCdp(debuggeeOrTabId, 'Runtime.evaluate', {
      expression,
      returnByValue: true,
      awaitPromise,
    });
    if (res?.exceptionDetails) {
      return {
        error: truncateString(res.exceptionDetails.text || 'Runtime.evaluate exception', 300),
        ...(fallback || {}),
      };
    }
    return res?.result?.value ?? fallback;
  } catch (err) {
    return {
      error: truncateString(err?.message || err, 300),
      ...(fallback || {}),
    };
  }
}

async function releaseObject(tabId, objectId) {
  if (!objectId) return;
  try {
    await sendCdp(tabId, 'Runtime.releaseObject', { objectId });
  } catch {
    // ignore
  }
}

async function inspectListenersForObject(tabId, objectId, scriptUrlById) {
  if (!objectId) return [];
  try {
    const res = await sendCdp(tabId, 'DOMDebugger.getEventListeners', {
      objectId,
      depth: 1,
      pierce: false,
    });
    return (res?.listeners || []).map((l) => ({
      type: l.type || '',
      useCapture: Boolean(l.useCapture),
      passive: Boolean(l.passive),
      once: Boolean(l.once),
      scriptId: l.scriptId || '',
      scriptUrl: scriptUrlById.get(l.scriptId) || scriptUrlById.get(String(l.scriptId || '')) || '',
      lineNumber: typeof l.lineNumber === 'number' ? l.lineNumber : null,
      columnNumber: typeof l.columnNumber === 'number' ? l.columnNumber : null,
      handlerPreview: truncateString(l.handler?.description || l.originalHandler?.description || '', 240),
    }));
  } catch {
    return [];
  }
}

async function inspectGlobalClickListeners(tabId, scriptUrlById) {
  const results = [];
  for (const [targetName, expr] of [
    ['document', `document\n//# sourceURL=${INTERNAL_SOURCE_PREFIX}ref-doc.js`],
    ['globalThis', `globalThis\n//# sourceURL=${INTERNAL_SOURCE_PREFIX}ref-global.js`],
  ]) {
    let objectId = null;
    try {
      const evalRes = await sendCdp(tabId, 'Runtime.evaluate', {
        expression: expr,
        returnByValue: false,
      });
      objectId = evalRes?.result?.objectId || null;
      if (!objectId) continue;
      const listeners = await inspectListenersForObject(tabId, objectId, scriptUrlById);
      for (const l of listeners) {
        if (CLICK_LISTENER_TYPES.has(l.type)) {
          results.push({ target: targetName, ...l });
        }
      }
    } catch {
      // ignore
    } finally {
      await releaseObject(tabId, objectId);
    }
  }
  return results.slice(0, 60);
}

function filterOverlayCssProperties(cssStyle) {
  if (!cssStyle || !Array.isArray(cssStyle.cssProperties)) return {};
  const out = {};
  for (const prop of cssStyle.cssProperties) {
    if (prop?.name && OVERLAY_CSS_PROP_RE.test(prop.name) && prop.value !== undefined) {
      out[prop.name] = truncateString(prop.value, 160);
    }
  }
  return out;
}

async function enrichTopOverlayCandidates(tabId, candidates, scriptUrlById) {
  if (!Array.isArray(candidates) || candidates.length === 0) return;

  let cssEnabled = false;
  try {
    await sendCdp(tabId, 'CSS.enable');
    cssEnabled = true;
  } catch {
    cssEnabled = false;
  }

  let enrichedCount = 0;
  for (const cand of candidates) {
    if (enrichedCount >= 10) break;
    if (cand.inShadowDom || !cand.selector) continue;
    enrichedCount += 1;

    let objectId = null;
    try {
      const evalRes = await sendCdp(tabId, 'Runtime.evaluate', {
        expression: `document.querySelector(${JSON.stringify(cand.selector)})\n//# sourceURL=${INTERNAL_SOURCE_PREFIX}query-overlay.js`,
        returnByValue: false,
      });
      objectId = evalRes?.result?.objectId || null;
      if (!objectId) continue;

      const listeners = await inspectListenersForObject(tabId, objectId, scriptUrlById);
      if (listeners.length > 0) {
        cand.eventListeners = listeners.slice(0, 15);
      }

      if (cssEnabled) {
        try {
          const nodeRes = await sendCdp(tabId, 'DOM.requestNode', { objectId });
          if (nodeRes?.nodeId) {
            const matched = await sendCdp(tabId, 'CSS.getMatchedStylesForNode', { nodeId: nodeRes.nodeId });
            const rules = [];
            const inlineProps = filterOverlayCssProperties(matched?.inlineStyle);
            if (Object.keys(inlineProps).length > 0) {
              rules.push({ origin: 'inline', selector: 'element.style', properties: inlineProps });
            }
            for (const entry of matched?.matchedCSSRules || []) {
              if (rules.length >= 10) break;
              const props = filterOverlayCssProperties(entry.rule?.style);
              if (Object.keys(props).length === 0) continue;
              rules.push({
                origin: entry.rule?.origin || 'regular',
                selector: truncateString(entry.rule?.selectorList?.text || '', 200),
                properties: props,
              });
            }
            if (rules.length > 0) {
              cand.matchedOverlayRules = rules;
            }
          }
        } catch {
          // ignore per-node CSS errors
        }
      }
    } catch {
      // ignore per-candidate errors
    } finally {
      await releaseObject(tabId, objectId);
    }
  }
}

async function captureViewportScreenshot(tabId) {
  let format = 'webp';
  let dataBase64 = '';
  try {
    const res = await sendCdp(tabId, 'Page.captureScreenshot', { format: 'webp', quality: 80 });
    dataBase64 = res?.data || '';
  } catch {
    try {
      format = 'png';
      const res = await sendCdp(tabId, 'Page.captureScreenshot', { format: 'png' });
      dataBase64 = res?.data || '';
    } catch {
      return null;
    }
  }
  if (!dataBase64) return null;

  const bytes = base64ToBytes(dataBase64);
  if (bytes.byteLength === 0) return null;
  const hash = await sha256Hex(bytes);
  const mimeType = format === 'webp' ? 'image/webp' : 'image/png';
  await putBodyIfAbsent({
    hash,
    ext: format,
    mimeType,
    isText: false,
    size: bytes.byteLength,
    content: bytes,
    createdAt: Date.now(),
  });
  return {
    hash,
    ext: format,
    size: bytes.byteLength,
  };
}

/**
 * Capture pierced CDP DOM tree, rendered HTML (Shadow DOM + iframe markers),
 * overlay/ad candidates + listeners/matched CSS + scroll-lock, viewport screenshot,
 * window globals diff, extended storage dump, and optional MAIN-world hooks buffer.
 */
export async function captureDomAndRuntimeSnapshot({ tabId, sessionId, trigger = 'manual', options = {} }) {
  const capturedAt = Date.now();

  let cdpTree = null;
  try {
    const doc = await sendCdp(tabId, 'DOM.getDocument', { depth: -1, pierce: true });
    cdpTree = doc?.root || null;
  } catch {
    try {
      const docShallow = await sendCdp(tabId, 'DOM.getDocument', { depth: 12, pierce: true });
      cdpTree = docShallow?.root || null;
    } catch (err) {
      cdpTree = { error: truncateString(err?.message || err, 300) };
    }
  }

  const rendered = await evalValue(tabId, RENDERED_HTML_EXPRESSION, {
    html: '',
    truncated: false,
    title: '',
    url: '',
    viewport: null,
    userAgent: '',
  });

  const overlays = await evalValue(tabId, OVERLAY_SCAN_EXPRESSION, {
    scannedCount: 0,
    matchCount: 0,
    scrollLock: { locked: false },
    candidates: [],
  });

  // Build scriptId -> URL lookup from captured scripts for listener attribution
  const scriptUrlById = new Map();
  try {
    const scripts = await getSessionScripts(sessionId);
    for (const sc of scripts) {
      if (sc.scriptId && sc.url) scriptUrlById.set(sc.scriptId, sc.url);
      if (sc.rawScriptId && sc.url) scriptUrlById.set(sc.rawScriptId, sc.url);
    }
  } catch {
    // ignore
  }

  if (overlays && typeof overlays === 'object') {
    overlays.globalClickListeners = await inspectGlobalClickListeners(tabId, scriptUrlById);
    await enrichTopOverlayCandidates(tabId, overlays.candidates, scriptUrlById);
  }

  const globals = await evalValue(tabId, GLOBALS_DIFF_EXPRESSION, {
    count: 0,
    globals: [],
  });

  let cookies = [];
  try {
    const cookieRes = await sendCdp(tabId, 'Storage.getCookies', {});
    cookies = cookieRes?.cookies || [];
  } catch {
    try {
      const fallbackCookies = await sendCdp(tabId, 'Network.getAllCookies', {});
      cookies = fallbackCookies?.cookies || [];
    } catch {
      cookies = [];
    }
  }

  const webStorage = await evalValue(
    tabId,
    STORAGE_DUMP_EXPRESSION,
    {
      origin: '',
      localStorage: { accessible: false, count: 0, items: {} },
      sessionStorage: { accessible: false, count: 0, items: {} },
      indexedDB: [],
      caches: [],
      serviceWorkers: [],
    },
    { awaitPromise: true },
  );

  const storage = {
    cookies,
    ...webStorage,
  };

  const adtech = await evalValue(
    tabId,
    ADTECH_DUMP_EXPRESSION,
    {
      detectedTrackers: [],
      prebid: null,
      googletag: null,
      apstag: null,
      consent: null,
    },
    { awaitPromise: true },
  );

  let screenshot = null;
  if (options?.captureScreenshot !== false) {
    screenshot = await captureViewportScreenshot(tabId);
  }

  // Drain optional MAIN-world hooks ring buffer across top tab and active child OOPIF iframes
  const allHookRecords = [];
  let mutationCount = 0;
  let totalHookDropped = 0;

  const pushDrainedEvents = (drained, targetSessionId = null, frameUrl = '') => {
    if (!drained?.active || !Array.isArray(drained.events) || drained.events.length === 0) return;
    totalHookDropped += drained.dropped || 0;
    for (const ev of drained.events) {
      const isMutation = ev.kind === 'mutation';
      if (isMutation) mutationCount += 1;
      allHookRecords.push({
        sessionId,
        kind: isMutation ? 'mutation' : 'hook',
        hookType: ev.type || ev.kind || 'hook',
        targetSessionId,
        frameUrl,
        timestamp: ev.timestamp || capturedAt,
        data: ev.data || ev,
      });
    }
  };

  const hookDrain = await evalValue(tabId, DRAIN_HOOKS_EXPRESSION, { active: false, events: [], dropped: 0 });
  pushDrainedEvents(hookDrain, null, '');

  let childFramesDrained = 0;
  try {
    const targetEvents = await getSessionEvents(sessionId, 'target');
    const detachedIds = new Set();
    const activeIframeIds = [];
    const childUrlById = new Map();
    for (const ev of targetEvents) {
      if (ev.action === 'detached' && ev.childSessionId) {
        detachedIds.add(ev.childSessionId);
      } else if (ev.childSessionId) {
        if (ev.url) childUrlById.set(ev.childSessionId, ev.url);
        if (ev.targetType === 'iframe' && !activeIframeIds.includes(ev.childSessionId)) {
          activeIframeIds.push(ev.childSessionId);
        }
      }
    }
    const liveIframes = activeIframeIds.filter((cid) => !detachedIds.has(cid)).slice(0, 40);
    if (liveIframes.length > 0) {
      const childDrains = await Promise.all(
        liveIframes.map((cid) =>
          Promise.race([
            evalValue({ tabId, sessionId: cid }, DRAIN_HOOKS_EXPRESSION, { active: false, events: [], dropped: 0 }),
            new Promise((resolve) =>
              globalThis.setTimeout(() => resolve({ active: false, events: [], dropped: 0 }), 350),
            ),
          ]).then((res) => ({ cid, res })),
        ),
      );
      for (const { cid, res } of childDrains) {
        if (res?.active) childFramesDrained += 1;
        pushDrainedEvents(res, cid, childUrlById.get(cid) || '');
      }
    }
  } catch {
    // Non-fatal if target events unavailable
  }

  if (allHookRecords.length > 0) {
    await addEventsBulk(allHookRecords);
    if (mutationCount > 0) {
      await incrementSessionCounts(sessionId, { mutations: mutationCount });
    }
  }

  const snapshotRecord = {
    sessionId,
    kind: 'dom_snapshot',
    trigger,
    capturedAt,
    url: rendered?.url || '',
    title: rendered?.title || '',
    viewport: rendered?.viewport || null,
    cdpTree,
    renderedHtml: rendered?.html || '',
    renderedTruncated: Boolean(rendered?.truncated),
    overlays,
    globals,
    storage,
    adtech,
    screenshotHash: screenshot?.hash || null,
    screenshotExt: screenshot?.ext || null,
    screenshotSize: screenshot?.size || null,
  };

  await addSnapshot(snapshotRecord);
  await updateSession(sessionId, (s) => {
    if (!s) return null;
    return {
      ...s,
      url: rendered?.url || s.url,
      title: rendered?.title || s.title,
      viewport: rendered?.viewport || s.viewport,
      userAgent: rendered?.userAgent || s.userAgent,
      counts: {
        ...(s.counts || {}),
        snapshots: (s.counts?.snapshots || 0) + 1,
      },
    };
  });

  return {
    capturedAt,
    overlayCount: overlays?.matchCount ?? overlays?.candidates?.length ?? 0,
    globalCount: globals?.count ?? globals?.globals?.length ?? 0,
    cookieCount: cookies.length,
    screenshotSize: screenshot?.size ?? 0,
    hookEventsDrained: allHookRecords.length,
    hookDropped: totalHookDropped,
    childFramesDrained,
  };
}
