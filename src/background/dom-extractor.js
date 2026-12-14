import { truncateString } from '../shared/util.js';
import { addSnapshot, addEventsBulk, updateSession, incrementSessionCounts } from '../shared/db.js';
import { sendCdp } from './cdp-collector.js';

const INTERNAL_SOURCE_PREFIX = '__devtools_re_collector_internal__/';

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
  const KEYWORD_RE = /(?:^|[^a-z0-9])(ad|ads|adunit|adslot|advert|advertisement|banner|sponsor|overlay|modal|backdrop|popup|popunder|interstitial|paywall|subscribe|cookie-banner|consent|gdpr|blocker)(?:[^a-z0-9]|$)/i;
  const SKIP_TAGS = new Set(['HTML', 'HEAD', 'BODY', 'SCRIPT', 'STYLE', 'LINK', 'META', 'NOSCRIPT', 'BR']);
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

  for (let i = 0; i < elements.length && matches.length < MAX_RAW_MATCHES; i += 1) {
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

    let inShadowDom = false;
    try {
      inShadowDom = typeof globalThis.ShadowRoot === 'function' && el.getRootNode() instanceof globalThis.ShadowRoot;
    } catch {}

    matches.push({
      _score: scoreMatch(reasons, viewportCoverageRatio),
      tag: tag.toLowerCase(),
      id: trunc(idVal, 200),
      classes: classVal ? classVal.trim().split(/\\s+/).slice(0, 20) : [],
      selector: trunc(buildSelector(el), 300),
      inShadowDom,
      reasons,
      computed: {
        position,
        zIndex: cs.zIndex,
        display,
        visibility,
        opacity: cs.opacity,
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

  matches.sort((a, b) => b._score - a._score);
  const topCandidates = matches.slice(0, MAX_RETURNED).map(({ _score, ...rest }) => rest);

  return {
    scannedCount: elements.length,
    matchCount: topCandidates.length,
    totalRawMatches: matches.length,
    viewport: { width: vw, height: vh },
    candidates: topCandidates,
  };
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

const STORAGE_DUMP_EXPRESSION = `(() => {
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
  return {
    origin: globalThis.location?.origin || '',
    localStorage: dumpArea(globalThis.localStorage),
    sessionStorage: dumpArea(globalThis.sessionStorage),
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

async function evalValue(tabId, expression, fallback = null) {
  try {
    const res = await sendCdp(tabId, 'Runtime.evaluate', {
      expression,
      returnByValue: true,
      awaitPromise: false,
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

/**
 * Capture pierced CDP DOM tree, rendered HTML (Shadow DOM + iframe markers),
 * overlay/ad candidates, window globals diff, storage dump, and optional MAIN-world hooks buffer.
 */
export async function captureDomAndRuntimeSnapshot({ tabId, sessionId, trigger = 'manual' }) {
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
    candidates: [],
  });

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

  const webStorage = await evalValue(tabId, STORAGE_DUMP_EXPRESSION, {
    origin: '',
    localStorage: { accessible: false, count: 0, items: {} },
    sessionStorage: { accessible: false, count: 0, items: {} },
  });

  const storage = {
    cookies,
    ...webStorage,
  };

  // Drain optional MAIN-world hooks ring buffer if enabled on page
  const hookDrain = await evalValue(tabId, DRAIN_HOOKS_EXPRESSION, { active: false, events: [], dropped: 0 });
  if (hookDrain?.active && Array.isArray(hookDrain.events) && hookDrain.events.length > 0) {
    let mutationCount = 0;
    const records = hookDrain.events.map((ev) => {
      const isMutation = ev.kind === 'mutation';
      if (isMutation) mutationCount += 1;
      return {
        sessionId,
        kind: isMutation ? 'mutation' : 'hook',
        hookType: ev.type || ev.kind || 'hook',
        timestamp: ev.timestamp || capturedAt,
        data: ev.data || ev,
      };
    });
    await addEventsBulk(records);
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
    hookEventsDrained: hookDrain?.events?.length ?? 0,
    hookDropped: hookDrain?.dropped ?? 0,
  };
}
