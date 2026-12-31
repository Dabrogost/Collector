(() => {
  const HOOK_SYMBOL = Symbol.for('__devtools_re_collector_hooks_v1__');
  const HOOK_CONFIG_SYMBOL = Symbol.for('__devtools_re_collector_hook_config_v1__');
  const INTERNAL_SYM = Symbol.for('__devtools_re_collector_internal__');
  const INTERNAL_SCAN_SYM = Symbol.for('__devtools_re_collector_internal_scan__');
  try {
    if (globalThis.frameElement && globalThis.frameElement[INTERNAL_SYM]) return;
  } catch {}
  if (globalThis[HOOK_SYMBOL]) return;
  const hookConfig =
    globalThis[HOOK_CONFIG_SYMBOL] && typeof globalThis[HOOK_CONFIG_SYMBOL] === 'object'
      ? globalThis[HOOK_CONFIG_SYMBOL]
      : {};
  const deepHooks = Boolean(hookConfig.deepHooks);

  const MAX_BUFFER = 8000;
  const MAX_STR = 1000;
  const MAX_FULL_UNPACK = 131072;
  const MAX_UNPACK_BUDGET = 2 * 1024 * 1024;
  const OVERLAY_KEYWORD_RE =
    /(?:^|[^a-z0-9])(ad|ads|adunit|adslot|advert|advertisement|banner|sponsor|modal|backdrop|popup|popunder|interstitial|paywall|consent|gdpr|dialog)(?:[^a-z0-9]|$)/i;
  const BAIT_ELEMENT_RE =
    /(?:^|[^a-z0-9])(adsbox|ad-banner|ad_banner|adbanner|pub_300x250|pub_728x90|textad|text-ad|text_ad|adsense|ad-unit|adunit|ad-slot|adslot|ad-container|sponsored|carbonads|adsbygoogle|doubleclick|bait)(?:[^a-z0-9]|$)/i;
  const CLASSIC_BAIT_ELEMENT_RE =
    /(?:^|[^a-z0-9])(adsbox|ad-banner|ad_banner|adbanner|pub_300x250|pub_728x90|textad|text-ad|text_ad|bait)(?:[^a-z0-9]|$)/i;
  const BAIT_HIDDEN_STYLE_RE =
    /display\s*:\s*none|visibility\s*:\s*hidden|width\s*:\s*1px|height\s*:\s*1px|left\s*:\s*-\d+|top\s*:\s*-\d+/i;
  const PIXEL_URL_RE = /(?:pixel|beacon|track|collect|impression|adview|sync|px\.gif|1x1)/i;
  const NON_BEACON_ASSET_RE = /\/(?:emoticons?|emotes?|badges?|avatars?|thumbnails?|previews?|storyboards?|sprites?)\//i;
  const UNPACK_SIGNAL_RE =
    /(?:https?:\/\/|function\s*\(|=>|\beval\b|\bwindow\b|\bdocument\b|adshield|prebid|taboola|doubleclick|criteo|pbjs|bidder|\{"[a-zA-Z0-9_-]+":)/i;
  const DOM_INJECT_TAG_RE = /<(?:script|iframe)\b/i;
  const TIMER_KEYWORD_RE = /(?:ad|block|detect|bait|overlay|modal|paywall|check)/i;
  const DECORATIVE_TAGS = new Set(['img', 'svg', 'path', 'use', 'g', 'span', 'yt-icon']);

  const buffer = [];
  const timerDedupe = new Map();
  const eventDedupe = new Map();
  let dropped = 0;
  let unpackedBytes = 0;

  function trunc(val, max = MAX_STR) {
    const s = typeof val === 'string' ? val : String(val ?? '');
    return s.length <= max ? s : s.slice(0, max - 1) + '…';
  }

  function takeUnpackFullText(str) {
    if (typeof str !== 'string' || str.length < 256 || unpackedBytes >= MAX_UNPACK_BUDGET) {
      return null;
    }
    const slice = str.slice(0, MAX_FULL_UNPACK);
    if (/[\x00-\x08\x0e-\x1f]{4,}/.test(slice.slice(0, 512))) {
      return null;
    }
    unpackedBytes += slice.length;
    return {
      text: slice,
      truncated: str.length > MAX_FULL_UNPACK,
    };
  }

  function allowDedupe(key, maxCount = 5) {
    const count = eventDedupe.get(key) || 0;
    if (count >= maxCount) return false;
    eventDedupe.set(key, count + 1);
    return true;
  }

  function isInternalCall(stack) {
    if (globalThis[INTERNAL_SCAN_SYM]) return true;
    for (let i = 0; i < stack.length; i += 1) {
      const line = stack[i];
      if (line.includes('__devtools_re_collector_internal__/') && !line.includes('main-hooks.js')) {
        return true;
      }
    }
    return false;
  }

  function previewValue(val, maxLen = 200) {
    if (val === undefined) return 'undefined';
    if (val === null) return 'null';
    if (typeof val === 'string') return trunc(val, maxLen);
    if (typeof val === 'number' || typeof val === 'boolean') return String(val);
    try {
      return trunc(JSON.stringify(val), maxLen);
    } catch {
      return trunc(Object.prototype.toString.call(val), maxLen);
    }
  }

  function pushEvent(kind, type, data) {
    if (buffer.length >= MAX_BUFFER) {
      buffer.shift();
      dropped += 1;
    }
    buffer.push({
      kind,
      type,
      timestamp: Date.now(),
      data,
    });
  }

  function captureCallerStack(skipLines = 2) {
    try {
      const stack = new Error().stack || '';
      const rawLines = stack.split('\n').slice(skipLines);
      const filtered = [];
      for (let i = 0; i < rawLines.length && filtered.length < 10; i += 1) {
        const trimmed = rawLines[i].trim();
        if (!trimmed || trimmed.includes('__devtools_re_collector_internal__/main-hooks.js')) continue;
        filtered.push(trunc(trimmed, 240));
      }
      return filtered;
    } catch {
      return [];
    }
  }

  Object.defineProperty(globalThis, HOOK_SYMBOL, {
    value: {
      drain() {
        const drained = buffer.splice(0, buffer.length);
        const droppedCount = dropped;
        dropped = 0;
        unpackedBytes = 0;
        return { events: drained, dropped: droppedCount };
      },
    },
    enumerable: false,
    configurable: true,
    writable: false,
  });

  // 1. MutationObserver for dynamically inserted scripts, iframes, and overlay-like elements
  try {
    const recordNode = (node) => {
      if (!node || node.nodeType !== 1 || node[INTERNAL_SYM]) return;
      const tag = (node.tagName || '').toLowerCase();
      const id = typeof node.id === 'string' ? node.id : '';
      const className = typeof node.className === 'string' ? node.className : (node.getAttribute?.('class') || '');
      const styleAttr = node.getAttribute?.('style') || '';

      const isInterestingTag = tag === 'script' || tag === 'iframe' || tag === 'ins';
      const hasFixedInline = /position\s*:\s*(fixed|sticky)/i.test(styleAttr);
      const isKeywordCandidate =
        !DECORATIVE_TAGS.has(tag) && (OVERLAY_KEYWORD_RE.test(id) || OVERLAY_KEYWORD_RE.test(className));
      const isOverlayLike = hasFixedInline || isKeywordCandidate;

      if (isInterestingTag || isOverlayLike) {
        const isScript = tag === 'script';
        const dataSdk = isScript ? (node.getAttribute?.('data-sdk') || '') : '';
        const hasNoWpRocket = isScript ? Boolean(node.hasAttribute?.('nowprocket')) : false;
        const onloadAttr = isScript ? (node.getAttribute?.('onload') || '') : '';
        const onerrorAttr = isScript ? (node.getAttribute?.('onerror') || '') : '';
        pushEvent('mutation', 'dom_insert', {
          tag,
          id: trunc(id, 120),
          className: trunc(className, 200),
          src: trunc(node.getAttribute?.('src') || '', 500),
          href: trunc(node.getAttribute?.('href') || '', 500),
          inlineLength: isScript ? (node.textContent || '').length : undefined,
          textPreview: isScript ? trunc((node.textContent || '').trim(), 240) : undefined,
          ...(dataSdk ? { dataSdk: trunc(dataSdk, 80) } : {}),
          ...(hasNoWpRocket ? { nowprocket: true } : {}),
          ...(onloadAttr ? { onloadLength: onloadAttr.length, onloadPreview: trunc(onloadAttr.trim(), 240) } : {}),
          ...(onerrorAttr ? { onerrorLength: onerrorAttr.length, onerrorPreview: trunc(onerrorAttr.trim(), 240) } : {}),
          ...(isScript ? { stack: captureCallerStack(3) } : {}),
          overlayLike: isOverlayLike,
        });

        if (isScript) {
          for (const [attrName, attrVal] of [['onload', onloadAttr], ['onerror', onerrorAttr]]) {
            if (!attrVal || attrVal.length < 256) continue;
            if (attrVal.length < 512 && !UNPACK_SIGNAL_RE.test(attrVal)) continue;
            const dedupeKey = `script_attr:${attrName}:${node.getAttribute?.('src') || ''}:${attrVal.length}:${attrVal.slice(0, 64)}`;
            if (!allowDedupe(dedupeKey, 5)) continue;
            const full = takeUnpackFullText(attrVal);
            pushEvent('hook', 'unpack_script_attr', {
              api: `script_${attrName}`,
              attr: attrName,
              src: trunc(node.getAttribute?.('src') || '', 300),
              dataSdk: trunc(dataSdk, 80),
              length: attrVal.length,
              preview: trunc(attrVal, MAX_STR),
              ...(full ? { fullText: full.text, fullTruncated: full.truncated } : {}),
              stack: captureCallerStack(3),
            });
          }
        }
      }

      if (
        (CLASSIC_BAIT_ELEMENT_RE.test(id) || CLASSIC_BAIT_ELEMENT_RE.test(className)) ||
        ((BAIT_ELEMENT_RE.test(id) || BAIT_ELEMENT_RE.test(className)) && BAIT_HIDDEN_STYLE_RE.test(styleAttr))
      ) {
        const baitKey = `dom_bait:${tag}:${id || className.slice(0, 60)}`;
        if (allowDedupe(baitKey, 5)) {
          pushEvent('hook', 'bait_probe', {
            api: 'dom_bait_insert',
            tag,
            id: trunc(id, 120),
            className: trunc(className, 200),
            inlineStyle: trunc(styleAttr, 200),
            stack: captureCallerStack(3),
          });
        }
      }
    };

    const inspectNode = (node) => {
      if (!node || node.nodeType !== 1 || node[INTERNAL_SYM]) return;
      recordNode(node);

      if (node.children && node.children.length > 0) {
        if (node.children.length <= 25) {
          for (let i = 0; i < node.children.length; i += 1) {
            inspectNode(node.children[i]);
          }
        } else {
          try {
            const nested = node.querySelectorAll('script, iframe, ins');
            const cap = Math.min(nested.length, 50);
            for (let i = 0; i < cap; i += 1) {
              recordNode(nested[i]);
            }
          } catch {}
        }
      }
    };

    const observer = new MutationObserver((mutations) => {
      for (let i = 0; i < mutations.length; i += 1) {
        const added = mutations[i].addedNodes;
        for (let j = 0; j < added.length; j += 1) {
          inspectNode(added[j]);
        }
      }
    });

    const target = document.documentElement || document;
    if (target) {
      observer.observe(target, { childList: true, subtree: true });
    }
  } catch {
    // Non-fatal if document unavailable
  }

  // 2. JSON.parse wrapper (> 2KB payloads)
  const origJsonParse = JSON.parse;
  JSON.parse = new Proxy(origJsonParse, {
    apply(target, thisArg, argArray) {
      const input = argArray[0];
      const result = Reflect.apply(target, thisArg, argArray);
      try {
        if (typeof input === 'string' && input.length > 2048) {
          let topLevelType = typeof result;
          let keys = [];
          if (result && typeof result === 'object') {
            topLevelType = Array.isArray(result) ? `array(${result.length})` : 'object';
            keys = Object.keys(result).slice(0, 50);
          }
          pushEvent('hook', 'json_parse', {
            size: input.length,
            topLevelType,
            keys,
            stack: captureCallerStack(2),
          });
        }
      } catch {}
      return result;
    },
  });

  // 3. eval wrapper (deep hooks only — preserves direct eval lexical scope by default)
  if (deepHooks) {
    const origEval = globalThis.eval;
    globalThis.eval = new Proxy(origEval, {
      apply(target, thisArg, argArray) {
        try {
          const code = argArray[0];
          if (typeof code === 'string') {
            pushEvent('hook', 'eval', {
              length: code.length,
              preview: trunc(code, MAX_STR),
              stack: captureCallerStack(2),
            });
          }
        } catch {}
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  // 4. Function constructor wrapper
  const OrigFunction = globalThis.Function;
  globalThis.Function = new Proxy(OrigFunction, {
    apply(target, thisArg, argArray) {
      try {
        const body = argArray.length > 0 ? String(argArray[argArray.length - 1] ?? '') : '';
        pushEvent('hook', 'function_ctor', {
          argCount: Math.max(0, argArray.length - 1),
          length: body.length,
          preview: trunc(body, MAX_STR),
          stack: captureCallerStack(2),
        });
      } catch {}
      return Reflect.apply(target, thisArg, argArray);
    },
    construct(target, argArray, newTarget) {
      try {
        const body = argArray.length > 0 ? String(argArray[argArray.length - 1] ?? '') : '';
        pushEvent('hook', 'function_ctor', {
          argCount: Math.max(0, argArray.length - 1),
          length: body.length,
          preview: trunc(body, MAX_STR),
          stack: captureCallerStack(2),
        });
      } catch {}
      return Reflect.construct(target, argArray, newTarget);
    },
  });

  // 5. fetch wrapper (deep hooks only — CDP Network.requestWillBeSent captures fetch natively)
  if (deepHooks && typeof globalThis.fetch === 'function') {
    const origFetch = globalThis.fetch;
    globalThis.fetch = new Proxy(origFetch, {
      apply(target, thisArg, argArray) {
        try {
          const input = argArray[0];
          const init = argArray[1];
          const url = typeof input === 'string' ? input : input?.url || '';
          const method = (init?.method || (typeof input === 'object' && input?.method) || 'GET').toUpperCase();
          pushEvent('hook', 'fetch', {
            url: trunc(url, MAX_STR),
            method,
            stack: captureCallerStack(2),
          });
        } catch {}
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  // 6. XMLHttpRequest.prototype.open wrapper (deep hooks only — CDP captures XHR natively)
  if (deepHooks && typeof globalThis.XMLHttpRequest === 'function' && globalThis.XMLHttpRequest.prototype?.open) {
    const origXhrOpen = globalThis.XMLHttpRequest.prototype.open;
    globalThis.XMLHttpRequest.prototype.open = new Proxy(origXhrOpen, {
      apply(target, thisArg, argArray) {
        try {
          const method = String(argArray[0] || 'GET').toUpperCase();
          const url = String(argArray[1] || '');
          const isAsync = argArray.length > 2 ? Boolean(argArray[2]) : true;
          pushEvent('hook', 'xhr_open', {
            method,
            url: trunc(url, MAX_STR),
            async: isAsync,
            stack: captureCallerStack(2),
          });
        } catch {}
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  // 7. window.open popunder/redirect trap wrapper
  if (typeof globalThis.open === 'function') {
    const origOpen = globalThis.open;
    globalThis.open = new Proxy(origOpen, {
      apply(target, thisArg, argArray) {
        try {
          pushEvent('hook', 'window_open', {
            url: trunc(argArray[0] ?? '', MAX_STR),
            target: trunc(argArray[1] ?? '', 120),
            features: trunc(argArray[2] ?? '', 240),
            stack: captureCallerStack(2),
          });
        } catch {}
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  // 8. setInterval & targeted setTimeout wrappers (deduplicated per delay + top stack frame)
  function allowTimerEvent(kind, delay, topFrame) {
    const key = `${kind}:${delay}:${topFrame}`;
    const count = timerDedupe.get(key) || 0;
    if (count >= 3) return false;
    timerDedupe.set(key, count + 1);
    return true;
  }

  if (typeof globalThis.setInterval === 'function') {
    const origSetInterval = globalThis.setInterval;
    globalThis.setInterval = new Proxy(origSetInterval, {
      apply(target, thisArg, argArray) {
        try {
          const fn = argArray[0];
          const delay = Number(argArray[1]) || 0;
          const stack = captureCallerStack(2);
          if (allowTimerEvent('interval', delay, stack[0] || '')) {
            const callbackType = typeof fn === 'function' ? 'function' : typeof fn;
            const callbackPreview = trunc(
              typeof fn === 'function' ? Function.prototype.toString.call(fn) : String(fn ?? ''),
              300,
            );
            pushEvent('hook', 'set_interval', {
              delay,
              callbackType,
              callbackPreview,
              stack,
            });
          }
        } catch {}
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  if (typeof globalThis.setTimeout === 'function') {
    const origSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = new Proxy(origSetTimeout, {
      apply(target, thisArg, argArray) {
        try {
          const fn = argArray[0];
          const delay = Number(argArray[1]) || 0;
          const isStringEval = typeof fn === 'string';
          const callbackPreview = trunc(
            typeof fn === 'function' ? Function.prototype.toString.call(fn) : String(fn ?? ''),
            300,
          );
          const stack = captureCallerStack(2);
          const matchesKeyword =
            delay >= 500 && (TIMER_KEYWORD_RE.test(callbackPreview) || TIMER_KEYWORD_RE.test(stack.join(' ')));
          if ((isStringEval || matchesKeyword) && allowTimerEvent('timeout', delay, stack[0] || '')) {
            pushEvent('hook', 'set_timeout', {
              delay,
              callbackType: typeof fn,
              callbackPreview,
              stack,
            });
          }
        } catch {}
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  // 9. WebAssembly.instantiate & instantiateStreaming wrappers
  if (globalThis.WebAssembly && typeof globalThis.WebAssembly.instantiate === 'function') {
    const origWasmInst = globalThis.WebAssembly.instantiate;
    globalThis.WebAssembly.instantiate = new Proxy(origWasmInst, {
      apply(target, thisArg, argArray) {
        try {
          const bufOrMod = argArray[0];
          const importObj = argArray[1];
          const byteLength =
            bufOrMod && typeof bufOrMod.byteLength === 'number' ? bufOrMod.byteLength : null;
          pushEvent('hook', 'wasm_instantiate', {
            api: 'instantiate',
            byteLength,
            importModules:
              importObj && typeof importObj === 'object' ? Object.keys(importObj).slice(0, 30) : [],
            stack: captureCallerStack(2),
          });
        } catch {}
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  if (globalThis.WebAssembly && typeof globalThis.WebAssembly.instantiateStreaming === 'function') {
    const origWasmStream = globalThis.WebAssembly.instantiateStreaming;
    globalThis.WebAssembly.instantiateStreaming = new Proxy(origWasmStream, {
      apply(target, thisArg, argArray) {
        try {
          const importObj = argArray[1];
          pushEvent('hook', 'wasm_instantiate', {
            api: 'instantiateStreaming',
            byteLength: null,
            importModules:
              importObj && typeof importObj === 'object' ? Object.keys(importObj).slice(0, 30) : [],
            stack: captureCallerStack(2),
          });
        } catch {}
        return Reflect.apply(target, thisArg, argArray);
      },
    });
  }

  function wrapMethodHook(proto, prop, hookType, apiLabel, maxCount, buildDataFn) {
    try {
      if (!proto || typeof proto[prop] !== 'function') return;
      const orig = proto[prop];
      proto[prop] = new Proxy(orig, {
        apply(target, thisArg, argArray) {
          try {
            const stack = captureCallerStack(2);
            if (!isInternalCall(stack)) {
              const info = buildDataFn ? buildDataFn(thisArg, argArray, stack) : {};
              if (info !== false) {
                const dedupeTag = info?.dedupeKey || stack[0] || '';
                if (allowDedupe(`${hookType}:${apiLabel}:${dedupeTag}`, maxCount)) {
                  const data = { api: apiLabel, stack };
                  if (info && typeof info === 'object') {
                    for (const [k, v] of Object.entries(info)) {
                      if (k !== 'dedupeKey') data[k] = v;
                    }
                  }
                  pushEvent('hook', hookType, data);
                }
              }
            }
          } catch {}
          return Reflect.apply(target, thisArg, argArray);
        },
      });
    } catch {}
  }

  // 10. Fingerprinting & Privacy Sandbox hooks
  wrapMethodHook(globalThis.HTMLCanvasElement?.prototype, 'toDataURL', 'fp_canvas', 'canvas.toDataURL', 5);
  wrapMethodHook(globalThis.HTMLCanvasElement?.prototype, 'toBlob', 'fp_canvas', 'canvas.toBlob', 5);
  wrapMethodHook(globalThis.CanvasRenderingContext2D?.prototype, 'getImageData', 'fp_canvas', 'ctx2d.getImageData', 3);

  const WEBGL_FP_PARAMS = {
    37445: 'UNMASKED_VENDOR_WEBGL',
    37446: 'UNMASKED_RENDERER_WEBGL',
    7936: 'VENDOR',
    7937: 'RENDERER',
    7938: 'VERSION',
    35724: 'SHADING_LANGUAGE_VERSION',
  };
  for (const [glProto, glName] of [
    [globalThis.WebGLRenderingContext?.prototype, 'webgl'],
    [globalThis.WebGL2RenderingContext?.prototype, 'webgl2'],
  ]) {
    wrapMethodHook(glProto, 'getParameter', 'fp_webgl', `${glName}.getParameter`, 5, (_, args, stack) => {
      const pname = Number(args[0]);
      const paramName = WEBGL_FP_PARAMS[pname];
      if (!paramName) return false;
      return {
        paramName,
        detail: paramName,
        dedupeKey: `${pname}:${stack[0] || ''}`,
      };
    });
    wrapMethodHook(glProto, 'getSupportedExtensions', 'fp_webgl', `${glName}.getSupportedExtensions`, 3);
    wrapMethodHook(glProto, 'readPixels', 'fp_webgl', `${glName}.readPixels`, 3);
  }

  wrapMethodHook(globalThis.OfflineAudioContext?.prototype, 'startRendering', 'fp_audio', 'OfflineAudioContext.startRendering', 3);
  wrapMethodHook(globalThis.AnalyserNode?.prototype, 'getFloatFrequencyData', 'fp_audio', 'AnalyserNode.getFloatFrequencyData', 3);

  if (typeof globalThis.RTCPeerConnection === 'function') {
    try {
      const OrigRTC = globalThis.RTCPeerConnection;
      globalThis.RTCPeerConnection = new Proxy(OrigRTC, {
        construct(target, argArray, newTarget) {
          try {
            const stack = captureCallerStack(2);
            if (!isInternalCall(stack) && allowDedupe(`fp_webrtc:${stack[0] || ''}`, 5)) {
              const cfg = argArray[0];
              const iceUrls = [];
              if (cfg && Array.isArray(cfg.iceServers)) {
                for (let i = 0; i < cfg.iceServers.length && iceUrls.length < 10; i += 1) {
                  const urls = cfg.iceServers[i]?.urls;
                  if (Array.isArray(urls)) {
                    for (let j = 0; j < urls.length && iceUrls.length < 10; j += 1) iceUrls.push(trunc(urls[j], 160));
                  } else if (typeof urls === 'string') {
                    iceUrls.push(trunc(urls, 160));
                  }
                }
              }
              pushEvent('hook', 'fp_webrtc', {
                api: 'RTCPeerConnection',
                detail: iceUrls.join(', '),
                iceServers: iceUrls,
                stack,
              });
            }
          } catch {}
          return Reflect.construct(target, argArray, newTarget);
        },
      });
    } catch {}
  }

  wrapMethodHook(globalThis.Navigator?.prototype, 'getBattery', 'fp_hardware', 'navigator.getBattery', 5);
  wrapMethodHook(globalThis.MediaDevices?.prototype, 'enumerateDevices', 'fp_hardware', 'mediaDevices.enumerateDevices', 5);
  wrapMethodHook(
    globalThis.NavigatorUAData?.prototype,
    'getHighEntropyValues',
    'fp_hardware',
    'userAgentData.getHighEntropyValues',
    5,
    (_, args, stack) => ({
      detail: Array.isArray(args[0]) ? trunc(args[0].join(','), 200) : '',
      dedupeKey: stack[0] || '',
    }),
  );
  wrapMethodHook(globalThis.FontFaceSet?.prototype, 'check', 'fp_fonts', 'fonts.check', 5, (_, args, stack) => ({
    detail: trunc(args[0] ?? '', 120),
    dedupeKey: `${args[0] || ''}:${stack[0] || ''}`,
  }));

  wrapMethodHook(globalThis.Document?.prototype, 'browsingTopics', 'ps_topics', 'document.browsingTopics', 5);
  wrapMethodHook(globalThis.Navigator?.prototype, 'runAdAuction', 'ps_fledge', 'navigator.runAdAuction', 5);
  wrapMethodHook(globalThis.Navigator?.prototype, 'joinAdInterestGroup', 'ps_fledge', 'navigator.joinAdInterestGroup', 5, (_, args, stack) => ({
    detail: trunc(args[0]?.owner || args[0]?.name || '', 160),
    dedupeKey: `${args[0]?.owner || ''}:${stack[0] || ''}`,
  }));

  // 11. Cookie, Storage, Beacon & Cross-Context Attribution hooks
  try {
    const cookieDesc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
    if (cookieDesc && typeof cookieDesc.set === 'function' && cookieDesc.configurable) {
      Object.defineProperty(Document.prototype, 'cookie', {
        configurable: true,
        enumerable: cookieDesc.enumerable,
        get() {
          return cookieDesc.get.call(this);
        },
        set(val) {
          try {
            const stack = captureCallerStack(2);
            if (!isInternalCall(stack)) {
              const raw = String(val ?? '');
              const parts = raw.split(';');
              const first = parts[0] || '';
              const eqIdx = first.indexOf('=');
              const name = (eqIdx === -1 ? first : first.slice(0, eqIdx)).trim();
              const valueRaw = eqIdx === -1 ? '' : first.slice(eqIdx + 1).trim();
              let sameSite = '';
              for (let i = 1; i < parts.length; i += 1) {
                const p = parts[i].trim().toLowerCase();
                if (p.startsWith('samesite=')) sameSite = p.slice(9);
              }
              if (name && allowDedupe(`cookie_write:${name}:${stack[0] || ''}`, 5)) {
                pushEvent('hook', 'cookie_write', {
                  name: trunc(name, 120),
                  valuePreview: trunc(valueRaw, 120),
                  sameSite,
                  stack,
                });
              }
            }
          } catch {}
          return cookieDesc.set.call(this, val);
        },
      });
    }
  } catch {}

  if (globalThis.Storage?.prototype?.setItem) {
    try {
      const origSetItem = globalThis.Storage.prototype.setItem;
      globalThis.Storage.prototype.setItem = new Proxy(origSetItem, {
        apply(target, thisArg, argArray) {
          try {
            const stack = captureCallerStack(2);
            if (!isInternalCall(stack)) {
              let area = 'storage';
              try {
                if (thisArg === globalThis.localStorage) area = 'localStorage';
                else if (thisArg === globalThis.sessionStorage) area = 'sessionStorage';
              } catch {}
              const key = String(argArray[0] ?? '');
              const val = String(argArray[1] ?? '');
              if (allowDedupe(`storage_write:${area}:${key}:${stack[0] || ''}`, 5)) {
                pushEvent('hook', 'storage_write', {
                  area,
                  key: trunc(key, 160),
                  valueLength: val.length,
                  valuePreview: trunc(val, 160),
                  stack,
                });
              }
            }
          } catch {}
          return Reflect.apply(target, thisArg, argArray);
        },
      });
    } catch {}
  }

  if (globalThis.Navigator?.prototype?.sendBeacon) {
    try {
      const origSendBeacon = globalThis.Navigator.prototype.sendBeacon;
      globalThis.Navigator.prototype.sendBeacon = new Proxy(origSendBeacon, {
        apply(target, thisArg, argArray) {
          try {
            const stack = captureCallerStack(2);
            if (!isInternalCall(stack)) {
              const url = String(argArray[0] ?? '');
              const data = argArray[1];
              const urlPrefix = url.split('?')[0].slice(0, 120);
              if (allowDedupe(`send_beacon:${urlPrefix}:${stack[0] || ''}`, 10)) {
                let dataType = data === undefined || data === null ? 'empty' : typeof data;
                let dataSize = null;
                let dataPreview = '';
                if (typeof data === 'string') {
                  dataSize = data.length;
                  dataPreview = trunc(data, 240);
                } else if (data && typeof data === 'object') {
                  dataType = data.constructor?.name || 'object';
                  if (typeof data.size === 'number') dataSize = data.size;
                  else if (typeof data.byteLength === 'number') dataSize = data.byteLength;
                  if (typeof globalThis.URLSearchParams === 'function' && data instanceof globalThis.URLSearchParams) {
                    dataPreview = trunc(data.toString(), 240);
                  } else if (typeof globalThis.FormData === 'function' && data instanceof globalThis.FormData) {
                    const keys = [];
                    data.forEach((_, k) => { if (keys.length < 20) keys.push(k); });
                    dataPreview = trunc(`FormData keys: ${keys.join(', ')}`, 240);
                  }
                }
                pushEvent('hook', 'send_beacon', {
                  url: trunc(url, MAX_STR),
                  dataType,
                  dataSize,
                  dataPreview,
                  stack,
                });
              }
            }
          } catch {}
          return Reflect.apply(target, thisArg, argArray);
        },
      });
    } catch {}
  }

  try {
    const imgSrcDesc = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, 'src');
    if (imgSrcDesc && typeof imgSrcDesc.set === 'function' && imgSrcDesc.configurable) {
      Object.defineProperty(HTMLImageElement.prototype, 'src', {
        configurable: true,
        enumerable: imgSrcDesc.enumerable,
        get() {
          return imgSrcDesc.get.call(this);
        },
        set(val) {
          try {
            const url = String(val ?? '');
            if (/^https?:\/\//i.test(url) && (PIXEL_URL_RE.test(url) || (!this.isConnected && !NON_BEACON_ASSET_RE.test(url)))) {
              const stack = captureCallerStack(2);
              if (!isInternalCall(stack)) {
                const sig = url.split('?')[0].slice(0, 140);
                if (allowDedupe(`pixel_beacon:${sig}:${stack[0] || ''}`, 5)) {
                  pushEvent('hook', 'pixel_beacon', {
                    url: trunc(url, MAX_STR),
                    connected: Boolean(this.isConnected),
                    dataPreview: `${this.width || 0}x${this.height || 0}`,
                    stack,
                  });
                }
              }
            }
          } catch {}
          return imgSrcDesc.set.call(this, val);
        },
      });
    }
  } catch {}

  // Observe postMessage passively via a capture-phase listener so globalThis.postMessage
  // stays native and MessageEvent.source is never altered for same-origin iframes/popups.
  if (typeof globalThis.addEventListener === 'function') {
    try {
      globalThis.addEventListener(
        'message',
        (ev) => {
          try {
            const origin = trunc(ev?.origin || '*', 160);
            const dataPreview = previewValue(ev?.data, 200);
            if (allowDedupe(`post_message:${origin}:${dataPreview.slice(0, 40)}`, 10)) {
              pushEvent('hook', 'post_message', {
                targetOrigin: origin,
                origin,
                direction: 'incoming',
                dataPreview,
                stack: [],
              });
            }
          } catch {}
        },
        true,
      );
    } catch {}
  }

  if (globalThis.BroadcastChannel?.prototype?.postMessage) {
    wrapMethodHook(
      globalThis.BroadcastChannel.prototype,
      'postMessage',
      'broadcast_channel',
      'BroadcastChannel.postMessage',
      5,
      (self, args, stack) => {
        const channel = trunc(self?.name || '', 120);
        return {
          channel,
          dataPreview: previewValue(args[0], 200),
          dedupeKey: `${channel}:${stack[0] || ''}`,
        };
      },
    );
  }

  // 12. Anti-adblock bait element getComputedStyle probing hook
  if (typeof globalThis.getComputedStyle === 'function') {
    try {
      const origGetComputedStyle = globalThis.getComputedStyle;
      globalThis.getComputedStyle = new Proxy(origGetComputedStyle, {
        apply(target, thisArg, argArray) {
          try {
            const el = argArray[0];
            if (!globalThis[INTERNAL_SCAN_SYM] && el && el.nodeType === 1 && !el[INTERNAL_SYM]) {
              const id = typeof el.id === 'string' ? el.id : '';
              const className = typeof el.className === 'string' ? el.className : (el.getAttribute?.('class') || '');
              if (BAIT_ELEMENT_RE.test(id) || BAIT_ELEMENT_RE.test(className)) {
                const stack = captureCallerStack(2);
                if (!isInternalCall(stack) && allowDedupe(`bait_cs:${id || className.slice(0, 60)}:${stack[0] || ''}`, 5)) {
                  pushEvent('hook', 'bait_probe', {
                    api: 'getComputedStyle',
                    tag: (el.tagName || '').toLowerCase(),
                    id: trunc(id, 120),
                    className: trunc(className, 200),
                    stack,
                  });
                }
              }
            }
          } catch {}
          return Reflect.apply(target, thisArg, argArray);
        },
      });
    } catch {}
  }

  // 13. Runtime unpacking, Blob URL, Worker & HTML-injection hooks
  if (typeof globalThis.atob === 'function') {
    try {
      const origAtob = globalThis.atob;
      globalThis.atob = new Proxy(origAtob, {
        apply(target, thisArg, argArray) {
          const decoded = Reflect.apply(target, thisArg, argArray);
          try {
            if (typeof decoded === 'string' && decoded.length >= 64 && UNPACK_SIGNAL_RE.test(decoded)) {
              const stack = captureCallerStack(2);
              if (!isInternalCall(stack) && allowDedupe(`unpack_atob:${decoded.slice(0, 60)}:${stack[0] || ''}`, 5)) {
                const full = takeUnpackFullText(decoded);
                pushEvent('hook', 'unpack_atob', {
                  api: 'atob',
                  length: decoded.length,
                  preview: trunc(decoded, 1500),
                  ...(full ? { fullText: full.text, fullTruncated: full.truncated } : {}),
                  stack,
                });
              }
            }
          } catch {}
          return decoded;
        },
      });
    } catch {}
  }

  if (globalThis.TextDecoder?.prototype?.decode) {
    try {
      const origTdDecode = globalThis.TextDecoder.prototype.decode;
      globalThis.TextDecoder.prototype.decode = new Proxy(origTdDecode, {
        apply(target, thisArg, argArray) {
          const decoded = Reflect.apply(target, thisArg, argArray);
          try {
            if (typeof decoded === 'string' && decoded.length >= 256 && UNPACK_SIGNAL_RE.test(decoded)) {
              const stack = captureCallerStack(2);
              if (!isInternalCall(stack) && allowDedupe(`unpack_td:${decoded.slice(0, 60)}:${stack[0] || ''}`, 5)) {
                const full = takeUnpackFullText(decoded);
                pushEvent('hook', 'unpack_text_decoder', {
                  api: 'TextDecoder.decode',
                  length: decoded.length,
                  preview: trunc(decoded, 1500),
                  ...(full ? { fullText: full.text, fullTruncated: full.truncated } : {}),
                  stack,
                });
              }
            }
          } catch {}
          return decoded;
        },
      });
    } catch {}
  }

  if (globalThis.URL && typeof globalThis.URL.createObjectURL === 'function') {
    try {
      const origCreateObjectURL = globalThis.URL.createObjectURL;
      globalThis.URL.createObjectURL = new Proxy(origCreateObjectURL, {
        apply(target, thisArg, argArray) {
          const blobUrl = Reflect.apply(target, thisArg, argArray);
          try {
            const obj = argArray[0];
            if (
              typeof globalThis.Blob === 'function' &&
              obj instanceof globalThis.Blob &&
              obj.size > 0 &&
              obj.size <= 512 * 1024 &&
              (!obj.type || /(?:javascript|ecmascript|html|json|text)/i.test(obj.type)) &&
              typeof obj.text === 'function'
            ) {
              const stack = captureCallerStack(2);
              if (!isInternalCall(stack) && allowDedupe(`unpack_blob:${obj.size}:${stack[0] || ''}`, 10)) {
                const mimeType = trunc(obj.type || '', 100);
                const size = obj.size;
                const urlStr = trunc(blobUrl, 200);
                obj.text()
                  .then((txt) => {
                    const full = takeUnpackFullText(txt);
                    pushEvent('hook', 'unpack_blob_url', {
                      api: 'URL.createObjectURL',
                      blobUrl: urlStr,
                      mimeType,
                      size,
                      length: txt.length,
                      preview: trunc(txt, 2000),
                      ...(full ? { fullText: full.text, fullTruncated: full.truncated } : {}),
                      stack,
                    });
                  })
                  .catch(() => {});
              }
            }
          } catch {}
          return blobUrl;
        },
      });
    } catch {}
  }

  for (const [ctorName, ctor] of [
    ['Worker', globalThis.Worker],
    ['SharedWorker', globalThis.SharedWorker],
  ]) {
    if (typeof ctor === 'function') {
      try {
        globalThis[ctorName] = new Proxy(ctor, {
          construct(target, argArray, newTarget) {
            try {
              const stack = captureCallerStack(2);
              const url = String(argArray[0] ?? '');
              if (!isInternalCall(stack) && allowDedupe(`worker:${url.slice(0, 120)}:${stack[0] || ''}`, 5)) {
                pushEvent('hook', 'worker_spawn', {
                  api: ctorName,
                  url: trunc(url, 500),
                  workerType: argArray[1]?.type || 'classic',
                  stack,
                });
              }
            } catch {}
            return Reflect.construct(target, argArray, newTarget);
          },
        });
      } catch {}
    }
  }

  for (const writeMethod of ['write', 'writeln']) {
    if (globalThis.Document?.prototype?.[writeMethod]) {
      try {
        const origWrite = globalThis.Document.prototype[writeMethod];
        globalThis.Document.prototype[writeMethod] = new Proxy(origWrite, {
          apply(target, thisArg, argArray) {
            try {
              const html = argArray.map((a) => String(a ?? '')).join('');
              if (DOM_INJECT_TAG_RE.test(html)) {
                const stack = captureCallerStack(2);
                if (!isInternalCall(stack) && allowDedupe(`dom_inject:${html.slice(0, 60)}:${stack[0] || ''}`, 5)) {
                  const full = takeUnpackFullText(html);
                  pushEvent('hook', 'unpack_dom_inject', {
                    api: `document.${writeMethod}`,
                    length: html.length,
                    preview: trunc(html, 1200),
                    ...(full ? { fullText: full.text, fullTruncated: full.truncated } : {}),
                    stack,
                  });
                }
              }
            } catch {}
            return Reflect.apply(target, thisArg, argArray);
          },
        });
      } catch {}
    }
  }

  if (globalThis.Element?.prototype?.insertAdjacentHTML) {
    try {
      const origInsertAdjacentHTML = globalThis.Element.prototype.insertAdjacentHTML;
      globalThis.Element.prototype.insertAdjacentHTML = new Proxy(origInsertAdjacentHTML, {
        apply(target, thisArg, argArray) {
          try {
            const html = String(argArray[1] ?? '');
            if (DOM_INJECT_TAG_RE.test(html)) {
              const stack = captureCallerStack(2);
              if (!isInternalCall(stack) && allowDedupe(`dom_inject:${html.slice(0, 60)}:${stack[0] || ''}`, 5)) {
                const full = takeUnpackFullText(html);
                pushEvent('hook', 'unpack_dom_inject', {
                  api: 'insertAdjacentHTML',
                  length: html.length,
                  preview: trunc(html, 1200),
                  ...(full ? { fullText: full.text, fullTruncated: full.truncated } : {}),
                  stack,
                });
              }
            }
          } catch {}
          return Reflect.apply(target, thisArg, argArray);
        },
      });
    } catch {}
  }
})();
