(() => {
  const HOOK_SYMBOL = Symbol.for('__devtools_re_collector_hooks_v1__');
  const INTERNAL_SYM = Symbol.for('__devtools_re_collector_internal__');
  try {
    if (globalThis.frameElement && globalThis.frameElement[INTERNAL_SYM]) return;
  } catch {}
  if (globalThis[HOOK_SYMBOL]) return;

  const MAX_BUFFER = 4000;
  const MAX_STR = 1000;
  const OVERLAY_KEYWORD_RE =
    /(?:^|[^a-z0-9])(ad|ads|adunit|adslot|advert|advertisement|banner|sponsor|modal|backdrop|popup|popunder|interstitial|paywall|consent|gdpr|dialog)(?:[^a-z0-9]|$)/i;
  const TIMER_KEYWORD_RE = /(?:ad|block|detect|bait|overlay|modal|paywall|check)/i;
  const DECORATIVE_TAGS = new Set(['img', 'svg', 'path', 'use', 'g', 'span', 'yt-icon']);

  const buffer = [];
  const timerDedupe = new Map();
  let dropped = 0;

  function trunc(val, max = MAX_STR) {
    const s = typeof val === 'string' ? val : String(val ?? '');
    return s.length <= max ? s : s.slice(0, max - 1) + '…';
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
      const lines = stack.split('\n').slice(skipLines, skipLines + 10);
      return lines.map((l) => trunc(l.trim(), 240));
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
        pushEvent('mutation', 'dom_insert', {
          tag,
          id: trunc(id, 120),
          className: trunc(className, 200),
          src: trunc(node.getAttribute?.('src') || '', 500),
          href: trunc(node.getAttribute?.('href') || '', 500),
          inlineLength: tag === 'script' ? (node.textContent || '').length : undefined,
          textPreview: tag === 'script' ? trunc((node.textContent || '').trim(), 240) : undefined,
          overlayLike: isOverlayLike,
        });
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

  // 3. eval wrapper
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

  // 5. fetch wrapper
  if (typeof globalThis.fetch === 'function') {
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

  // 6. XMLHttpRequest.prototype.open wrapper
  if (typeof globalThis.XMLHttpRequest === 'function' && globalThis.XMLHttpRequest.prototype?.open) {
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
})();
