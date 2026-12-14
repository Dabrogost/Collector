(() => {
  const HOOK_SYMBOL = Symbol.for('__devtools_re_collector_hooks_v1__');
  if (globalThis[HOOK_SYMBOL]) return;

  const MAX_BUFFER = 2000;
  const MAX_STR = 1000;
  const OVERLAY_KEYWORD_RE = /(?:ad|ads|adunit|adslot|overlay|modal|backdrop|popup|interstitial|paywall)/i;

  const buffer = [];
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
    const inspectNode = (node) => {
      if (!node || node.nodeType !== 1) return;
      const tag = (node.tagName || '').toLowerCase();
      const id = typeof node.id === 'string' ? node.id : '';
      const className = typeof node.className === 'string' ? node.className : '';
      const styleAttr = node.getAttribute?.('style') || '';

      const isInterestingTag = tag === 'script' || tag === 'iframe' || tag === 'ins';
      const isOverlayLike =
        OVERLAY_KEYWORD_RE.test(id) ||
        OVERLAY_KEYWORD_RE.test(className) ||
        /position\s*:\s*(fixed|sticky)/i.test(styleAttr);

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

      if (node.children && node.children.length > 0 && node.children.length <= 25) {
        for (let i = 0; i < node.children.length; i += 1) {
          inspectNode(node.children[i]);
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
      if (typeof input === 'string' && input.length > 2048) {
        const result = Reflect.apply(target, thisArg, argArray);
        let topLevelType = typeof result;
        let keys = [];
        if (result && typeof result === 'object') {
          topLevelType = Array.isArray(result) ? `array(${result.length})` : 'object';
          try {
            keys = Object.keys(result).slice(0, 50);
          } catch {}
        }
        pushEvent('hook', 'json_parse', {
          size: input.length,
          topLevelType,
          keys,
          stack: captureCallerStack(2),
        });
        return result;
      }
      return Reflect.apply(target, thisArg, argArray);
    },
  });

  // 3. eval wrapper
  const origEval = globalThis.eval;
  globalThis.eval = new Proxy(origEval, {
    apply(target, thisArg, argArray) {
      const code = argArray[0];
      if (typeof code === 'string') {
        pushEvent('hook', 'eval', {
          length: code.length,
          preview: trunc(code, MAX_STR),
          stack: captureCallerStack(2),
        });
      }
      return Reflect.apply(target, thisArg, argArray);
    },
  });

  // 4. Function constructor wrapper
  const OrigFunction = globalThis.Function;
  globalThis.Function = new Proxy(OrigFunction, {
    apply(target, thisArg, argArray) {
      const body = argArray.length > 0 ? String(argArray[argArray.length - 1] ?? '') : '';
      pushEvent('hook', 'function_ctor', {
        argCount: Math.max(0, argArray.length - 1),
        length: body.length,
        preview: trunc(body, MAX_STR),
        stack: captureCallerStack(2),
      });
      return Reflect.apply(target, thisArg, argArray);
    },
    construct(target, argArray, newTarget) {
      const body = argArray.length > 0 ? String(argArray[argArray.length - 1] ?? '') : '';
      pushEvent('hook', 'function_ctor', {
        argCount: Math.max(0, argArray.length - 1),
        length: body.length,
        preview: trunc(body, MAX_STR),
        stack: captureCallerStack(2),
      });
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
})();
