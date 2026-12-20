import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import vm from 'node:vm';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');

describe('injected page expressions & main-hooks.js', () => {
  it('validates JavaScript syntax of all injected CDP expressions in dom-extractor.js', async () => {
    const src = await fs.readFile(resolve(rootDir, 'src/background/dom-extractor.js'), 'utf8');
    const exprNames = [
      'RENDERED_HTML_EXPRESSION',
      'OVERLAY_SCAN_EXPRESSION',
      'GLOBALS_DIFF_EXPRESSION',
      'STORAGE_DUMP_EXPRESSION',
      'DRAIN_HOOKS_EXPRESSION',
      'ADTECH_DUMP_EXPRESSION',
    ];

    for (const name of exprNames) {
      const match = src.match(new RegExp(`const ${name} = (\`[\\s\\S]*?\`);`));
      assert.ok(match, `Expected expression ${name} in dom-extractor.js`);
      const evaluatedExpr = new Function('INTERNAL_SOURCE_PREFIX', `return ${match[1]};`)(
        '__devtools_re_collector_internal__/',
      );
      assert.doesNotThrow(
        () => new Function(`return (${evaluatedExpr}\n)`),
        `${name} must compile cleanly when evaluated in page context`,
      );
    }
  });

  it('captures real caller frames and unpacking hooks in main-hooks.js without dropping calls under main-hooks.js sourceURL', async () => {
    const hookSrc = await fs.readFile(resolve(rootDir, 'src/hooks/main-hooks.js'), 'utf8');
    assert.doesNotThrow(() => new vm.Script(hookSrc));

    function FakeCanvas() {}
    FakeCanvas.prototype.toDataURL = function toDataURL() {
      return 'data:image/png;base64,AAA';
    };
    function FakeStorage() {}
    FakeStorage.prototype.setItem = function setItem() {};
    function FakeBlob(content, type = 'application/javascript') {
      this._content = content;
      this.type = type;
      this.size = content.length;
    }
    FakeBlob.prototype.text = async function text() {
      return this._content;
    };
    function FakeWorker(url) {
      this.url = url;
    }
    function FakeElement() {}
    FakeElement.prototype.insertAdjacentHTML = function insertAdjacentHTML() {};

    const ls = new FakeStorage();
    const FakeError = class extends Error {
      constructor(...args) {
        super(...args);
        this.stack =
          'Error\n' +
          '    at captureCallerStack (__devtools_re_collector_internal__/main-hooks.js:72:21)\n' +
          '    at Object.apply (__devtools_re_collector_internal__/main-hooks.js:410:25)\n' +
          '    at collectFp (https://tracker.example/fp.js:42:10)\n' +
          '    at init (https://site.example/app.js:9:1)';
      }
    };

    const sandbox = {
      Symbol,
      Map,
      Set,
      Object,
      Array,
      String,
      Number,
      Boolean,
      Proxy,
      Reflect,
      Error: FakeError,
      JSON,
      HTMLCanvasElement: FakeCanvas,
      Storage: FakeStorage,
      localStorage: ls,
      sessionStorage: new FakeStorage(),
      Blob: FakeBlob,
      URL: {
        createObjectURL() {
          return 'blob:https://site.example/9999-1111';
        },
      },
      Worker: FakeWorker,
      Element: FakeElement,
      atob(b64) {
        return Buffer.from(b64, 'base64').toString('utf8');
      },
    };
    sandbox.globalThis = sandbox;

    vm.runInNewContext(`${hookSrc}\n//# sourceURL=__devtools_re_collector_internal__/main-hooks.js`, sandbox);

    const canvas = new FakeCanvas();
    canvas.toDataURL();
    ls.setItem('_uid', 'token_1234567890');

    // Runtime unpacking hooks: atob, Blob URL, Worker, insertAdjacentHTML
    const secretPayload =
      'window.__cfg={endpoint:"https://7.athwartwhoafat.com/player/site.example/"};' +
      '/*pad*/'.repeat(45);
    sandbox.atob(Buffer.from(secretPayload, 'utf8').toString('base64'));
    sandbox.URL.createObjectURL(new FakeBlob('self.onmessage = () => "worker payload";'));
    new sandbox.Worker('blob:https://site.example/9999-1111');
    new FakeElement().insertAdjacentHTML('beforeend', '<script src="https://evil.net/ad.js"></script>');

    // Simulate internal DOM scanner guard: must be ignored
    const scanSym = Symbol.for('__devtools_re_collector_internal_scan__');
    sandbox[scanSym] = true;
    canvas.toDataURL();
    sandbox[scanSym] = false;

    await new Promise((r) => setTimeout(r, 15));

    const drained = sandbox[Symbol.for('__devtools_re_collector_hooks_v1__')].drain();
    const types = drained.events.map((e) => e.type);
    assert.equal(drained.events.length, 6);
    assert.ok(types.includes('fp_canvas'));
    assert.ok(types.includes('storage_write'));
    assert.ok(types.includes('unpack_atob'));
    assert.ok(types.includes('worker_spawn'));
    assert.ok(types.includes('unpack_dom_inject'));
    assert.ok(types.includes('unpack_blob_url'));
    const atobEv = drained.events.find((e) => e.type === 'unpack_atob');
    assert.equal(atobEv.data.fullText, secretPayload);
    assert.equal(atobEv.data.fullTruncated, false);
    assert.match(drained.events[0].data.stack[0], /https:\/\/tracker\.example\/fp\.js:42:10/);
    assert.equal(drained.events[1].data.area, 'localStorage');
    assert.equal(drained.events[1].data.key, '_uid');
  });

  it('ignores disconnected emote/thumbnail image preloads while keeping real tracking pixels in pixel_beacon', async () => {
    const hookSrc = await fs.readFile(resolve(rootDir, 'src/hooks/main-hooks.js'), 'utf8');
    function FakeImg() {
      this.isConnected = false;
      this.width = 0;
      this.height = 0;
    }
    let innerSrc = '';
    Object.defineProperty(FakeImg.prototype, 'src', {
      configurable: true,
      enumerable: true,
      get() {
        return innerSrc;
      },
      set(v) {
        innerSrc = v;
      },
    });
    const FakeError = class extends Error {
      constructor(...args) {
        super(...args);
        this.stack =
          'Error\n' +
          '    at captureCallerStack (__devtools_re_collector_internal__/main-hooks.js:72:21)\n' +
          '    at Object.set (__devtools_re_collector_internal__/main-hooks.js:689:10)\n' +
          '    at renderEmote (https://assets.example/chat.js:12:4)';
      }
    };
    const sandbox = {
      Symbol,
      Map,
      Set,
      Object,
      Array,
      String,
      Number,
      Boolean,
      Proxy,
      Reflect,
      Error: FakeError,
      JSON,
      HTMLImageElement: FakeImg,
    };
    sandbox.globalThis = sandbox;
    vm.runInNewContext(`${hookSrc}\n//# sourceURL=__devtools_re_collector_internal__/main-hooks.js`, sandbox);

    const img1 = new FakeImg();
    img1.src = 'https://static-cdn.jtvnw.net/emoticons/v2/emotesv2_abc/default/dark/1.0';
    const img2 = new FakeImg();
    img2.src = 'https://tracker.example/cgi-bin/pixel?id=1';

    await new Promise((r) => setTimeout(r, 10));
    const drained = sandbox[Symbol.for('__devtools_re_collector_hooks_v1__')].drain();
    const pixels = drained.events.filter((e) => e.type === 'pixel_beacon');
    assert.equal(pixels.length, 1);
    assert.match(pixels[0].data.url, /tracker\.example\/cgi-bin\/pixel/);
  });

  it('leaves globalThis.postMessage native and observes messages via capture-phase listener', async () => {
    const hookSrc = await fs.readFile(resolve(rootDir, 'src/hooks/main-hooks.js'), 'utf8');
    const origPostMessage = function postMessage() {};
    const listeners = [];
    const sandbox = {
      Symbol,
      Map,
      Set,
      Object,
      Array,
      String,
      Number,
      Boolean,
      Proxy,
      Reflect,
      Error,
      JSON,
      postMessage: origPostMessage,
      addEventListener(type, fn, capture) {
        listeners.push({ type, fn, capture });
      },
    };
    sandbox.globalThis = sandbox;
    vm.runInNewContext(`${hookSrc}\n//# sourceURL=__devtools_re_collector_internal__/main-hooks.js`, sandbox);

    // Must never wrap or proxy window.postMessage (preserves incumbent-realm MessageEvent.source)
    assert.equal(sandbox.postMessage, origPostMessage);
    const msgListener = listeners.find((l) => l.type === 'message' && l.capture === true);
    assert.ok(msgListener, 'Expected capture-phase message event listener');

    msgListener.fn({
      origin: 'https://athome.fandango.com',
      data: { type: 'com.vudu.player.frame.loaded' },
    });

    const drained = sandbox[Symbol.for('__devtools_re_collector_hooks_v1__')].drain();
    const pmEvents = drained.events.filter((e) => e.type === 'post_message');
    assert.equal(pmEvents.length, 1);
    assert.equal(pmEvents[0].data.origin, 'https://athome.fandango.com');
    assert.equal(pmEvents[0].data.targetOrigin, 'https://athome.fandango.com');
    assert.equal(pmEvents[0].data.direction, 'incoming');
    assert.match(pmEvents[0].data.dataPreview, /com\.vudu\.player\.frame\.loaded/);
  });
});
