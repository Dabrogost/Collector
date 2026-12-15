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

  it('captures real caller frames in main-hooks.js without dropping calls under main-hooks.js sourceURL', async () => {
    const hookSrc = await fs.readFile(resolve(rootDir, 'src/hooks/main-hooks.js'), 'utf8');
    assert.doesNotThrow(() => new vm.Script(hookSrc));

    function FakeCanvas() {}
    FakeCanvas.prototype.toDataURL = function toDataURL() {
      return 'data:image/png;base64,AAA';
    };
    function FakeStorage() {}
    FakeStorage.prototype.setItem = function setItem() {};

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
    };
    sandbox.globalThis = sandbox;

    vm.runInNewContext(`${hookSrc}\n//# sourceURL=__devtools_re_collector_internal__/main-hooks.js`, sandbox);

    const canvas = new FakeCanvas();
    canvas.toDataURL();
    ls.setItem('_uid', 'token_1234567890');

    // Simulate internal DOM scanner guard: must be ignored
    const scanSym = Symbol.for('__devtools_re_collector_internal_scan__');
    sandbox[scanSym] = true;
    canvas.toDataURL();
    sandbox[scanSym] = false;

    const drained = sandbox[Symbol.for('__devtools_re_collector_hooks_v1__')].drain();
    assert.equal(drained.events.length, 2);
    assert.equal(drained.events[0].type, 'fp_canvas');
    assert.match(drained.events[0].data.stack[0], /https:\/\/tracker\.example\/fp\.js:42:10/);
    assert.equal(drained.events[1].type, 'storage_write');
    assert.equal(drained.events[1].data.area, 'localStorage');
    assert.equal(drained.events[1].data.key, '_uid');
  });
});
