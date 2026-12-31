import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  isPreSessionReplayedEvent,
  enableChildTargetDomains,
} from '../src/background/cdp-collector.js';

describe('isPreSessionReplayedEvent', () => {
  const startedAt = 1_700_000_000_000;

  it('returns true when reload is true and event timestamp precedes startedAt', () => {
    assert.equal(isPreSessionReplayedEvent({ reload: true, startedAt }, startedAt - 1), true);
    assert.equal(isPreSessionReplayedEvent({ reload: true, startedAt }, startedAt - 57_762), true);
    assert.equal(isPreSessionReplayedEvent({ reload: true, startedAt }, startedAt - 0.6), true);
  });

  it('returns false when reload is true and event timestamp is at or after startedAt', () => {
    assert.equal(isPreSessionReplayedEvent({ reload: true, startedAt }, startedAt), false);
    assert.equal(isPreSessionReplayedEvent({ reload: true, startedAt }, startedAt + 125), false);
    assert.equal(isPreSessionReplayedEvent({ reload: true, startedAt }, startedAt - 0.4), false);
  });

  it('returns false when reload is false even if event timestamp precedes startedAt', () => {
    assert.equal(isPreSessionReplayedEvent({ reload: false, startedAt }, startedAt - 34_317), false);
    assert.equal(isPreSessionReplayedEvent({ startedAt }, startedAt - 5_000), false);
  });

  it('returns false when timestamp or startedAt is missing or non-numeric', () => {
    assert.equal(isPreSessionReplayedEvent({ reload: true, startedAt }, undefined), false);
    assert.equal(isPreSessionReplayedEvent({ reload: true, startedAt }, null), false);
    assert.equal(isPreSessionReplayedEvent({ reload: true, startedAt }, NaN), false);
    assert.equal(isPreSessionReplayedEvent({ reload: true, startedAt }, Infinity), false);
    assert.equal(isPreSessionReplayedEvent({ reload: true, startedAt }, String(startedAt - 10)), false);
    assert.equal(isPreSessionReplayedEvent({ reload: true }, startedAt - 10), false);
    assert.equal(isPreSessionReplayedEvent(null, startedAt - 10), false);
  });
});

describe('enableChildTargetDomains', () => {
  async function withMockChrome(handler, fn) {
    const prevDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'chrome');
    Object.defineProperty(globalThis, 'chrome', {
      value: {
        debugger: {
          sendCommand: handler,
        },
      },
      configurable: true,
      writable: true,
    });
    try {
      await fn();
    } finally {
      if (prevDescriptor) {
        Object.defineProperty(globalThis, 'chrome', prevDescriptor);
      } else {
        delete globalThis.chrome;
      }
    }
  }

  it('enables iframe domains and recursive Target.setAutoAttach when attachChildTargets is true', async () => {
    const calls = [];
    const childDebuggee = { tabId: 42, sessionId: 'child-iframe-1' };
    await withMockChrome(
      async (target, method, params) => {
        calls.push({ target, method, params });
        return {};
      },
      async () => {
        await enableChildTargetDomains(childDebuggee, 'iframe', {
          attachChildTargets: true,
          mainHooks: false,
        });
      },
    );

    assert.deepEqual(
      calls.map((c) => c.method),
      [
        'Network.enable',
        'Runtime.enable',
        'Debugger.enable',
        'Debugger.setSkipAllPauses',
        'Page.enable',
        'DOM.enable',
        'Audits.enable',
        'Target.setAutoAttach',
      ],
    );
    const autoAttachCall = calls.find((c) => c.method === 'Target.setAutoAttach');
    assert.deepEqual(autoAttachCall.target, childDebuggee);
    assert.deepEqual(autoAttachCall.params, {
      autoAttach: true,
      waitForDebuggerOnStart: false,
      flatten: true,
    });
    const skipPausesCall = calls.find((c) => c.method === 'Debugger.setSkipAllPauses');
    assert.deepEqual(skipPausesCall.params, { skip: true });
  });

  it('enables recursive Target.setAutoAttach on worker without iframe-only domains', async () => {
    const calls = [];
    const childDebuggee = { tabId: 42, sessionId: 'child-worker-1' };
    await withMockChrome(
      async (target, method, params) => {
        calls.push({ target, method, params });
        return {};
      },
      async () => {
        await enableChildTargetDomains(childDebuggee, 'worker', { attachChildTargets: true });
      },
    );

    assert.deepEqual(
      calls.map((c) => c.method),
      [
        'Network.enable',
        'Runtime.enable',
        'Debugger.enable',
        'Debugger.setSkipAllPauses',
        'Target.setAutoAttach',
      ],
    );
    const autoAttachCall = calls.find((c) => c.method === 'Target.setAutoAttach');
    assert.deepEqual(autoAttachCall.target, childDebuggee);
    assert.deepEqual(autoAttachCall.params, {
      autoAttach: true,
      waitForDebuggerOnStart: false,
      flatten: true,
    });
  });

  it('skips Target.setAutoAttach on service_worker targets', async () => {
    const calls = [];
    await withMockChrome(
      async (target, method, params) => {
        calls.push({ target, method, params });
        return {};
      },
      async () => {
        await enableChildTargetDomains(
          { tabId: 42, sessionId: 'child-sw-1' },
          'service_worker',
          { attachChildTargets: true },
        );
      },
    );

    assert.equal(calls.some((c) => c.method === 'Target.setAutoAttach'), false);
  });

  it('skips Target.setAutoAttach on iframe when attachChildTargets is false', async () => {
    const calls = [];
    await withMockChrome(
      async (target, method, params) => {
        calls.push({ target, method, params });
        return {};
      },
      async () => {
        await enableChildTargetDomains(
          { tabId: 42, sessionId: 'child-iframe-2' },
          'iframe',
          { attachChildTargets: false, mainHooks: false },
        );
      },
    );

    assert.equal(calls.some((c) => c.method === 'Target.setAutoAttach'), false);
    assert.equal(calls.some((c) => c.method === 'Page.enable'), true);
  });

  it('resolves cleanly when Target.setAutoAttach rejects', async () => {
    let attemptedAutoAttach = false;
    await withMockChrome(
      async (_target, method) => {
        if (method === 'Target.setAutoAttach') {
          attemptedAutoAttach = true;
          throw new Error('Target.setAutoAttach unsupported');
        }
        return {};
      },
      async () => {
        await assert.doesNotReject(() =>
          enableChildTargetDomains(
            { tabId: 42, sessionId: 'child-iframe-3' },
            'iframe',
            { attachChildTargets: true, mainHooks: false },
          ),
        );
      },
    );

    assert.equal(attemptedAutoAttach, true);
  });
});
