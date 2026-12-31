import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { isPreSessionReplayedEvent } from '../src/background/cdp-collector.js';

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
