import assert from 'node:assert/strict';
import test from 'node:test';
import { coverBudget, uniform } from '../../src/client/cover.js';

test('T13 uniform rejection uses inclusive bounds and discards the biased tail', () => {
  const upper = Math.floor(2 ** 32 / 61) * 61;
  let draws = [upper, 2 ** 32 - 1, upper - 1];
  assert.equal(uniform(45, 105, () => draws.shift()), 105);
  assert.equal(draws.length, 0);
  assert.equal(uniform(45, 105, () => 0), 45);
  draws = [2 ** 32 - 1, 2];
  assert.equal(uniform(1, 3, () => draws.shift()), 3);
  assert.equal(draws.length, 0);
});

test('T13 reservation bounds bytes, rolling attempts, retries and clock regression', () => {
  let state = { time: 0, entries: [] };
  const size = 28 * 1024;
  assert.equal(coverBudget(state, 1, 'a', size + 1).accepted, false);
  for (let index = 0; index < 16; index++) {
    state = coverBudget(state, 100, index < 8 ? 'a' : 'b', size, 'attempt-' + index);
    assert.equal(state.accepted, true);
    if (index === 7) assert.equal(coverBudget(state, 100, 'a', size).accepted, false);
  }
  assert.equal(coverBudget(state, 3_600_099, 'c', size).accepted, false);
  assert.equal(coverBudget(state, 99, 'c', size).accepted, false);
  const saved = JSON.parse(JSON.stringify(state));
  const retried = coverBudget(saved, 3_600_100, 'a', size, 'retry');
  assert.deepEqual(retried.entries, [{ time: 3_600_100, conversation: 'a', size, token: 'retry', sent: 0 }]);
});
