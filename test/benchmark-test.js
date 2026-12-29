import assert from 'node:assert/strict';
import { evaluateCase, calculateMetrics } from '../bench/metrics.js';

const results = [
  evaluateCase({ vulnerable: true, param: 'q' }, [{ verified: true, param: 'q' }]),
  evaluateCase({ vulnerable: false, param: 'q' }, [{ verified: true, param: 'q' }]),
  evaluateCase({ vulnerable: true, param: 'q' }, []),
  evaluateCase({ vulnerable: false, param: 'q' }, []),
];
const metrics = calculateMetrics(results);
assert.equal(metrics.tp, 1);
assert.equal(metrics.fp, 1);
assert.equal(metrics.fn, 1);
assert.equal(metrics.tn, 1);
assert.equal(metrics.precision, 0.5);
assert.equal(metrics.recall, 0.5);
assert.equal(metrics.f1, 0.5);
assert.equal(metrics.falsePositiveRate, 0.5);
assert.equal(metrics.cases, 4);
assert.equal(metrics.coverage, 1);
assert.equal(evaluateCase({ vulnerable: true, param: 'q' }, [], []).inputDiscovered, 0);
console.log('PASS benchmark: verified-only evaluation, metrics, and input coverage');
