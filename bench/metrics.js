export function evaluateCase(testCase, findings, discoveredParams = null) {
  const verified = findings.filter((finding) => finding.verified === true);
  const matching = testCase.vulnerable
    ? verified.filter((finding) => finding.param === testCase.param)
    : [];
  const unexpected = testCase.vulnerable
    ? verified.filter((finding) => finding.param !== testCase.param)
    : verified;
  const inputDiscovered = discoveredParams === null || !testCase.param || discoveredParams.includes(testCase.param) ? 1 : 0;
  return {
    inputDiscovered,
    inputCases: testCase.param ? 1 : 0,
    tp: testCase.vulnerable && matching.length > 0 ? 1 : 0,
    fn: testCase.vulnerable && matching.length === 0 ? 1 : 0,
    fp: unexpected.length > 0 ? 1 : 0,
    tn: !testCase.vulnerable && verified.length === 0 ? 1 : 0,
    verifiedFindings: verified,
    unexpectedFindings: unexpected,
  };
}

export function calculateMetrics(results) {
  const totals = results.reduce((accumulator, result) => ({
    tp: accumulator.tp + result.tp,
    fp: accumulator.fp + result.fp,
    tn: accumulator.tn + result.tn,
    fn: accumulator.fn + result.fn,
    verifiedFindings: accumulator.verifiedFindings + result.verifiedFindings.length,
    unexpectedFindings: accumulator.unexpectedFindings + result.unexpectedFindings.length,
    candidateFindings: accumulator.candidateFindings + (result.candidateFindings || 0),
    excludedFindings: accumulator.excludedFindings + (result.excludedFindings || 0),
    requests: accumulator.requests + (result.requests || 0),
    durationMs: accumulator.durationMs + (result.durationMs || 0),
    inputDiscovered: accumulator.inputDiscovered + (result.inputDiscovered || 0),
    inputCases: accumulator.inputCases + (result.inputCases || 0),
  }), {
    tp: 0,
    fp: 0,
    tn: 0,
    fn: 0,
    verifiedFindings: 0,
    unexpectedFindings: 0,
    candidateFindings: 0,
    excludedFindings: 0,
    requests: 0,
    durationMs: 0,
    inputDiscovered: 0,
    inputCases: 0,
  });
  const precision = totals.tp + totals.fp > 0 ? totals.tp / (totals.tp + totals.fp) : 0;
  const recall = totals.tp + totals.fn > 0 ? totals.tp / (totals.tp + totals.fn) : 0;
  const f1 = precision + recall > 0 ? 2 * precision * recall / (precision + recall) : 0;
  const falsePositiveRate = totals.fp + totals.tn > 0 ? totals.fp / (totals.fp + totals.tn) : 0;
  const coverage = totals.inputCases > 0 ? totals.inputDiscovered / totals.inputCases : 0;
  return { cases: results.length, ...totals, precision, recall, f1, falsePositiveRate, coverage };
}
