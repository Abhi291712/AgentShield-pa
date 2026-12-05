"""Traces, cost/latency signals, drift detection, and deterministic replay."""
import statistics, time
from collections import Counter
from audit import sha

# Illustrative USD per 1K tokens; load real prices from configuration.
DEFAULT_PRICES = {'default': (0.003, 0.015)}


class Trace:
    """One agent run as an ordered list of spans. Spans hold hashes and ids, not raw content,
    unless capture_payloads=True (development/synthetic data only) for replay."""

    def __init__(self, trace_id, agent_id, tenant, prompt_version, policy_version, capture_payloads=False, clock=time.time):
        self.meta = {'trace_id': trace_id, 'agent_id': agent_id, 'tenant': tenant, 'prompt_version': prompt_version, 'policy_version': policy_version}
        self.spans, self.capture, self.clock = [], capture_payloads, clock

    def model(self, model_id, prompt, response, in_tokens, out_tokens, latency_ms):
        span = {'type': 'model', 'model_id': model_id, 'prompt_hash': sha(prompt), 'in_tokens': in_tokens, 'out_tokens': out_tokens, 'latency_ms': latency_ms}
        if self.capture: span['response'] = response
        self.spans.append(span)

    def tool(self, name, args, outcome, latency_ms, result=None):
        span = {'type': 'tool', 'tool': name, 'args_hash': sha(args), 'outcome': outcome, 'latency_ms': latency_ms}
        if result is not None: span['result_hash'] = sha(result)
        self.spans.append(span)

    def retrieval(self, query, doc_ids, scores):
        self.spans.append({'type': 'retrieval', 'query_hash': sha(query), 'doc_ids': list(doc_ids), 'scores': [round(s, 4) for s in scores]})

    def memory(self, op, memory_ids):
        self.spans.append({'type': 'memory', 'op': op, 'memory_ids': list(memory_ids)})

    def totals(self, prices=DEFAULT_PRICES):
        m = [s for s in self.spans if s['type'] == 'model']
        cost = sum(s['in_tokens'] / 1000 * prices.get(s['model_id'], prices['default'])[0] + s['out_tokens'] / 1000 * prices.get(s['model_id'], prices['default'])[1] for s in m)
        return {'model_calls': len(m), 'tool_calls': sum(s['type'] == 'tool' for s in self.spans),
                'in_tokens': sum(s['in_tokens'] for s in m), 'out_tokens': sum(s['out_tokens'] for s in m),
                'latency_ms': sum(s.get('latency_ms', 0) for s in self.spans), 'cost_usd': round(cost, 6)}

    def to_dict(self): return {**self.meta, 'spans': self.spans, 'totals': self.totals()}


def replay(trace, run):
    """Re-execute a captured run deterministically. `run(responses)` must drive the same code path with a fake model
    that returns the recorded responses in order. Raises if the trace was not captured with payloads."""
    models = [s for s in trace.spans if s['type'] == 'model']
    if not models or any('response' not in s for s in models):
        raise ValueError('trace lacks payloads; capture_payloads was off')
    responses = [s['response'] for s in models]
    it = iter(responses)
    return run(lambda *_a, **_k: next(it))


def _tvd(a, b):
    keys = set(a) | set(b); ta, tb = sum(a.values()) or 1, sum(b.values()) or 1
    return 0.5 * sum(abs(a.get(k, 0) / ta - b.get(k, 0) / tb) for k in keys)


class DriftMonitor:
    """Compare a live window to a frozen baseline: outcome mix (total variation distance), and p95 of latency/cost."""

    def __init__(self, baseline_outcomes, baseline_latency, baseline_cost, tvd_max=0.15, ratio_max=1.5, min_samples=30):
        self.b_out, self.b_lat, self.b_cost = Counter(baseline_outcomes), list(baseline_latency), list(baseline_cost)
        self.tvd_max, self.ratio_max, self.min = tvd_max, ratio_max, min_samples

    @staticmethod
    def _p95(xs): return sorted(xs)[max(0, int(len(xs) * 0.95) - 1)] if xs else 0

    def check(self, outcomes, latency, cost):
        if len(outcomes) < self.min: return {'status': 'insufficient_data', 'alerts': []}
        alerts, tvd = [], _tvd(self.b_out, Counter(outcomes))
        if tvd > self.tvd_max: alerts.append('outcome_mix_drift tvd=%.2f' % tvd)
        for name, base, cur in (('latency', self.b_lat, latency), ('cost', self.b_cost, cost)):
            if base and cur and self._p95(base) > 0 and self._p95(cur) / self._p95(base) > self.ratio_max: alerts.append(name + '_p95_regression')
        return {'status': 'alert' if alerts else 'ok', 'alerts': alerts, 'tvd': round(tvd, 3)}


def zscore_anomaly(history, value, z=3.0):
    """Cost/latency as a security signal: flag a value far outside a principal's own history."""
    if len(history) < 10: return False
    sd = statistics.pstdev(history)
    return (value > statistics.mean(history) + z * sd) if sd else value > history[0] * 2
