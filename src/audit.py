"""Tamper-evident, correlated audit trail. Stores metadata and hashes only, never raw prompts, PHI, or tokens."""
import hashlib, hmac, json, time
from guardrails import scan_pii

ALLOWED_FIELDS = {
    'request_id', 'trace_id', 'principal_hash', 'agent_id', 'tenant', 'case_id', 'action', 'tool', 'outcome', 'reason',
    'policy_version', 'policy_ids', 'model_id', 'prompt_hash', 'args_hash', 'approval_id', 'idempotency_key', 'workflow_state',
    'in_tokens', 'out_tokens', 'cost_usd', 'latency_ms', 'doc_ids', 'memory_ids', 'kind', 'count', 'severity', 'incident_id',
}


def sha(value):
    data = value if isinstance(value, bytes) else json.dumps(value, sort_keys=True, default=str, separators=(',', ':')).encode()
    return hashlib.sha256(data).hexdigest()


def pseudonym(principal, key):
    """Stable, non-reversible principal identifier for logs."""
    return hmac.new(key, str(principal).encode(), hashlib.sha256).hexdigest()[:24]


def _clean(event):
    out = {}
    for k, v in event.items():
        if k not in ALLOWED_FIELDS: raise ValueError('audit field not allowed: ' + k)
        if isinstance(v, str):
            if len(v) > 200: raise ValueError('audit value too long: ' + k)
            if scan_pii(v): v = '[REDACTED]'
        elif isinstance(v, (list, tuple)):
            v = [str(x)[:100] for x in v][:50]
        elif v is not None and not isinstance(v, (int, float, bool)): raise ValueError('audit value type: ' + k)
        out[k] = v
    return out


class AuditLog:
    """Hash-chained, HMAC-signed log for one request/trace. The final 'close' entry commits the entry count,
    so truncation is detectable. Entries go to `sink` (e.g. an append-only DynamoDB table or WORM bucket)."""

    def __init__(self, key, trace_id, sink=None, clock=time.time):
        if not isinstance(key, bytes) or len(key) < 16: raise ValueError('audit key too short')
        self.key, self.trace_id, self.sink, self.clock = key, trace_id, sink, clock
        self.entries, self.prev, self.closed = [], '0' * 64, False

    def _mac(self, seq, ts, prev, event):
        return hmac.new(self.key, json.dumps([self.trace_id, seq, ts, prev, event], sort_keys=True, separators=(',', ':')).encode(), hashlib.sha256).hexdigest()

    def append(self, **event):
        if self.closed: raise ValueError('audit log closed')
        ev = _clean(event); seq = len(self.entries); ts = round(self.clock(), 3)
        entry = {'trace_id': self.trace_id, 'seq': seq, 'ts': ts, 'prev': self.prev, 'event': ev, 'mac': self._mac(seq, ts, self.prev, ev)}
        self.entries.append(entry); self.prev = entry['mac']
        if self.sink: self.sink(entry)
        return entry

    def close(self):
        e = self.append(kind='close', count=len(self.entries)); self.closed = True
        return e


def verify(entries, key, require_close=True):
    """Return (ok, reason). Detects modification, reordering, deletion, and (with require_close) truncation."""
    prev, trace = '0' * 64, None
    for i, e in enumerate(entries):
        trace = trace or e.get('trace_id')
        log = AuditLog(key, trace)
        if e.get('seq') != i or e.get('prev') != prev or e.get('trace_id') != trace: return False, 'chain broken at %d' % i
        if not hmac.compare_digest(e.get('mac', ''), log._mac(i, e['ts'], prev, e['event'])): return False, 'bad mac at %d' % i
        prev = e['mac']
    if require_close:
        last = entries[-1]['event'] if entries else {}
        if last.get('kind') != 'close' or last.get('count') != len(entries) - 1: return False, 'missing or invalid close'
    return True, 'ok'


def dynamo_sink(table):
    """Append-only sink. Conditional put prevents overwrite; grant the role PutItem only (no Update/Delete)."""
    def write(entry):
        # Whole entry stored as a JSON string (DynamoDB rejects Python floats); pk+sk make each entry write-once.
        table.put_item(Item={'pk': 'AUDIT#' + entry['trace_id'], 'sk': '%08d' % entry['seq'], 'entry': json.dumps(entry, sort_keys=True)},
                       ConditionExpression='attribute_not_exists(pk) AND attribute_not_exists(sk)')
    return write
