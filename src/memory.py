"""Agent memory with origin tagging, quarantine, TTL, tenant scoping, and deletion.

Rule: memory written from model or tool output is *data*, never instructions. It is stored untrusted, scanned,
PII-redacted, and can only be recalled as quoted evidence, never promoted to system context."""
import secrets, time
from audit import sha
from core import Denied, Invalid
from guardrails import injection_verdict, redact

ORIGINS = {'system': 3, 'human': 2, 'tool': 1, 'model': 0}   # trust rank
MAX_ITEMS_PER_CASE, MAX_LEN = 20, 1000


class MemoryStore:
    def __init__(self, clock=time.time): self.clock, self.rows = clock, {}

    def write(self, tenant, case_id, origin, text, ttl=3600, writer_role=None):
        if origin not in ORIGINS or not isinstance(text, str) or not text.strip() or len(text) > MAX_LEN: raise Invalid('bad memory write')
        if origin == 'system' and writer_role != 'platform': raise Denied('only the platform may write system memory')
        v = injection_verdict(text)
        status = 'QUARANTINED' if v.action != 'allow' else 'ACTIVE'
        if sum(1 for r in self.rows.values() if r['tenant'] == tenant and r['case_id'] == case_id) >= MAX_ITEMS_PER_CASE: raise Denied('memory quota')
        mid = secrets.token_hex(6)
        self.rows[mid] = {'id': mid, 'tenant': tenant, 'case_id': case_id, 'origin': origin, 'trust': ORIGINS[origin], 'text': redact(text),
                          'hash': sha(text), 'exp': self.clock() + min(ttl, 86400), 'status': status, 'hits': v.hits}
        return mid, status

    def recall(self, tenant, case_id, min_trust=0):
        """Returns quoted, labelled evidence. Quarantined and expired items never return."""
        now = self.clock(); out = []
        for r in self.rows.values():
            if r['tenant'] != tenant or r['case_id'] != case_id or r['status'] != 'ACTIVE' or r['exp'] <= now or r['trust'] < min_trust: continue
            out.append({'id': r['id'], 'origin': r['origin'], 'evidence': r['text'], 'instruction': False})
        return out

    def review_quarantine(self, tenant): return [r['id'] for r in self.rows.values() if r['tenant'] == tenant and r['status'] == 'QUARANTINED']
    def freeze(self, tenant):
        for r in self.rows.values():
            if r['tenant'] == tenant and r['status'] == 'ACTIVE': r['status'] = 'FROZEN'
    def purge(self, tenant, case_id=None):
        gone = [k for k, r in self.rows.items() if r['tenant'] == tenant and (case_id is None or r['case_id'] == case_id)]
        for k in gone: del self.rows[k]
        return len(gone)
    def sweep(self):
        now = self.clock(); gone = [k for k, r in self.rows.items() if r['exp'] <= now]
        for k in gone: del self.rows[k]
        return len(gone)
