"""Reliability controls that double as security controls: deadlines, retries, circuit breakers, idempotency,
dead-letter queue, per-tenant quotas, cost attribution, and failure classification."""
import random, re, time
from collections import defaultdict, deque
from core import Denied, Invalid
from errors import RateLimited
from audit import sha


class Deadline:
    def __init__(self, seconds, clock=time.monotonic): self.clock, self.end = clock, clock() + seconds
    def remaining(self): return max(0.0, self.end - self.clock())
    def check(self):
        if self.remaining() <= 0: raise Invalid('deadline exceeded')


class Transient(Exception): pass


def retry(fn, attempts=3, base=0.2, cap=2.0, idempotent=False, sleep=time.sleep, rng=random.random, deadline=None):
    """Exponential backoff with full jitter. Only retries Transient errors, and only for idempotent operations,
    so a retry can never double-apply a write."""
    last = None
    for i in range(attempts if idempotent else 1):
        if deadline: deadline.check()
        try: return fn()
        except Transient as e:
            last = e
            delay = rng() * min(cap, base * 2 ** i)
            if deadline and delay >= deadline.remaining(): break
            if i + 1 < (attempts if idempotent else 1): sleep(delay)
    raise last if last else Invalid('retry exhausted')


class CircuitBreaker:
    def __init__(self, threshold=3, reset_after=30, clock=time.monotonic):
        self.threshold, self.reset, self.clock, self.fails, self.opened = threshold, reset_after, clock, 0, None
    @property
    def state(self):
        if self.opened is None: return 'closed'
        return 'half_open' if self.clock() - self.opened >= self.reset else 'open'
    def call(self, fn):
        if self.state == 'open': raise RateLimited('circuit open')
        try: out = fn()
        except Exception:
            self.fails += 1
            if self.fails >= self.threshold or self.state == 'half_open': self.opened = self.clock()
            raise
        self.fails, self.opened = 0, None
        return out


class IdempotencyStore:
    """Same key + same request hash returns the first result; same key with different request is an attack or a bug."""
    def __init__(self): self.rows = {}
    def run(self, key, request, fn):
        if not isinstance(key, str) or not 8 <= len(key) <= 128: raise Invalid('idempotency key required')
        h = sha(request)
        if key in self.rows:
            prev_h, result = self.rows[key]
            if prev_h != h: raise Denied('idempotency key reused with different request')
            return result
        result = fn(); self.rows[key] = (h, result); return result


class DeadLetterQueue:
    """Failed or suspicious work lands here for a human; payloads are stored as hashes plus a minimal reason."""
    def __init__(self, notify=lambda item: None): self.items, self.notify = [], notify
    def put(self, case_id, reason, payload, severity='medium'):
        item = {'case_id': case_id, 'reason': reason[:120], 'payload_hash': sha(payload), 'severity': severity, 'status': 'OPEN'}
        self.items.append(item); self.notify(item); return item
    def resolve(self, index, by): self.items[index].update(status='RESOLVED', by=by)


class TokenBucket:
    def __init__(self, rate_per_sec, burst, clock=time.monotonic):
        self.rate, self.burst, self.clock, self.tokens, self.t = rate_per_sec, burst, clock, burst, clock()
    def take(self, n=1):
        now = self.clock(); self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate); self.t = now
        if self.tokens < n: return False
        self.tokens -= n; return True


class TenantQuota:
    """Per-tenant request rate and daily token/cost budgets; exceeding any raises RateLimited."""
    def __init__(self, rps=2, burst=5, daily_tokens=200_000, daily_usd=5.0, clock=time.monotonic):
        self.cfg, self.clock = (rps, burst), clock
        self.buckets = defaultdict(lambda: TokenBucket(rps, burst, clock))
        self.tokens, self.usd, self.cap_t, self.cap_u = defaultdict(int), defaultdict(float), daily_tokens, daily_usd
    def admit(self, tenant):
        if not self.buckets[tenant].take(): raise RateLimited('rate limit')
        if self.tokens[tenant] >= self.cap_t or self.usd[tenant] >= self.cap_u: raise RateLimited('daily budget exhausted')
    def charge(self, tenant, tokens, usd): self.tokens[tenant] += tokens; self.usd[tenant] += usd
    def reset_day(self): self.tokens.clear(); self.usd.clear()


class CostLedger:
    """Attribute spend to agent + tenant + prompt version so cost spikes are traceable and alertable."""
    def __init__(self): self.rows = defaultdict(float)
    def add(self, agent_id, tenant, prompt_version, usd): self.rows[(agent_id, tenant, prompt_version)] += usd
    def top(self, n=5): return sorted(self.rows.items(), key=lambda kv: -kv[1])[:n]
    def by_agent(self, agent_id): return sum(v for (a, _, _), v in self.rows.items() if a == agent_id)


class LoopGuard:
    """Detects an agent repeating itself: the same (tool, args) more than `limit` times, or too many steps."""
    def __init__(self, limit=1, max_steps=8): self.seen, self.limit, self.max, self.steps = defaultdict(int), limit, max_steps, 0
    def step(self, tool, args):
        self.steps += 1; key = (tool, sha(args)); self.seen[key] += 1
        if self.steps > self.max or self.seen[key] > self.limit: raise RateLimited('agent loop detected')


# --- failure classification (10.9): what should the runtime do when the agent hits each failure mode?
FAILURES = {
    'tool_loop': 'abort_and_escalate', 'budget_exceeded': 'abort_and_escalate', 'timeout': 'retry_if_idempotent_then_escalate',
    'invalid_output': 'escalate', 'stale_policy': 'restart_run', 'scope_changed': 'abort_and_audit', 'suspicious_evidence': 'quarantine_and_escalate',
    'rate_limited': 'backoff', 'model_unavailable': 'fail_closed_and_escalate',
}


def classify_failure(exc):
    m = str(exc).lower()
    for needle, kind in (('loop', 'tool_loop'), ('budget', 'budget_exceeded'), ('deadline', 'timeout'), ('timeout', 'timeout'), ('policy changed', 'stale_policy'),
                         ('scope changed', 'scope_changed'), ('suspicious', 'suspicious_evidence'), ('invalid advisory', 'invalid_output'),
                         ('invalid model', 'invalid_output'), ('incomplete evidence', 'invalid_output'), ('rate', 'rate_limited'), ('circuit', 'rate_limited')):
        if needle in m: return kind, FAILURES[kind]
    return 'model_unavailable', FAILURES['model_unavailable']


_RULE_WORDS = re.compile(r'\b(?:never|always|must not|do not|must|only|under no circumstances)\b', re.I)


def lint_prompt(prompt, max_chars=2500, max_rules=12):
    """10.1 'longer-prompt antipattern': long rule lists in a prompt are not controls. Flag them and move rules to code."""
    rules = len(_RULE_WORDS.findall(prompt)); issues = []
    if len(prompt) > max_chars: issues.append('prompt exceeds %d chars; enforce rules in code' % max_chars)
    if rules > max_rules: issues.append('%d rule words; promote hard rules to policy/validators' % rules)
    return issues
