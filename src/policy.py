"""Policy as code: a small Cedar-style engine (default deny, forbid overrides permit), versioning, shadow rollout,
policy tests, and the Agent Contract / capability matrix.

Policies are JSON documents so they can be reviewed, diffed, tested and shipped through CI. This is NOT Rego or Cedar;
the model (principal/action/resource/context, forbid-wins) maps onto both for a future migration."""
import hashlib, json
from dataclasses import dataclass, field
from errors import PolicyError

_OPS = {'eq', 'ne', 'in', 'lt', 'lte', 'gt', 'gte', 'exists', 'eq_path', 'not', 'all', 'any'}
MAX_POLICIES, MAX_DEPTH = 200, 6
# Evaluate only the requested comparison (a dict of precomputed results would raise on unrelated operand types).
_CMP = {'eq': lambda v, t: v == t, 'ne': lambda v, t: v != t, 'in': lambda v, t: v in t, 'lt': lambda v, t: v < t,
        'lte': lambda v, t: v <= t, 'gt': lambda v, t: v > t, 'gte': lambda v, t: v >= t}


def _get(req, path):
    cur = req
    for part in path.split('.'):
        if not isinstance(cur, dict) or part not in cur: return None, False
        cur = cur[part]
    return cur, True


def _validate_cond(c, depth=0):
    if depth > MAX_DEPTH: raise PolicyError('condition too deep')
    if not isinstance(c, dict) or len(c) != 1: raise PolicyError('condition must have one operator')
    (op, arg), = c.items()
    if op not in _OPS: raise PolicyError('unknown operator ' + str(op))
    if op in ('all', 'any'):
        if not isinstance(arg, list) or not arg: raise PolicyError(op + ' needs a list')
        for x in arg: _validate_cond(x, depth + 1)
    elif op == 'not': _validate_cond(arg, depth + 1)
    elif op == 'exists':
        if not isinstance(arg, str): raise PolicyError('exists needs a path')
    elif not isinstance(arg, list) or len(arg) != 2 or not isinstance(arg[0], str): raise PolicyError(op + ' needs [path, value]')
    elif op == 'in' and not isinstance(arg[1], list): raise PolicyError('in needs a list')


def _eval(c, req):
    (op, arg), = c.items()
    if op == 'all': return all(_eval(x, req) for x in arg)
    if op == 'any': return any(_eval(x, req) for x in arg)
    if op == 'not': return not _eval(arg, req)
    if op == 'exists': return _get(req, arg)[1]
    v, ok = _get(req, arg[0])
    if op == 'eq_path':
        w, ok2 = _get(req, arg[1]); return ok and ok2 and v == w
    if not ok: return False  # missing attribute never satisfies a positive test
    t = arg[1]
    try:
        return _CMP[op](v, t)
    except TypeError:
        return False


@dataclass
class Decision:
    allowed: bool
    reason: str
    matched: list = field(default_factory=list)


class PolicySet:
    def __init__(self, policies, version):
        if not isinstance(policies, list) or len(policies) > MAX_POLICIES: raise PolicyError('bad policy list')
        ids = set()
        for p in policies:
            if p.get('effect') not in ('permit', 'forbid'): raise PolicyError('effect must be permit or forbid')
            if not p.get('id') or p['id'] in ids: raise PolicyError('missing or duplicate policy id')
            if not p.get('owner') or not p.get('description'): raise PolicyError('policy needs owner and description: ' + p['id'])
            a = p.get('actions');
            if a != '*' and not (isinstance(a, list) and a and all(isinstance(x, str) for x in a)): raise PolicyError('bad actions: ' + p['id'])
            if 'when' in p: _validate_cond(p['when'])
            ids.add(p['id'])
        self.policies, self.version = policies, version
        self.digest = hashlib.sha256(json.dumps(policies, sort_keys=True).encode()).hexdigest()

    def evaluate(self, request):
        """request = {principal:{}, action:str, resource:{}, context:{}}. Default deny; any matching forbid wins."""
        action = request.get('action'); permits, forbids = [], []
        for p in self.policies:
            if p['actions'] != '*' and action not in p['actions']: continue
            try: hit = _eval(p['when'], request) if 'when' in p else True
            except Exception: hit = p['effect'] == 'forbid'  # a broken forbid fails closed; a broken permit never grants
            if hit: (forbids if p['effect'] == 'forbid' else permits).append(p['id'])
        if forbids: return Decision(False, 'forbidden', forbids)
        if permits: return Decision(True, 'permitted', permits)
        return Decision(False, 'default_deny', [])


def run_policy_tests(pset, tests):
    """tests: [{name, request, expect: bool}]. Returns list of failing test names."""
    return [t['name'] for t in tests if pset.evaluate(t['request']).allowed is not t['expect']]


class PolicyManager:
    """Versioned rollout: candidate runs in shadow, diffs are recorded, promotion needs passing tests, rollback is one call."""

    def __init__(self, active, tests):
        self.active, self.tests, self.history, self.candidate, self.diffs = active, tests, [], None, []
        if run_policy_tests(active, tests): raise PolicyError('active policy fails its tests')

    def stage(self, candidate):
        failed = run_policy_tests(candidate, self.tests)
        if failed: raise PolicyError('candidate fails tests: ' + ','.join(failed))
        self.candidate, self.diffs = candidate, []

    def decide(self, request):
        d = self.active.evaluate(request)
        if self.candidate:
            c = self.candidate.evaluate(request)
            if c.allowed != d.allowed: self.diffs.append({'action': request.get('action'), 'active': d.allowed, 'candidate': c.allowed})
        return d

    def promote(self, approved_by, max_diffs=0):
        if not self.candidate: raise PolicyError('no candidate')
        if not approved_by: raise PolicyError('promotion needs an approver')
        if len(self.diffs) > max_diffs: raise PolicyError('shadow diffs exceed limit; review them first')
        self.history.append(self.active); self.active, self.candidate = self.candidate, None

    def rollback(self):
        if not self.history: raise PolicyError('nothing to roll back to')
        self.active = self.history.pop()


# ------------------------------------------------------------------ Agent Contract / capability matrix
TIERS = {0: 'read', 1: 'write_reversible', 2: 'write_irreversible', 3: 'external_egress'}


@dataclass
class Capability:
    tool: str
    tier: int
    data_class: str = 'synthetic'      # synthetic | internal | pii | phi
    requires_approval: bool = False
    max_calls: int = 3
    scope: str = ''
    reads_untrusted: bool = False       # returns content an outsider can influence (documents, web, email)


@dataclass
class AgentContract:
    agent_id: str
    owner: str
    purpose: str
    capabilities: list
    max_turns: int = 4
    budget_usd: float = 0.50

    def matrix(self):
        return [{'tool': c.tool, 'tier': TIERS[c.tier], 'data': c.data_class, 'approval': c.requires_approval,
                 'max_calls': c.max_calls, 'scope': c.scope} for c in self.capabilities]

    def validate(self):
        """Return a list of contract violations. Empty means the contract is internally consistent."""
        issues = []
        if not self.owner or not self.purpose: issues.append('owner and purpose are required')
        seen = set()
        for c in self.capabilities:
            if c.tool in seen: issues.append('duplicate capability ' + c.tool)
            seen.add(c.tool)
            if c.tier not in TIERS: issues.append('unknown tier for ' + c.tool)
            if c.tier >= 2 and not c.requires_approval: issues.append(c.tool + ': tier>=2 must require approval')
            if not c.scope: issues.append(c.tool + ': scope required')
            if c.max_calls < 1 or c.max_calls > 10: issues.append(c.tool + ': max_calls out of range')
        if self.lethal_trifecta(): issues.append('lethal trifecta: private data + untrusted content + external egress in one agent')
        return issues

    def lethal_trifecta(self):
        private = any(c.data_class in ('pii', 'phi', 'internal') for c in self.capabilities)
        untrusted = any(c.reads_untrusted for c in self.capabilities)
        egress = any(c.tier == 3 for c in self.capabilities)
        return private and untrusted and egress

    def blast_radius(self):
        """0-100; higher means more damage if the agent is fully compromised. Used to size review depth."""
        w = {0: 1, 1: 5, 2: 15, 3: 20}; d = {'synthetic': 0, 'internal': 3, 'pii': 8, 'phi': 10}
        score = sum(w[c.tier] + d.get(c.data_class, 10) for c in self.capabilities)
        return min(100, score + (25 if self.lethal_trifecta() else 0))


def pii_outside_vpn_policy():
    """Worked scenario (18.7): a PII tool is callable only on the corporate network, by the owning tenant."""
    return PolicySet([
        {'id': 'allow-assigned-reads', 'effect': 'permit', 'owner': 'secops', 'description': 'Tenant-matched tool calls',
         'actions': ['tool:call'], 'when': {'eq_path': ['principal.tenant', 'resource.tenant']}},
        {'id': 'deny-pii-off-network', 'effect': 'forbid', 'owner': 'secops', 'description': 'PII tools only from the VPN',
         'actions': ['tool:call'], 'when': {'all': [{'in': ['resource.data_class', ['pii', 'phi']]}, {'not': {'eq': ['context.network', 'vpn']}}]}},
    ], 'demo-1')
