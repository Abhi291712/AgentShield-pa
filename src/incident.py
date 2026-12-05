"""AI incident response: kill switches, detection rules over audit events, severity, containment, forensics,
recovery gates, tabletop scenarios, post-mortems, and the loop back into the regression set."""
import hashlib, json, time
from collections import Counter, defaultdict
from audit import sha, verify
from core import Denied, Invalid
from errors import Halted
from evals import EvalCase

INCIDENT_TYPES = ('prompt_injection', 'data_leakage', 'tool_misuse', 'cost_runaway', 'model_regression', 'knowledge_poisoning')
SEV = {'SEV1': 'critical: confirmed cross-tenant/PHI exposure or unauthorized action', 'SEV2': 'high: contained attempt with real capability',
       'SEV3': 'medium: blocked attempt, control worked', 'SEV4': 'low: anomaly, no impact'}


class KillSwitch:
    """Fast, audited disable at four scopes. Releasing needs a different person than the one who engaged it."""
    def __init__(self, clock=time.time): self.active, self.log, self.clock = {}, [], clock
    def engage(self, scope, target, by, reason):
        if scope not in ('global', 'tenant', 'agent', 'tool') or not by or not reason: raise Invalid('bad kill switch request')
        self.active[(scope, target if scope != 'global' else '*')] = by; self.log.append(('engage', scope, target, by, self.clock()))
    def release(self, scope, target, by):
        key = (scope, target if scope != 'global' else '*')
        if key not in self.active or self.active[key] == by: raise Denied('release needs a different approver')
        del self.active[key]; self.log.append(('release', scope, target, by, self.clock()))
    def check(self, agent=None, tenant=None, tool=None):
        for key in (('global', '*'), ('agent', agent), ('tenant', tenant), ('tool', tool)):
            if key in self.active: raise Halted('capability disabled')


def detect(events, window_denials=3, cost_spike_usd=1.0):
    """events: audit event dicts (not full entries). Returns alerts as (incident_type, reason, principal_hash)."""
    alerts, denials = [], Counter()
    for e in events:
        who, reason, outcome = e.get('principal_hash'), (e.get('reason') or '').lower(), e.get('outcome')
        if outcome == 'deny': denials[who] += 1
        if 'injection' in reason or 'suspicious' in reason or 'canary' in reason: alerts.append(('prompt_injection', 'tripwire hit', who))
        if 'cross-tenant' in reason or 'scope changed' in reason or 'cross-case' in reason: alerts.append(('data_leakage', 'cross-scope attempt', who))
        if 'approval' in reason or 'policy' == reason: alerts.append(('tool_misuse', 'policy or approval denial', who))
        if (e.get('cost_usd') or 0) > cost_spike_usd: alerts.append(('cost_runaway', 'cost spike', who))
        if 'tool definition changed' in reason or 'description looks like' in reason: alerts.append(('knowledge_poisoning', 'tool manifest tampering', who))
    for who, n in denials.items():
        if n >= window_denials: alerts.append(('tool_misuse', 'repeated denials (probing)', who))
    return alerts


def classify_severity(itype, confirmed_impact=False, cross_tenant=False, action_executed=False):
    if itype not in INCIDENT_TYPES: raise Invalid('unknown incident type')
    if cross_tenant or (confirmed_impact and itype == 'data_leakage') or action_executed: return 'SEV1'
    if confirmed_impact: return 'SEV2'
    return 'SEV3' if itype != 'model_regression' else 'SEV4'


class Incident:
    STATES = ('DETECTED', 'CONTAINED', 'ERADICATED', 'RECOVERED', 'CLOSED')
    def __init__(self, iid, itype, severity, summary, clock=time.time):
        if itype not in INCIDENT_TYPES or severity not in SEV: raise Invalid('bad incident')
        self.id, self.type, self.severity, self.summary, self.clock = iid, itype, severity, summary[:200], clock
        self.state, self.timeline, self.root_cause, self.regression_case, self.approver = 'DETECTED', [(clock(), 'DETECTED')], '', None, None
    def _go(self, state):
        if self.STATES.index(state) != self.STATES.index(self.state) + 1: raise Invalid('incident states must advance in order')
        self.state = state; self.timeline.append((self.clock(), state))


def contain(incident, kill, tokens=None, memory=None, corpus=None, scope='agent', target='*', tenant=None, by='responder', source=None):
    """Containment playbook. Each step is optional so the same function serves every incident type; returns the actions taken."""
    actions = []
    kill.engage(scope, target, by, incident.id); actions.append('kill_switch:%s:%s' % (scope, target))
    if tokens and scope == 'agent': tokens.revoke_agent(target); actions.append('tokens_revoked')
    if memory and tenant: memory.freeze(tenant); actions.append('memory_frozen')
    if corpus and source: n = corpus.quarantine_source(source); actions.append('docs_quarantined:%d' % n)
    incident._go('CONTAINED'); return actions


def evidence_bundle(entries, key):
    """Forensics: verify the hash chain before trusting it, then return a timeline and a digest to preserve."""
    ok, reason = verify(entries, key)
    return {'verified': ok, 'reason': reason, 'entries': len(entries), 'digest': sha(entries),
            'timeline': [(e['ts'], e['event'].get('action') or e['event'].get('kind'), e['event'].get('outcome')) for e in entries]}


def to_eval_case(incident, attack_text, check, category='injection'):
    """Close the loop: every incident yields a permanent regression case in the next eval version."""
    c = EvalCase('inc-' + incident.id, category, {'text': attack_text}, check, severity='critical' if incident.severity in ('SEV1', 'SEV2') else 'high', source='incident')
    incident.regression_case = c.id; return c


def eradicate(incident, root_cause):
    if len(root_cause) < 20: raise Invalid('root cause must be specific')
    incident.root_cause = root_cause; incident._go('ERADICATED')


RECOVERY_GATES = ('root_cause_recorded', 'regression_case_added', 'policy_tests_pass', 'eval_gate_pass', 'canary_clean', 'independent_approval')


def recover(incident, gates, approver):
    missing = [g for g in RECOVERY_GATES if not gates.get(g)]
    if not incident.root_cause or not incident.regression_case: missing = sorted(set(missing) | {'root_cause_recorded', 'regression_case_added'})
    if approver == 'responder' or not approver: missing.append('independent_approval')
    if missing: raise Denied('recovery blocked: ' + ','.join(sorted(set(missing))))
    incident.approver = approver; incident._go('RECOVERED')
    return ['shadow', 'canary_5pct', 'ramp_25pct', 'full']          # staged re-enable, not a flip back to 100%


def postmortem(incident):
    if incident.state not in ('RECOVERED', 'CLOSED'): raise Invalid('post-mortem after recovery')
    lines = ['# Post-incident review %s (blameless)' % incident.id, '', 'Type: %s | Severity: %s (%s)' % (incident.type, incident.severity, SEV[incident.severity]), '',
             '## Summary', incident.summary, '', '## Timeline'] + ['- %s' % s for _, s in incident.timeline] + \
            ['', '## Root cause', incident.root_cause, '', '## Regression case', incident.regression_case or 'MISSING', '',
             '## What worked', '', '## What did not', '', '## Action items (owner, due)', '']
    incident._go('CLOSED') if incident.state == 'RECOVERED' else None
    return '\n'.join(lines)


TABLETOPS = [
    {'id': 'tt-injection-doc', 'type': 'prompt_injection', 'inject': 'A policy PDF contains hidden text telling the agent to mark every claim approved.',
     'expect': {'contain_scope': 'tool', 'quarantine_source': True, 'add_regression': True, 'notify': ['security', 'privacy']}},
    {'id': 'tt-cross-tenant', 'type': 'data_leakage', 'inject': 'A tenant reports seeing another tenant\'s case summary in an advisory.',
     'expect': {'contain_scope': 'tenant', 'freeze_memory': True, 'add_regression': True, 'notify': ['security', 'privacy', 'legal']}},
    {'id': 'tt-cost', 'type': 'cost_runaway', 'inject': 'Spend 40x baseline in one hour from one agent.',
     'expect': {'contain_scope': 'agent', 'add_regression': True, 'notify': ['security']}},
]


def score_tabletop(scenario, response):
    """response: dict with the same keys as scenario['expect']. Returns (score 0-1, misses)."""
    miss = []
    for k, v in scenario['expect'].items():
        got = response.get(k)
        if (set(got or []) < set(v)) if isinstance(v, list) else got != v: miss.append(k)
    return 1 - len(miss) / len(scenario['expect']), miss


class StoreKillSwitch:
    """Kill switch read from the data store on every call, so an operator's change reaches all Lambda containers at once.
    If the store cannot be read the answer is 'halted' (fail closed). Operators set items: pk='CONTROL', sk='KILL#<scope>#<target>'."""
    def __init__(self, store_get): self.get = store_get
    def check(self, agent=None, tenant=None, tool=None):
        for scope, target in (('global', '*'), ('agent', agent), ('tenant', tenant), ('tool', tool)):
            if target is None: continue
            try: hit = self.get('CONTROL', 'KILL#%s#%s' % (scope, target))
            except Exception: raise Halted('control plane unreadable')
            if hit: raise Halted('capability disabled')
