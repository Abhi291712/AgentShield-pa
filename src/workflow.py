"""Versioned case workflow (state machine) and args-bound human approvals.

Only humans can decide. The agent's single power is `advise`. Denial needs two distinct humans, the second a
medical director. Every transition is optimistic-concurrency checked and recorded in history."""
import copy, secrets, time
from core import Denied, Invalid


class Conflict(Invalid): pass


HUMAN_ROLES = {'reviewer', 'medical_director'}
# (state, action) -> (next_state, allowed actor types)
TRANSITIONS = {
    ('RECEIVED', 'advise'): ('ADVISORY_READY', {'agent'}),
    ('ADVISORY_READY', 'claim'): ('IN_REVIEW', {'human'}),
    ('IN_REVIEW', 'approve'): ('DECIDED', {'human'}),
    ('IN_REVIEW', 'request_info'): ('AWAITING_INFO', {'human'}),
    ('IN_REVIEW', 'propose_deny'): ('PENDING_DIRECTOR', {'human'}),
    ('PENDING_DIRECTOR', 'confirm_deny'): ('DECIDED', {'human'}),
    ('PENDING_DIRECTOR', 'reject_deny'): ('IN_REVIEW', {'human'}),
    ('AWAITING_INFO', 'info_received'): ('RECEIVED', {'system'}),
}
TERMINAL = {'DECIDED', 'FAILED'}
# State-bound tool authority: the agent may only gather evidence while the case awaits its advisory.
STATE_TOOLS = {'RECEIVED': {'read_clinical_summary', 'read_claim_summary', 'retrieve_policy'}}


def tools_allowed(state): return STATE_TOOLS.get(state, set())


class MemoryWorkflowStore:
    def __init__(self): self.rows = {}
    def get(self, case_id): return copy.deepcopy(self.rows.get(case_id))
    def put_if_version(self, case_id, record, expected):
        cur = self.rows.get(case_id)
        if (cur['version'] if cur else 0) != expected: raise Conflict('version conflict')
        self.rows[case_id] = copy.deepcopy(record)


class DynamoWorkflowStore:  # not exercised in unit tests; requires AWS
    def __init__(self, table): self.t = table
    def get(self, case_id):
        import json
        item = self.t.get_item(Key={'pk': 'WF#' + case_id, 'sk': 'STATE'}, ConsistentRead=True).get('Item')
        return json.loads(item['doc']) if item else None
    def put_if_version(self, case_id, record, expected):
        import json
        try:
            self.t.put_item(Item={'pk': 'WF#' + case_id, 'sk': 'STATE', 'version': record['version'], 'doc': json.dumps(record)},
                            ConditionExpression='attribute_not_exists(pk) OR version = :v' if expected else 'attribute_not_exists(pk)',
                            **({'ExpressionAttributeValues': {':v': expected}} if expected else {}))
        except Exception as e:
            raise Conflict('version conflict') from e


class Workflow:
    def __init__(self, store, clock=time.time): self.store, self.clock = store, clock

    def open(self, case_id):
        rec = {'case_id': case_id, 'state': 'RECEIVED', 'version': 1, 'claimed_by': None, 'proposed_by': None, 'advisory': None, 'history': []}
        self.store.put_if_version(case_id, rec, 0); return rec

    def apply(self, case_id, action, actor, expected_version, data=None):
        rec = self.store.get(case_id)
        if not rec: raise Invalid('unknown case')
        if rec['version'] != expected_version: raise Conflict('stale version')
        key = (rec['state'], action)
        if key not in TRANSITIONS: raise Denied('transition not allowed')
        nxt, types = TRANSITIONS[key]
        atype = actor.get('type')
        if atype not in types: raise Denied('actor type not permitted')
        if atype == 'human' and actor.get('role') not in HUMAN_ROLES: raise Denied('role not permitted')
        who = actor.get('id')
        if not who: raise Denied('actor id required')
        # separation of duties
        if action == 'claim': rec['claimed_by'] = who
        elif action in ('approve', 'request_info', 'propose_deny'):
            if who != rec['claimed_by']: raise Denied('only the claiming reviewer may act')
            if action == 'propose_deny': rec['proposed_by'] = who
        elif action in ('confirm_deny', 'reject_deny'):
            if actor.get('role') != 'medical_director': raise Denied('medical director required')
            if who in (rec['claimed_by'], rec['proposed_by']): raise Denied('independent reviewer required')
        if action == 'advise':
            adv = data or {}
            if set(adv) != {'recommendation', 'policy_id'}: raise Invalid('advisory shape')
            rec['advisory'] = {'recommendation': adv['recommendation'], 'policy_id': adv['policy_id']}
        rec['history'].append({'from': rec['state'], 'action': action, 'actor': who, 'type': atype, 'at': round(self.clock(), 3)})
        rec['state'], rec['version'] = nxt, rec['version'] + 1
        self.store.put_if_version(case_id, rec, expected_version)
        return rec


class ApprovalService:
    """Single-use, expiring, args-bound approvals for risky tool calls. Approver must be a different human."""
    def __init__(self, clock=time.time, ttl=900): self.clock, self.ttl, self.items = clock, ttl, {}

    def request(self, tool, args_hash, requester, case_id):
        aid = secrets.token_hex(8)
        self.items[aid] = {'tool': tool, 'args_hash': args_hash, 'requester': requester, 'case_id': case_id, 'status': 'PENDING', 'exp': self.clock() + self.ttl}
        return aid

    def approve(self, aid, approver):
        it = self.items.get(aid)
        if not it or it['status'] != 'PENDING' or self.clock() >= it['exp']: raise Denied('approval unavailable')
        if approver.get('type') != 'human' or approver.get('role') not in HUMAN_ROLES or approver.get('id') == it['requester']: raise Denied('approver not independent')
        it['status'], it['approver'] = 'APPROVED', approver['id']

    def consume(self, aid, tool, args_hash, principal, case_id):
        it = self.items.get(aid)
        if not it or it['status'] != 'APPROVED' or self.clock() >= it['exp']: raise Denied('approval invalid')
        if (it['tool'], it['args_hash'], it['requester'], it['case_id']) != (tool, args_hash, principal, case_id): raise Denied('approval does not match action')
        it['status'] = 'CONSUMED'
