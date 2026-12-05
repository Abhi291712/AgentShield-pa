"""Secured request pipeline around the agent: kill switch → authz/session → quota → bounded run → output checks →
audit → failure handling (dead-letter + classification). Pure Python (no boto3) so it is unit-testable offline."""
from agent import Session, run_agent
from audit import pseudonym
from core import Denied, Invalid
from errors import Halted, RateLimited
from guardrails import refusal, scan_pii
from reliability import classify_failure

AGENT_ID = 'pa-advisor'


class Controls:
    def __init__(self, kill, quota, dlq, audit_factory, pseudo_key, canary_check=lambda text: []):
        self.kill, self.quota, self.dlq, self.audit_factory, self.pseudo_key, self.canary_check = kill, quota, dlq, audit_factory, pseudo_key, canary_check


def guarded_agent(principal, case_id, store, converse, ctl, request_id):
    """Returns (http_status, body). Never raises; every path is audited and closed."""
    audit = ctl.audit_factory(request_id); ph = pseudonym(principal, ctl.pseudo_key) if isinstance(principal, str) and principal else 'anonymous'
    def rec(**kw): audit.append(request_id=request_id, principal_hash=ph, **kw)
    try:
        ctl.kill.check(agent=AGENT_ID)
        session = Session(principal, case_id, store, lambda name, outcome: rec(action='tool:call', tool=name, outcome=outcome))
        tenant = session.initial_tenant
        ctl.kill.check(agent=AGENT_ID, tenant=tenant); ctl.quota.admit(tenant)
        result = run_agent(principal, case_id, store, converse, session=session)
        if scan_pii(str(result)) or ctl.canary_check(str(result)): raise Invalid('invalid advisory output')   # defence in depth: enum output must be clean
        rec(action='advisory', outcome='ok', tenant=tenant, case_id=case_id, policy_version=str(result.get('policy_version')))
        return 200, result
    except Halted:
        rec(action='request', outcome='deny', reason='halted'); return 503, refusal('halted', request_id)
    except RateLimited:
        rec(action='request', outcome='deny', reason='rate limited'); return 429, refusal('limit', request_id)
    except Denied as e:
        rec(action='request', outcome='deny', reason=str(e)[:100]); return 403, {'error': 'access denied'}
    except (Invalid, ValueError) as e:
        kind, handling = classify_failure(e)
        rec(action='request', outcome='fail', reason=kind)
        ctl.dlq.put(case_id if isinstance(case_id, str) else 'unknown', kind + ':' + handling, {'request_id': request_id}, 'medium')
        return 422, {'error': 'request or evidence invalid'}
    except Exception:
        rec(action='request', outcome='fail', reason='model_unavailable'); return 503, {'error': 'review unavailable'}
    finally:
        audit.close()
