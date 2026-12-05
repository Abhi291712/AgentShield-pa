"""Synthetic prior authorization security starter; not a clinical decision system."""
import re, json

class Denied(Exception): pass
class Invalid(Exception): pass

CASE = re.compile(r'PA-[0-9]{3,12}\Z')
POLICY = re.compile(r'POL-[A-Z0-9-]{1,40}\Z')


def review(principal, case_id, store, model):
    if not isinstance(principal, str) or not principal:
        raise Denied('authentication required')
    if not isinstance(case_id, str) or not CASE.fullmatch(case_id):
        raise Invalid('invalid case ID')
    # Membership is obtained from a server-side source, never the request or model.
    grant = store.grant(principal, case_id)
    if not grant or grant.get('active') is not True or grant.get('role') not in {'reviewer','medical_director'}:
        raise Denied('case not authorized')
    case = store.case(case_id)
    if not case or case.get('tenant') != grant.get('tenant') or not grant.get('tenant'):
        raise Denied('case not authorized')
    policy_id = case.get('policy_id')
    if not isinstance(policy_id, str) or not POLICY.fullmatch(policy_id):
        raise Invalid('policy reference invalid')
    policy = store.policy(grant['tenant'], policy_id)
    if not policy or policy.get('tenant') != grant['tenant'] or policy.get('id') != policy_id or policy.get('active') is not True:
        raise Denied('policy not authorized')
    # Only explicitly allowed synthetic fields enter the model. No names or member IDs.
    evidence = {'case': {'procedure': case.get('procedure'), 'clinical_summary': case.get('clinical_summary')},
                'policy': {'id': policy_id, 'version': policy.get('version'), 'criteria': policy.get('criteria')}}
    payload = json.dumps(evidence)
    if len(payload) > 12000: raise Invalid('evidence budget exceeded')
    result = model(payload)
    # No free-text model output or tool calls exposed; no model-directed writes exist.
    if not isinstance(result, dict) or set(result) != {'recommendation','policy_id'} or result['recommendation'] not in ('REVIEW_ELIGIBILITY','REQUEST_INFORMATION','ESCALATE') or result['policy_id'] != policy_id:
        raise Invalid('invalid advisory output')
    return {'recommendation':result['recommendation'], 'policy_id':policy_id, 'policy_version':policy.get('version'), 'status':'HUMAN_REVIEW_REQUIRED'}
