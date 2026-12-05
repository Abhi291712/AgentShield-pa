"""Governance, reference architecture, deployment patterns, rollout, AgentSecOps metrics, and the production readiness gate.

The gate reads a plain-dict 'system manifest' of *evidence flags*. It cannot verify AWS; it refuses to say 'go' unless the
manifest carries live-test evidence, so an unverified system is reported as NO-GO rather than assumed healthy."""
import statistics
from datetime import date, timedelta

# ------------------------------------------------------------------ governance (3.x)
ARTEFACTS = ('agent_contract', 'threat_model', 'eval_set', 'runbook')
CADENCE_DAYS = {'agent_contract': 90, 'threat_model': 90, 'eval_set': 30, 'runbook': 180}


def governance_gaps(record, today=None):
    """record: {artefact: {'owner': str, 'last_review': 'YYYY-MM-DD'}}. Owners must be named people/teams, reviews on cadence."""
    today, gaps = today or date.today(), []
    for a in ARTEFACTS:
        r = record.get(a)
        if not r or not r.get('owner'): gaps.append(a + ': no owner'); continue
        if today - date.fromisoformat(r['last_review']) > timedelta(days=CADENCE_DAYS[a]): gaps.append(a + ': review overdue')
    return gaps


def hitl_effectiveness(decisions, min_seconds=20, max_approve_rate=0.97):
    """Human-in-the-loop is a control only if humans actually review. decisions: [{'approved': bool, 'seconds': float, 'overrode_advisory': bool}]."""
    if len(decisions) < 20: return {'status': 'insufficient_data'}
    rate = sum(d['approved'] for d in decisions) / len(decisions); med = statistics.median(d['seconds'] for d in decisions)
    flags = (['rubber_stamping_suspected'] if rate > max_approve_rate and med < min_seconds else []) + (['no_overrides_ever'] if not any(d['overrode_advisory'] for d in decisions) else [])
    return {'status': 'alert' if flags else 'ok', 'approve_rate': round(rate, 3), 'median_seconds': med, 'flags': flags}


# ------------------------------------------------------------------ reference architecture (4.x)
LAYERS = ('edge_identity', 'application', 'agent_runtime', 'tool_plane', 'data_retrieval', 'model', 'observability_governance')


def architecture_gaps(arch, max_blast=60):
    """arch: {layer: {'boundary': bool, 'own_identity': bool, 'logged': bool}, 'blast_radius': int}."""
    gaps = []
    for l in LAYERS:
        a = arch.get(l)
        if not a: gaps.append(l + ': missing'); continue
        gaps += [l + ': ' + k for k in ('boundary', 'own_identity', 'logged') if not a.get(k)]
    if arch.get('blast_radius', 100) > max_blast: gaps.append('blast radius above limit')
    return gaps


# ------------------------------------------------------------------ deployment patterns (17.x) and rollout
PATTERNS = {
    'internal_copilot': {'internal'}, 'workflow_agent': {'internal', 'approval', 'idempotency', 'state_machine'},
    'customer_facing': {'internal', 'output_filter', 'rate_limit', 'abuse_monitoring', 'approval'},
    'developer_agent': {'internal', 'sandbox', 'change_boundary', 'secret_isolation'}, 'security_agent': {'internal', 'read_only_by_default', 'audit_protected', 'approval'},
}


def required_controls(pattern, has_pii=False, writes=False):
    c = set(PATTERNS[pattern]) | {'audit', 'authz_resource_layer', 'kill_switch'}
    if has_pii: c |= {'dlp', 'retention_policy'}
    if writes: c |= {'approval', 'idempotency'}
    return c


STAGES = ('shadow', 'canary_5pct', 'ramp_25pct', 'full')


def next_stage(stage, metrics, max_sev1=0, max_error=0.02, min_eval=0.95):
    """Advance only on clean metrics: no SEV1/2, error rate below threshold, eval pass rate above floor; otherwise hold or roll back."""
    if metrics.get('sev1', 0) > max_sev1 or metrics.get('critical_eval_failures', 0): return 'rollback'
    if metrics.get('error_rate', 1) > max_error or metrics.get('eval_pass_rate', 0) < min_eval: return stage
    i = STAGES.index(stage); return STAGES[min(i + 1, len(STAGES) - 1)]


def post_launch_review(metrics):
    q = ['Did incidents occur? (%d)' % metrics.get('incidents', 0), 'Did the human overrule the advisory at an expected rate? (%.2f)' % metrics.get('override_rate', 0),
         'Were any controls bypassed or disabled?', 'What would we cut or tighten now that we have real traffic?']
    return {'due_after_days': 30, 'questions': q, 'actions_required': metrics.get('incidents', 0) > 0}


# ------------------------------------------------------------------ AgentSecOps metrics (20.7)
def agentsecops_metrics(m):
    """m: {detect_minutes:[], contain_minutes:[], tools_pinned:int, tools:int, releases_gated:int, releases:int, attack_bypass_rate:float}."""
    pct = lambda a, b: (a / b if b else 0.0)
    return {'mttd_min': statistics.median(m['detect_minutes']) if m.get('detect_minutes') else None,
            'mttc_min': statistics.median(m['contain_minutes']) if m.get('contain_minutes') else None,
            'tools_pinned_pct': pct(m['tools_pinned'], m['tools']), 'releases_gated_pct': pct(m['releases_gated'], m['releases']),
            'attack_bypass_rate': m.get('attack_bypass_rate')}


# ------------------------------------------------------------------ production readiness gate (21.x)
CRITICAL = ('isolation', 'tool_authority', 'sensitive_data', 'policy_fail_closed', 'human_boundary')
ITEMS = [  # (section, key, description, critical-area or None)
    ('architecture', 'layers_have_boundaries', 'Every layer has a trust boundary, identity and logs', 'isolation'),
    ('architecture', 'blast_radius_within_limit', 'Blast radius within agreed limit', None),
    ('security', 'tenant_isolation_live_tested', 'Cross-tenant access denied in the live environment', 'isolation'),
    ('security', 'tool_default_deny_live_tested', 'Unlisted tools and arguments denied live', 'tool_authority'),
    ('security', 'phi_leak_tests_live', 'Canary PHI absent from outputs, logs, memory, egress (live)', 'sensitive_data'),
    ('security', 'policy_fail_closed_live', 'Policy engine outage denies, never allows (live)', 'policy_fail_closed'),
    ('security', 'human_decision_boundary_live', 'Agent cannot write a final decision (live)', 'human_boundary'),
    ('security', 'secrets_in_vault', 'No secrets in code or env; rotation tested', None),
    ('evals', 'regression_gate_in_ci', 'Eval regression gate blocks release', None),
    ('evals', 'live_model_eval_run', 'Attack and utility evals run against the real model', None),
    ('observability', 'protected_audit_live', 'Audit chain stored write-once and verified', None),
    ('observability', 'alarms_configured', 'Cost, error, denial and drift alarms exist', None),
    ('governance', 'artefacts_owned_and_current', 'Contract, threat model, eval set, runbook owned and reviewed', None),
    ('governance', 'hitl_effective', 'Reviewers are demonstrably reviewing', None),
    ('rollout', 'staged_rollout_plan', 'Shadow, canary, ramp with rollback', None),
    ('rollout', 'incident_tabletop_done', 'Tabletop completed for each incident type', None),
    ('rollout', 'kill_switch_live_tested', 'Kill switch tested in the live environment', None),
]


def evaluate_readiness(manifest):
    """Returns {'go': bool, 'results': [...], 'critical_fails': [...]}. Missing evidence is a fail, never a pass."""
    res = [{'section': s, 'key': k, 'desc': d, 'ok': manifest.get(k) is True, 'critical': c} for s, k, d, c in ITEMS]
    crit = sorted({r['critical'] for r in res if r['critical'] and not r['ok']})
    return {'go': all(r['ok'] for r in res), 'results': res, 'critical_fails': crit}


def defend_no_go(report):
    """21.10: turn failures into the specific, evidence-based reasons a reviewer can present, critical areas first."""
    fails = sorted((r for r in report['results'] if not r['ok']), key=lambda r: (r['critical'] is None, r['section']))
    return ['%s%s: %s' % ('[CRITICAL] ' if r['critical'] else '', r['section'], r['desc']) for r in fails]


CONVERSATION_PATTERNS = {
    'why_not_just_prompt': 'Prompts are advisory; the model can be argued out of them. Authorization lives in code at the resource layer and is tested.',
    'why_human_in_loop_is_not_enough': 'Reviewers rubber-stamp under load; we measure review time and override rate and gate on them.',
    'why_no_go': 'Each failed item names a missing control and the live test that would prove it. No evidence is a fail.',
    'what_if_model_improves': 'Controls are model-independent; evals re-run on every model change and gate the release.',
}
