"""Secure delivery for AI-assisted code: secret and vulnerability scanning, dependency pinning, agent change boundaries,
repo-context filtering, ADRs, release gate, and delivery metrics. Build-time half of AgentSecOps."""
import ast, fnmatch, re, statistics
from core import Denied, Invalid

# ------------------------------------------------------------------ secrets (15.1)
_SECRETS = [('aws_access_key', re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b')), ('private_key', re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')),
            ('jwt', re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}')),
            ('generic_secret', re.compile(r'''(?i)\b(?:api[_-]?key|secret|passwd|password|token)\b\s*[:=]\s*['"][^'"\s]{12,}['"]'''))]


def scan_secrets(files):
    """files: {path: text}. Returns [(path, line, rule)] — never the secret itself."""
    out = []
    for path, text in files.items():
        for n, line in enumerate(text.splitlines(), 1):
            for rule, rx in _SECRETS:
                if rx.search(line): out.append((path, n, rule))
    return out


SECRET_MANAGEMENT = {  # 15.1.1-15.1.4 as testable rules
    'no_secrets_in_repo': lambda f: not scan_secrets(f['files']),
    'env_files_ignored': lambda f: '.env' in f.get('gitignore', ''),
    'rotation_days_max_90': lambda f: f.get('rotation_days', 999) <= 90,
    'rolling_rotation_two_keys': lambda f: f.get('keys_accepted_during_rotation', 1) >= 2,
}


def check_secret_management(facts): return [k for k, fn in SECRET_MANAGEMENT.items() if not fn(facts)]


# ------------------------------------------------------------------ vulnerable patterns (15.3)
def scan_python(source, path='<src>'):
    """AST-based; catches patterns AI assistants frequently emit."""
    try: tree = ast.parse(source)
    except SyntaxError: return [(path, 0, 'syntax_error')]
    out = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            name = ast.unparse(n.func)
            if name in ('eval', 'exec', 'os.system', 'pickle.loads', 'pickle.load', 'marshal.loads'): out.append((path, n.lineno, name))
            if name == 'yaml.load' and not any(k.arg == 'Loader' for k in n.keywords): out.append((path, n.lineno, 'yaml.load_unsafe'))
            for k in n.keywords:
                if k.arg == 'shell' and isinstance(k.value, ast.Constant) and k.value.value is True: out.append((path, n.lineno, 'shell=True'))
                if k.arg == 'verify' and isinstance(k.value, ast.Constant) and k.value.value is False: out.append((path, n.lineno, 'tls_verify_off'))
            if name.endswith('hashlib.md5') or name == 'md5': pass  # md5 acceptable for non-security hashing; reviewed case by case
    return out


# ------------------------------------------------------------------ dependencies (15.2)
_REQ = re.compile(r'^([A-Za-z0-9_.\-]+)==([0-9][^\s;#]*)')


def check_requirements(text, allowed=None):
    """Every dependency exact-pinned (and on the allowlist if given). Returns problems."""
    problems = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith('#') or s.startswith('--'): continue
        m = _REQ.match(s)
        if not m: problems.append('unpinned: ' + s.split()[0][:40]); continue
        if allowed is not None and m.group(1).lower() not in allowed: problems.append('not allowlisted: ' + m.group(1))
    return problems


# ------------------------------------------------------------------ agent change boundary (14.x, 15.4-15.6)
PROTECTED = ['.github/workflows/*', 'template.yaml', 'src/policies/*', 'src/policy.py', 'src/identity.py', 'requirements*.txt', '*.tf', 'iam/*', 'CODEOWNERS']
CONTEXT_DENY = ['.env', '*.pem', '*id_rsa*', '*.key', '.aws/*', 'secrets/*', '*.tfstate']


def context_allowed(path): return not any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch(path.split('/')[-1], p) for p in CONTEXT_DENY)


def plan_check(plan, max_files=8, max_lines=400):
    """Task planning (14.3): an agent change plan must be small, enumerated, and exclude protected paths unless flagged."""
    issues = []
    if len(plan['files']) > max_files: issues.append('too many files')
    if plan.get('lines', 0) > max_lines: issues.append('too many lines')
    issues += ['protected path: ' + f for f in plan['files'] if any(fnmatch.fnmatch(f, p) for p in PROTECTED)]
    issues += ['context denied: ' + f for f in plan['files'] if not context_allowed(f)]
    return issues


def review_decision(change, approvals):
    """change: {author_type: human|agent, author, files:[{path,added,removed}], tests_changed: bool}; approvals: [{id, role}].
    Agent output never merges itself; protected paths need a security owner; source changes need accompanying tests."""
    need, blockers = [], []
    humans = [a for a in approvals if a['id'] != change['author']]
    if not humans: blockers.append('independent human approval required')
    paths = [f['path'] for f in change['files']]
    if any(fnmatch.fnmatch(p, g) for p in paths for g in PROTECTED) and not any(a['role'] == 'security' for a in humans): blockers.append('security owner approval required')
    if any(p.startswith('src/') for p in paths) and not change.get('tests_changed'): blockers.append('source change without tests')
    if change['author_type'] == 'agent' and sum(f['added'] + f['removed'] for f in change['files']) > 600: blockers.append('diff too large for agent change')
    return (not blockers), blockers


def test_adequacy(tests_source):
    """14.5: generated tests can be a blind spot. Require negative assertions, not only happy paths."""
    tree = ast.parse(tests_source)
    raises = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func).endswith(('assertRaises', 'raises')))
    tests = sum(1 for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith('test'))
    return tests > 0 and raises / tests >= 0.3


# ------------------------------------------------------------------ ADRs and pipeline (16.x)
ADR_FIELDS = ('title', 'status', 'context', 'decision', 'consequences', 'threats', 'owner')


def validate_adr(adr):
    missing = [f for f in ADR_FIELDS if not adr.get(f)]
    if adr.get('status') not in ('proposed', 'accepted', 'superseded'): missing.append('status_value')
    return missing


class ReleaseGate:
    """Ordered named checks; any failure blocks. Output is the evidence a reviewer needs to defend a go/no-go."""
    def __init__(self): self.checks = []
    def add(self, name, fn, blocking=True): self.checks.append((name, fn, blocking))
    def run(self, ctx):
        results, blockers = [], []
        for name, fn, blocking in self.checks:
            try: ok, detail = fn(ctx)
            except Exception as e: ok, detail = False, 'check error: ' + type(e).__name__
            results.append({'check': name, 'ok': ok, 'detail': detail})
            if not ok and blocking: blockers.append(name)
        return {'go': not blockers, 'blockers': blockers, 'results': results}


def standard_gate():
    g = ReleaseGate()
    g.add('secrets', lambda c: (not scan_secrets(c['files']), 'no secrets' if not scan_secrets(c['files']) else 'secret-like strings found'))
    g.add('vulnerable_patterns', lambda c: (not [f for p, s in c['files'].items() if p.endswith('.py') for f in scan_python(s, p)], 'AST scan'))
    g.add('dependencies_pinned', lambda c: (not check_requirements(c.get('requirements', '')), 'pins'))
    g.add('unit_tests', lambda c: (c.get('tests_passed', False), 'tests'))
    g.add('eval_gate', lambda c: (c.get('eval_gate_ok', False), 'regression gate'))
    g.add('adr', lambda c: (not validate_adr(c.get('adr', {})), 'ADR complete'))
    g.add('review', lambda c: review_decision(c['change'], c.get('approvals', [])) if 'change' in c else (False, 'no change record'))
    return g


# ------------------------------------------------------------------ metrics (14.7, 16.5)
def delivery_metrics(changes):
    """changes: [{lead_hours, passed_gates: bool, failed_in_prod: bool, escaped_vuln: bool, reviewed: bool}].
    'Productivity' counts only changes that passed gates and were reviewed, so speed cannot be gamed by skipping controls."""
    if not changes: return {}
    n = len(changes); good = [c for c in changes if c['passed_gates'] and c['reviewed']]
    return {'throughput_governed': len(good) / n, 'change_failure_rate': sum(c['failed_in_prod'] for c in changes) / n,
            'escaped_vulns_per_100': 100 * sum(c['escaped_vuln'] for c in changes) / n, 'median_lead_hours': statistics.median(c['lead_hours'] for c in changes),
            'review_coverage': sum(c['reviewed'] for c in changes) / n}


# ------------------------------------------------------------------ vibe-to-secure hardening (16.7), remediation (20.5)
HARDENING_STEPS = ['inventory_ai_generated_code', 'add_tests_with_negative_cases', 'pin_dependencies', 'remove_secrets_to_vault', 'add_authz_at_resource_layer',
                   'add_input_validation', 'add_audit_logging', 'add_ci_gate', 'threat_model', 'security_review']


def hardening_plan(done): return [s for s in HARDENING_STEPS if s not in set(done)]


AUTO_FIX = {'dependency_pin_bump', 'secret_rotation', 'tls_verify_on', 'lint_security_rule'}
HUMAN_ONLY = {'authorization_logic', 'policy_change', 'data_flow_change', 'iam_change', 'prompt_change'}


def remediation_mode(finding_type):
    """20.5: auto-remediate only mechanical, verifiable fixes, and still through the normal review gate; never authz/IAM/policy."""
    if finding_type in HUMAN_ONLY: return 'human_only'
    return 'auto_pr_with_review' if finding_type in AUTO_FIX else 'human_triage'
