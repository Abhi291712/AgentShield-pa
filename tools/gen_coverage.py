"""Regenerate docs/coverage.csv and docs/validation-checklist.md from PASSING tests only.

Run from the repository root:  python tools/gen_coverage.py
A control is credited only if at least one test tagged @covers('<ID>') passes. Nothing here claims AWS validation.
Output uses LF line endings so the CI diff check is stable on every OS."""
import collections, csv, pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests')); sys.path.insert(0, str(ROOT / 'src')); sys.path.insert(0, str(ROOT / 'tools'))
from controls import CONTROLS, PROCESS_AREAS

CODE = {'Guardrails': 'guardrails.py', 'Audit': 'audit.py', 'Observability': 'observability.py', 'Identity': 'identity.py', 'PolicyEngine': 'policy.py', 'Contracts': 'policy.py',
        'Dispatching': 'mcp.py', 'Registration': 'mcp.py', 'Validation': 'mcp.py', 'Sandboxing': 'mcp.py', 'Flow': 'workflow.py', 'Reliability': 'reliability.py',
        'AgentMemory': 'memory.py', 'Retrieval': 'rag.py', 'Evals': 'evals.py', 'IncidentResponse': 'incident.py', 'Delivery': 'delivery.py', 'Readiness': 'readiness.py',
        'Pipeline': 'pipeline.py', 'Docs': 'docs/', 'AgentTests': 'agent.py', 'Tests': 'core.py'}


def flatten(suite):
    for t in suite:
        if isinstance(t, unittest.TestSuite): yield from flatten(t)
        else: yield t


def collect():
    suite = unittest.defaultTestLoader.discover(str(ROOT / 'tests')); passed, covered = [], collections.defaultdict(list)
    for t in flatten(suite):
        r = unittest.TestResult(); t.run(r)
        if r.wasSuccessful():
            passed.append(t.id())
            fn = getattr(type(t), t._testMethodName); cls = type(t).__name__
            for c in getattr(fn, '_covers', ()): covered[c].append((t.id().split('.', 1)[1], CODE.get(cls, '?')))
    return passed, covered


def main():
    passed, covered = collect(); out, counts = [], collections.Counter()
    known = {c[0] for c in CONTROLS}
    unknown = set(covered) - known
    if unknown: raise SystemExit('tests reference unknown control IDs: %s' % sorted(unknown))
    for cid, area, module in CONTROLS:
        hits = covered.get(cid, [])
        if hits:
            mods = sorted({m for _, m in hits})
            kind = 'Documented (artifact present, structure tested)' if all(m == 'docs/' for _, m in hits) else 'Process support implemented locally' if area in PROCESS_AREAS else 'Implemented locally'
            status = '%s — %d passing test(s); code: %s; AWS live validation pending' % (kind, len(hits), ', '.join(mods)); counts['implemented'] += 1
        else:
            status = 'Backlog — no executable control or passing test'; counts['backlog'] += 1
        out.append({'Control': cid, 'Area': area, 'Owning module': module, 'Status': status, 'Tests': '; '.join(t for t, _ in hits)})
    with open(ROOT / 'docs/coverage.csv', 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=['Control', 'Area', 'Owning module', 'Status', 'Tests'], lineterminator='\n'); w.writeheader(); w.writerows(out)
    L = ['# AgentShield — Security Validation Checklist', 'AWS-first prior-authorization AI agent | v0.3 | synthetic data only.', '', '## Status and use',
         '- %d controls tracked; %d have executable local controls with passing tests, %d are backlog. None is verified end-to-end on AWS.' % (len(CONTROLS), counts['implemented'], counts['backlog']),
         '- %d local deterministic unit tests passed. AWS deployment and live tests have NOT been performed; every box stays unchecked until live evidence is recorded.' % len(passed),
         '- Use an isolated AWS sandbox, non-production identities and synthetic data. Run `python -m unittest discover -s tests -v` first; see README for SAM deploy.',
         '- For each control record the actual result, evidence link, owner, date and Pass/Fail/Blocked/N/A (with justification). Never treat a missing control as a pass.', '',
         '## Executable unit tests'] + ['- [x] `%s` — local pass only; live equivalent unverified.' % i.split('.', 1)[1] for i in sorted(passed)] + ['', '## Controls and live AWS validation']
    area = None
    for r in out:
        if r['Area'] != area: area = r['Area']; L += ['', '### ' + area]
        tests = r['Tests'] or 'none'
        L += ['- [ ] **%s** (%s)' % (r['Control'], r['Owning module']), '  - Offline status: ' + r['Status'], '  - Local tests: ' + tests,
              '  - Live AWS validation: result ____ | evidence ____ | owner ____ | date ____ | Pass / Fail / Blocked / N/A']
    L += ['', '## Release gate', 'No real patient data, no autonomous final authorization, no production deployment. Any critical failure in isolation, tool authority, sensitive data protection, policy fail-closed behavior or the human decision boundary is a no-go.', '']
    (ROOT / 'docs/validation-checklist.md').write_text('\n'.join(L), encoding='utf-8', newline='\n')
    print('tests passed: %d | controls implemented locally: %d | backlog: %d' % (len(passed), counts['implemented'], counts['backlog']))


if __name__ == '__main__': main()
