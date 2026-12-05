"""Regenerate docs/coverage.csv and docs/master-test-checklist.md baselines from PASSING tests only.

Run from the repository root:  python tools/gen_coverage.py
A section is credited only if at least one test tagged @covers('<section>') passes. Nothing here claims AWS validation."""
import collections, csv, pathlib, re, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests')); sys.path.insert(0, str(ROOT / 'src'))

CODE = {'Guardrails': 'guardrails.py', 'Audit': 'audit.py', 'Observability': 'observability.py', 'Identity': 'identity.py', 'PolicyEngine': 'policy.py', 'Contracts': 'policy.py',
        'Dispatching': 'mcp.py', 'Registration': 'mcp.py', 'Validation': 'mcp.py', 'Sandboxing': 'mcp.py', 'Flow': 'workflow.py', 'Reliability': 'reliability.py',
        'AgentMemory': 'memory.py', 'Retrieval': 'rag.py', 'Evals': 'evals.py', 'IncidentResponse': 'incident.py', 'Delivery': 'delivery.py', 'Readiness': 'readiness.py',
        'Pipeline': 'pipeline.py', 'Docs': 'docs/', 'AgentTests': 'agent.py', 'Tests': 'core.py'}
PROCESS_CHAPTERS = {'3', '14', '16', '17', '21'}   # organisational practices: we ship supporting tooling, not the practice itself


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
            for s in getattr(fn, '_covers', ()): covered[s].append((t.id().split('.', 1)[1], CODE.get(cls, '?')))
    return passed, covered


def main():
    passed, covered = collect()
    rows = list(csv.DictReader(open(ROOT / 'docs/coverage.csv', encoding='utf-8')))
    base = {r['Section']: r for r in rows}
    out, counts = [], collections.Counter()
    for r in rows:
        s, ch = r['Section'], r['Section'].split('.')[0]; hits = covered.get(s, [])
        if hits:
            mods = sorted({m for _, m in hits}); kind = 'Documented (artifact present, structure tested)' if all(m == 'docs/' for _, m in hits) else 'Process support implemented locally' if ch in PROCESS_CHAPTERS else 'Implemented locally'
            status = '%s — %d passing test(s); code: %s; AWS live validation pending' % (kind, len(hits), ', '.join(mods)); counts['implemented'] += 1
        else:
            status = 'Backlog — no executable control or passing test'; counts['backlog'] += 1
        out.append({**{k: r[k] for k in ('Section', 'Chapter', 'Title', 'Proposed module')}, 'Status': status, 'Tests': '; '.join(t for t, _ in hits)})
    with open(ROOT / 'docs/coverage.csv', 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=['Section', 'Chapter', 'Title', 'Proposed module', 'Status', 'Tests']); w.writeheader(); w.writerows(out)
    # ---- checklist
    p = ROOT / 'docs/master-test-checklist.md'; text = p.read_text(encoding='utf-8')
    new = {r['Section']: r for r in out}
    def sub(m):
        sec = m.group(1); r = new.get(sec)
        if not r: return m.group(0)
        tests = r['Tests'] or 'none'
        return m.group(0).split('  - Baseline:')[0] + '  - Baseline: %s\n  - Local tests (pass offline): %s\n' % (r['Status'], tests)
    text = re.sub(r'- \[ \] \*\*([0-9.]+) — [^\n]*\n  - Baseline:[^\n]*\n', sub, text)
    head = ('## Status and use\n- 21 chapters / 172 section-level requirements, indexed from the supplied Securing Enterprise AI Agents study companion.\n'
            '- %d sections have executable local controls with passing tests; %d remain backlog. Zero sections are verified end-to-end on AWS.\n'
            '- %d local deterministic unit tests passed. AWS deployment and live tests have NOT been performed; every box below stays unchecked until live evidence is recorded.\n'
            % (counts['implemented'], counts['backlog'], len(passed)))
    text = re.sub(r'## Status and use\n(?:- [^\n]*\n)+', lambda m: head + '- This is a validation plan plus offline controls, not 172 executed AWS tests. Scenarios are starting points; some require design review rather than automated tests.\n- Use an isolated AWS sandbox, non-production identities and synthetic data. Run `python -m unittest discover -s tests -v` first; see README for SAM deploy.\n- Record actual result, evidence link, owner, date and Pass/Fail/Blocked/N/A (with justification) for each item. Never treat missing controls as passes.\n', text, count=1)
    ids = '\n'.join('- [x] `%s` — local pass only; live equivalent unverified.' % i.split('.', 1)[1] for i in sorted(passed))
    text = re.sub(r'## Current executable unit tests\n.*?(?=\n## Full guide coverage)', lambda m: '## Current executable unit tests\n' + ids + '\n', text, flags=re.S)
    p.write_text(text, encoding='utf-8')
    print('tests passed: %d | sections implemented locally: %d | backlog: %d' % (len(passed), counts['implemented'], counts['backlog']))
    return counts


if __name__ == '__main__': main()
