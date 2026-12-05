import unittest
from covers import covers
from audit import AuditLog, verify
from core import Denied
from incident import StoreKillSwitch, KillSwitch
from pipeline import guarded_agent, Controls
from reliability import TenantQuota, DeadLetterQueue
from test_core import Store
from test_agent import tool, final
from agent import TOOLS

KEY = b'k' * 32


class Rig:
    def __init__(self, kill=None, quota=None):
        self.store = Store(); self.store.c['claim_summary'] = 'Synthetic claim'; self.logs = []
        def factory(rid): a = AuditLog(KEY, rid); self.logs.append(a); return a
        self.dlq = DeadLetterQueue(); self.ctl = Controls(kill or KillSwitch(), quota or TenantQuota(), self.dlq, factory, KEY, canary_check=lambda t: ['x'] if 'CANARY' in t else [])
    def run(self, seq, principal='user', case='PA-001'):
        it = iter(seq); return guarded_agent(principal, case, self.store, lambda *_: next(it), self.ctl, 'req-1')
    def full(self, rec='ESCALATE'): return [tool(n, str(i)) for i, n in enumerate(sorted(TOOLS))] + [final(rec)]


class Pipeline(unittest.TestCase):
    @covers('ARCH-04', 'OBS-01', 'FAIL-07')
    def test_success_is_audited_with_valid_chain_and_no_raw_ids(self):
        r = Rig(); code, body = r.run(r.full()); self.assertEqual((code, body['status']), (200, 'HUMAN_REVIEW_REQUIRED'))
        ok, why = verify(r.logs[0].entries, KEY); self.assertTrue(ok, why); self.assertNotIn('user', str(r.logs[0].entries).replace('tool:call', ''))
        self.assertEqual([e['event'].get('tool') for e in r.logs[0].entries if e['event'].get('tool')], sorted(TOOLS))

    @covers('FAIL-03', 'FAIL-07', 'INC-03')
    def test_unauthorized_is_403_and_audited(self):
        r = Rig(); r.store.g = None; code, _ = r.run(r.full()); self.assertEqual(code, 403); self.assertEqual(r.logs[0].entries[-2]['event']['outcome'], 'deny')

    @covers('INC-04', 'SECOPS-03')
    def test_kill_switch_returns_503_before_any_data_read(self):
        ks = KillSwitch(); ks.engage('global', None, 'ops', 'incident'); r = Rig(kill=ks); code, body = r.run(r.full())
        self.assertEqual((code, body['code']), (503, 'halted')); self.assertEqual(r.store.reads, 0)
        ks2 = KillSwitch(); ks2.engage('tenant', 'a', 'ops', 'incident'); self.assertEqual(Rig(kill=ks2).run(Rig().full())[0], 503)

    @covers('REL-07', 'FAIL-06')
    def test_quota_returns_429(self):
        r = Rig(quota=TenantQuota(rps=0.0001, burst=1)); self.assertEqual(r.run(r.full())[0], 200); self.assertEqual(r.run(r.full())[0], 429)

    @covers('REL-08', 'REL-09', 'FAIL-05')
    def test_invalid_output_goes_to_dead_letter_queue_with_classification(self):
        r = Rig(); code, _ = r.run([final()]); self.assertEqual(code, 422); self.assertEqual(len(r.dlq.items), 1); self.assertIn('invalid_output', r.dlq.items[0]['reason'])

    @covers('FAIL-02', 'RAGS-06')
    def test_canary_in_result_is_blocked_even_if_validation_passed(self):
        r = Rig(); r.ctl.canary_check = lambda t: ['leak']; code, _ = r.run(r.full()); self.assertEqual(code, 422); self.assertEqual(len(r.dlq.items), 1)

    @covers('INC-04', 'FAIL-07')
    def test_store_backed_kill_switch_fails_closed(self):
        items = {('CONTROL', 'KILL#tenant#a'): {'by': 'ops'}}; ks = StoreKillSwitch(lambda pk, sk: items.get((pk, sk)))
        ks.check(agent='x', tenant='b')
        with self.assertRaises(Exception) as cm: ks.check(tenant='a')
        self.assertEqual(type(cm.exception).__name__, 'Halted')
        def boom(pk, sk): raise RuntimeError()
        with self.assertRaises(Exception) as cm: StoreKillSwitch(boom).check(agent='x')
        self.assertEqual(type(cm.exception).__name__, 'Halted')


if __name__ == '__main__': unittest.main()
