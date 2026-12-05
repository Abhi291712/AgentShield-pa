import json, pickle, unittest
from covers import covers
from core import Denied, Invalid
from errors import PolicyError
from identity import KeyRing, TokenService, JitBroker, Secret, SecretProvider, check_confused_deputy, _b64
from policy import PolicySet, PolicyManager, run_policy_tests, AgentContract, Capability, pii_outside_vpn_policy


class Clock:
    t = 1000.0
    def __call__(self): return self.t


USER = {'sub': 'u1', 'tenant': 'a', 'token_use': 'access', 'scopes': ['case:read', 'tool:read']}


class Identity(unittest.TestCase):
    def setUp(self): self.clk = Clock(); self.svc = TokenService(KeyRing('k1', b'x' * 32), clock=self.clk)
    def tok(self, **kw):
        a = dict(user=USER, agent_id='agent1', requested={'tool:read'}, audience='tools', agent_max={'tool:read'}, case_id='PA-001'); a.update(kw)
        return self.svc.exchange(**a)

    @covers('IDN-01', 'IDN-02', 'IDN-03')
    def test_exchange_binds_agent_user_audience_case(self):
        c = self.svc.verify(self.tok(), 'tools', scope='tool:read', case_id='PA-001', tenant='a')
        self.assertEqual((c['sub'], c['act']['sub'], c['aud'], c['case']), ('agent1', 'u1', 'tools', 'PA-001'))

    @covers('IDN-04', 'IDN-01')
    def test_scope_is_intersection_never_widened(self):
        with self.assertRaises(Denied): self.tok(requested={'case:read'})          # user has it, agent may not hold it
        with self.assertRaises(Denied): self.tok(requested={'tool:write'}, agent_max={'tool:write'})  # agent may, user may not
        with self.assertRaises(Denied): self.tok(requested=set())

    @covers('IDN-03', 'IDN-07')
    def test_audience_expiry_and_ttl_cap(self):
        t = self.tok(ttl=99999)
        with self.assertRaises(Denied): self.svc.verify(t, 'other')
        c = self.svc.verify(t, 'tools'); self.assertEqual(c['exp'] - c['iat'], 300)
        self.clk.t += 301
        with self.assertRaises(Denied): self.svc.verify(t, 'tools')

    @covers('IDN-03')
    def test_tamper_and_alg_none_rejected(self):
        h, p, s = self.tok().split('.')
        with self.assertRaises(Denied): self.svc.verify(h + '.' + p[:-2] + 'xx.' + s, 'tools')
        none = _b64(json.dumps({'alg': 'none', 'kid': 'k1'}).encode())
        with self.assertRaises(Denied): self.svc.verify(none + '.' + p + '.', 'tools')
        with self.assertRaises(Denied): self.svc.verify('garbage', 'tools')

    @covers('IDN-05', 'IDN-07')
    def test_single_use_replay_rejected(self):
        t = self.tok(); self.svc.verify(t, 'tools', single_use=True)
        with self.assertRaises(Denied): self.svc.verify(t, 'tools', single_use=True)

    @covers('IDN-07')
    def test_revocation_by_token_agent_user(self):
        for rev in (lambda t, c: self.svc.revoke_token(c['jti']), lambda t, c: self.svc.revoke_agent('agent1'), lambda t, c: self.svc.revoke_user('u1')):
            svc = TokenService(KeyRing('k1', b'x' * 32), clock=self.clk); self.svc = svc
            t = self.tok(); rev(t, svc.verify(t, 'tools'))
            with self.assertRaises(Denied): svc.verify(t, 'tools')

    @covers('IDN-06', 'SEC-04')
    def test_rolling_key_rotation(self):
        t = self.tok(); self.svc.ring.rotate('k2', b'y' * 32)
        self.svc.verify(t, 'tools')                                   # old token still valid during roll
        self.assertEqual(self.svc.verify(self.tok(), 'tools')['sub'], 'agent1')
        with self.assertRaises(Invalid): self.svc.ring.retire('k2')
        self.svc.ring.retire('k1')
        with self.assertRaises(Denied): self.svc.verify(t, 'tools')  # old key retired
        with self.assertRaises(Invalid): KeyRing('k', b'short')

    @covers('IDN-01', 'FAIL-03')
    def test_case_and_tenant_binding_and_confused_deputy(self):
        c = self.svc.verify(self.tok(), 'tools')
        with self.assertRaises(Denied): self.svc.verify(self.tok(), 'tools', case_id='PA-002')
        with self.assertRaises(Denied): self.svc.verify(self.tok(), 'tools', tenant='b')
        with self.assertRaises(Denied): check_confused_deputy(c, 'b')
        with self.assertRaises(Denied): check_confused_deputy(c, 'a', 'PA-009')
        check_confused_deputy(c, 'a', 'PA-001')

    @covers('IDN-05')
    def test_just_in_time_access(self):
        j = JitBroker(clock=self.clk); rid = j.request('u1', {'tool:write'}, 'urgent fix', ttl=99999)
        with self.assertRaises(Denied): j.approve(rid, 'u1')              # no self-approval
        rid = j.request('u1', {'tool:write'}, 'urgent fix'); j.approve(rid, 'boss')
        self.assertEqual(j.scopes_for('u1'), {'tool:write'})
        t = self.svc.exchange(USER, 'agent1', {'tool:write'}, 'tools', {'tool:write'}, jit=j.scopes_for('u1'))
        self.assertIn('tool:write', self.svc.verify(t, 'tools')['scope'])
        self.clk.t += 1000; self.assertEqual(j.scopes_for('u1'), set())
        with self.assertRaises(Invalid): j.request('u1', set(), '')

    @covers('IDN-06', 'SEC-02', 'SEC-03')
    def test_secrets_never_print_or_pickle(self):
        s = SecretProvider(lambda n: 'hunter2hunter2').get('db'); self.assertNotIn('hunter2', repr(s) + str(s) + json.dumps({'s': str(s)}))
        self.assertEqual(s.reveal(), 'hunter2hunter2')
        with self.assertRaises(TypeError): pickle.dumps(s)
        with self.assertRaises(Denied): SecretProvider(lambda n: None).get('x')


def req(action='tool:call', tenant='a', rtenant='a', cls='phi', net='vpn'):
    return {'principal': {'tenant': tenant}, 'action': action, 'resource': {'tenant': rtenant, 'data_class': cls}, 'context': {'network': net}}


class PolicyEngine(unittest.TestCase):
    @covers('POL-01', 'POL-02', 'POL-03', 'POL-08', 'TOOL-02')
    def test_default_deny_and_permit(self):
        p = pii_outside_vpn_policy()
        self.assertTrue(p.evaluate(req()).allowed)
        self.assertEqual(p.evaluate(req(action='tool:write')).reason, 'default_deny')
        self.assertEqual(p.evaluate(req(tenant='b')).reason, 'default_deny')

    @covers('POL-07')
    def test_pii_tool_from_outside_vpn_forbidden_and_missing_context_fails_closed(self):
        p = pii_outside_vpn_policy()
        self.assertEqual(p.evaluate(req(net='public')).reason, 'forbidden')
        r = req(); del r['context']['network']; self.assertFalse(p.evaluate(r).allowed)
        self.assertTrue(p.evaluate(req(cls='synthetic', net='public')).allowed)

    @covers('POL-04', 'POL-05', 'POL-08')
    def test_forbid_overrides_permit_and_type_errors_do_not_grant(self):
        ps = PolicySet([{'id': 'p', 'effect': 'permit', 'owner': 'o', 'description': 'd', 'actions': '*'},
                        {'id': 'f', 'effect': 'forbid', 'owner': 'o', 'description': 'd', 'actions': '*', 'when': {'eq': ['resource.x', 1]}}], 'v1')
        self.assertTrue(ps.evaluate({'action': 'a', 'resource': {'x': 2}}).allowed); self.assertFalse(ps.evaluate({'action': 'a', 'resource': {'x': 1}}).allowed)
        ps2 = PolicySet([{'id': 'p', 'effect': 'permit', 'owner': 'o', 'description': 'd', 'actions': '*', 'when': {'lt': ['resource.x', 5]}}], 'v1')
        self.assertFalse(ps2.evaluate({'action': 'a', 'resource': {'x': 'str'}}).allowed)

    @covers('POL-11', 'POL-09')
    def test_invalid_policy_rejected_at_load(self):
        ok = {'id': 'p', 'effect': 'permit', 'owner': 'o', 'description': 'd', 'actions': '*'}
        for bad in ({**ok, 'effect': 'allow'}, {**ok, 'owner': ''}, {**ok, 'actions': []}, {**ok, 'when': {'bogus': ['a', 1]}}, {**ok, 'when': {'eq': 'x'}}):
            with self.assertRaises(PolicyError): PolicySet([bad], 'v')
        with self.assertRaises(PolicyError): PolicySet([ok, ok], 'v')
        deep = {'eq': ['a', 1]}
        for _ in range(8): deep = {'not': deep}
        with self.assertRaises(PolicyError): PolicySet([{**ok, 'when': deep}], 'v')

    @covers('POL-09', 'POL-10')
    def test_versioned_rollout_shadow_promote_rollback(self):
        tests = [{'name': 'vpn ok', 'request': req(), 'expect': True}, {'name': 'public denied', 'request': req(net='public'), 'expect': False}]
        mgr = PolicyManager(pii_outside_vpn_policy(), tests)
        loose = PolicySet([{'id': 'all', 'effect': 'permit', 'owner': 'o', 'description': 'd', 'actions': '*'}], 'v2')
        with self.assertRaises(PolicyError): mgr.stage(loose)                                    # fails its tests
        cand = PolicySet(pii_outside_vpn_policy().policies + [{'id': 'extra', 'effect': 'permit', 'owner': 'o', 'description': 'd', 'actions': ['tool:write']}], 'v2')
        mgr.stage(cand); mgr.decide(req(action='tool:write'))                                    # candidate would allow; active denies
        self.assertEqual(len(mgr.diffs), 1)
        with self.assertRaises(PolicyError): mgr.promote('sec')
        mgr.promote('sec', max_diffs=1); self.assertEqual(mgr.active.version, 'v2')
        mgr.rollback(); self.assertEqual(mgr.active.version, 'demo-1')
        with self.assertRaises(PolicyError): mgr.promote('')

    @covers('POL-10', 'OBS-04')
    def test_policy_digest_changes_with_content(self):
        a = pii_outside_vpn_policy(); b = PolicySet(a.policies[:1], 'x'); self.assertNotEqual(a.digest, b.digest)


class Contracts(unittest.TestCase):
    def good(self): return AgentContract('a1', 'secops', 'advise', [Capability('read_case', 0, 'phi', False, 1, 'tool:read'), Capability('write_note', 1, 'internal', False, 1, 'tool:note')])

    @covers('TOOL-09', 'TOOL-10', 'TOOL-03')
    def test_contract_valid_and_matrix(self):
        c = self.good(); self.assertEqual(c.validate(), []); m = c.matrix(); self.assertEqual(m[0]['tier'], 'read'); self.assertEqual(m[1]['tier'], 'write_reversible')

    @covers('TOOL-03', 'TOOL-10')
    def test_irreversible_without_approval_and_missing_scope_flagged(self):
        c = self.good(); c.capabilities.append(Capability('issue_auth', 2, 'phi', False, 1, '')); issues = ' '.join(c.validate())
        self.assertIn('must require approval', issues); self.assertIn('scope required', issues)

    @covers('TOOL-03', 'ARCH-03', 'AUTH-03')
    def test_lethal_trifecta_and_blast_radius(self):
        c = self.good(); base = c.blast_radius()
        c.capabilities += [Capability('read_web', 0, 'synthetic', False, 1, 'tool:web', reads_untrusted=True), Capability('send_email', 3, 'internal', True, 1, 'tool:mail')]
        self.assertTrue(c.lethal_trifecta()); self.assertTrue(any('trifecta' in i for i in c.validate())); self.assertGreater(c.blast_radius(), base)

    @covers('AUTH-02', 'TOOL-01')
    def test_four_authorities_are_enumerable_per_capability(self):
        self.assertEqual({r['tier'] for r in self.good().matrix()}, {'read', 'write_reversible'})


if __name__ == '__main__': unittest.main()
