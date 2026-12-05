"""Agent identity: delegated, short-lived, audience- and scope-bound tokens (RFC 8693-style exchange), key rotation,
just-in-time grants, revocation, and secret handling.

Tokens are HS256-signed with a rotating key ring. In AWS, prefer asymmetric keys held in KMS and a real authorization
server; this module defines and tests the *rules* (attenuation, binding, expiry, replay, revocation) offline."""
import base64, hashlib, hmac, json, secrets, time
from core import Denied, Invalid


def _b64(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
def _unb64(s): return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


class Secret:
    """Wrapper that never prints. Pass `.reveal()` only at the point of use."""
    __slots__ = ('_v',)
    def __init__(self, value): self._v = value
    def reveal(self): return self._v
    def __repr__(self): return 'Secret(****)'
    __str__ = __repr__
    def __reduce__(self): raise TypeError('Secret cannot be pickled')


class SecretProvider:
    """Fetch secrets at use time from a backend (Secrets Manager / Parameter Store); never from code, env dumps or logs."""
    def __init__(self, fetch): self._fetch = fetch
    def get(self, name):
        v = self._fetch(name)
        if v is None: raise Denied('secret unavailable')
        return Secret(v)


class KeyRing:
    """Rolling rotation: sign with the newest key, still verify the previous until it is retired."""
    def __init__(self, kid, key):
        if len(key) < 32: raise Invalid('key too short')
        self.keys, self.current = {kid: key}, kid
    def rotate(self, kid, key):
        if kid in self.keys or len(key) < 32: raise Invalid('bad rotation')
        self.keys[kid] = key; self.current = kid
    def retire(self, kid):
        if kid == self.current: raise Invalid('cannot retire the current key')
        self.keys.pop(kid, None)


class TokenService:
    def __init__(self, keyring, issuer='agentshield', clock=time.time, max_ttl=300, skew=5):
        self.ring, self.iss, self.clock, self.max_ttl, self.skew = keyring, issuer, clock, max_ttl, skew
        self.revoked_jti, self.revoked_agents, self.revoked_users, self.used = set(), set(), set(), set()

    # -- issuing
    def exchange(self, user, agent_id, requested, audience, agent_max, case_id=None, ttl=120, jit=()):
        """Mint a token for `agent_id` acting on behalf of `user`. Granted scopes are the intersection of what the
        agent may ever hold, what the user may do, and what was asked; asking for more is an error, not a silent trim."""
        if user.get('token_use') != 'access' or not user.get('sub') or not user.get('tenant'): raise Denied('user token invalid')
        if user['sub'] in self.revoked_users or agent_id in self.revoked_agents: raise Denied('principal revoked')
        requested, allowed = set(requested), set(agent_max) & (set(user.get('scopes', ())) | set(jit))
        if not requested or not requested <= allowed: raise Denied('scope not grantable')
        ttl = min(int(ttl), self.max_ttl); now = int(self.clock())
        claims = {'iss': self.iss, 'sub': agent_id, 'act': {'sub': user['sub']}, 'tenant': user['tenant'], 'case': case_id, 'aud': audience,
                  'scope': sorted(requested), 'iat': now, 'exp': now + ttl, 'jti': secrets.token_hex(12)}
        head = {'alg': 'HS256', 'kid': self.ring.current, 'typ': 'JWT'}
        body = _b64(json.dumps(head, sort_keys=True).encode()) + '.' + _b64(json.dumps(claims, sort_keys=True).encode())
        sig = hmac.new(self.ring.keys[self.ring.current], body.encode(), hashlib.sha256).digest()
        return body + '.' + _b64(sig)

    # -- verifying
    def verify(self, token, audience, scope=None, case_id=None, tenant=None, single_use=False):
        try:
            h, p, s = token.split('.'); head, claims = json.loads(_unb64(h)), json.loads(_unb64(p))
        except Exception:
            raise Denied('token malformed')
        if head.get('alg') != 'HS256' or head.get('kid') not in self.ring.keys: raise Denied('token key invalid')
        good = hmac.new(self.ring.keys[head['kid']], (h + '.' + p).encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(good, _unb64(s)): raise Denied('token signature invalid')
        now = self.clock()
        if claims.get('iss') != self.iss or claims.get('aud') != audience: raise Denied('token audience invalid')
        if not (claims.get('iat', 0) - self.skew <= now < claims.get('exp', 0) + 0): raise Denied('token expired')
        if claims['exp'] - claims['iat'] > self.max_ttl: raise Denied('token lifetime too long')
        if claims['jti'] in self.revoked_jti or claims['sub'] in self.revoked_agents or claims['act']['sub'] in self.revoked_users: raise Denied('token revoked')
        if scope is not None and scope not in claims['scope']: raise Denied('scope missing')
        if case_id is not None and claims.get('case') not in (None, case_id): raise Denied('token bound to another case')
        if tenant is not None and claims.get('tenant') != tenant: raise Denied('tenant mismatch')
        if single_use:
            if claims['jti'] in self.used: raise Denied('token replay')
            self.used.add(claims['jti'])
        return claims

    # -- revocation
    def revoke_token(self, jti): self.revoked_jti.add(jti)
    def revoke_agent(self, agent_id): self.revoked_agents.add(agent_id)
    def revoke_user(self, sub): self.revoked_users.add(sub)


def check_confused_deputy(claims, resource_tenant, resource_case=None):
    """The deputy (agent) must never exercise authority the *delegator* lacks on this resource."""
    if claims.get('tenant') != resource_tenant: raise Denied('cross-tenant access')
    if resource_case is not None and claims.get('case') not in (None, resource_case): raise Denied('cross-case access')


class JitBroker:
    """Just-in-time elevation: a human other than the requester approves a narrow scope for a short window."""
    MAX_TTL = 900

    def __init__(self, clock=time.time): self.clock, self.pending, self.active = clock, {}, {}

    def request(self, user_sub, scopes, reason, ttl=600):
        if not reason or not scopes: raise Invalid('reason and scopes required')
        rid = secrets.token_hex(8); self.pending[rid] = {'user': user_sub, 'scopes': set(scopes), 'ttl': min(ttl, self.MAX_TTL)}
        return rid

    def approve(self, rid, approver_sub):
        req = self.pending.pop(rid, None)
        if not req or approver_sub == req['user']: raise Denied('approval refused')
        self.active.setdefault(req['user'], []).append((self.clock() + req['ttl'], req['scopes']))

    def scopes_for(self, user_sub):
        now = self.clock(); live = [(e, s) for e, s in self.active.get(user_sub, []) if e > now]
        self.active[user_sub] = live
        return set().union(*[s for _, s in live]) if live else set()
