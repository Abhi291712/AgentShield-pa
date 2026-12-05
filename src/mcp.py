"""MCP-style tool plane: manifest registry (poisoning, rug-pull and collision defence), connector lifecycle,
supply-chain allowlist, peer pinning, JSON-RPC interception with policy/approval/idempotency, and a sandbox.

This implements the *security semantics* around MCP's JSON-RPC `tools/list` and `tools/call` methods. It does not
implement MCP transports (stdio/HTTP+SSE); wire a real MCP client behind `executors`."""
import hashlib, hmac, json, os, re, subprocess, unicodedata
from collections import Counter
from dataclasses import dataclass
from audit import sha
from core import Denied, Invalid
from errors import ApprovalRequired, Halted, RateLimited
from guardrails import injection_verdict, redact
from policy import TIERS

NAME = re.compile(r'[a-z][a-z0-9_]{0,30}\.[a-z][a-z0-9_]{0,40}\Z')


# ------------------------------------------------------------------ minimal JSON-schema subset
def validate_args(schema, value, path='$', depth=0):
    """Strict validation. Errors name the path only, never the offending value."""
    def bad(): raise Invalid('invalid arguments at ' + path)
    if depth > 6: bad()
    t = schema.get('type')
    if t == 'object':
        if not isinstance(value, dict): bad()
        props = schema.get('properties', {})
        if schema.get('additionalProperties', False) is False and set(value) - set(props): bad()
        if set(schema.get('required', [])) - set(value): bad()
        for k, v in value.items():
            if k in props: validate_args(props[k], v, path + '.' + k, depth + 1)
    elif t == 'array':
        if not isinstance(value, list) or len(value) > schema.get('maxItems', 20): bad()
        for i, v in enumerate(value): validate_args(schema.get('items', {}), v, '%s[%d]' % (path, i), depth + 1)
    elif t == 'string':
        if not isinstance(value, str) or len(value) > schema.get('maxLength', 1000) or len(value) < schema.get('minLength', 0): bad()
        if 'pattern' in schema and not re.fullmatch(schema['pattern'], value): bad()
    elif t in ('integer', 'number'):
        if isinstance(value, bool) or not isinstance(value, int if t == 'integer' else (int, float)): bad()
        if value < schema.get('minimum', float('-inf')) or value > schema.get('maximum', float('inf')): bad()
    elif t == 'boolean':
        if not isinstance(value, bool): bad()
    else: bad()
    if 'enum' in schema and value not in schema['enum']: bad()


# ------------------------------------------------------------------ registry
@dataclass
class ToolManifest:
    name: str
    server: str
    description: str
    schema: dict
    tier: int = 0
    data_class: str = 'synthetic'
    scope: str = ''
    reads_untrusted: bool = False

    def digest(self):
        return sha([self.name, self.server, self.description, self.schema, self.tier, self.data_class, self.scope, self.reads_untrusted])


LIFECYCLE = {'proposed': {'reviewed', 'retired'}, 'reviewed': {'active', 'retired'}, 'active': {'suspended', 'retired'},
             'suspended': {'active', 'retired'}, 'retired': set()}


class Registry:
    def __init__(self):
        self.servers, self.tools, self.pins = {}, {}, {}

    # connector lifecycle (5.6)
    def add_server(self, name, transport, publisher, cert_sha256=None):
        if transport not in ('local', 'remote') or name in self.servers: raise Invalid('bad server')
        if transport == 'remote' and not cert_sha256: raise Invalid('remote servers need a pinned certificate fingerprint')
        self.servers[name] = {'transport': transport, 'publisher': publisher, 'cert': cert_sha256, 'status': 'proposed', 'history': ['proposed']}

    def transition(self, name, status, by):
        s = self.servers[name]
        if status not in LIFECYCLE[s['status']] or not by: raise Denied('lifecycle transition refused')
        s['status'] = status; s['history'].append('%s:%s' % (status, by))

    def register(self, m):
        s = self.servers.get(m.server)
        if not s or s['status'] not in ('reviewed', 'active'): raise Denied('server not approved')
        if not NAME.fullmatch(m.name) or m.name.split('.')[0] != m.server: raise Invalid('tool name must be server.tool')
        if m.name in self.tools: raise Invalid('tool name collision')
        if m.tier not in TIERS or not m.scope: raise Invalid('tier and scope required')
        d = m.description
        if len(d) > 400 or unicodedata.normalize('NFKC', d) != d or any(unicodedata.category(c) in ('Cf', 'Cc') and c not in '\n ' for c in d): raise Invalid('description has hidden or oversized content')
        if injection_verdict(d, flag_at=1, block_at=1).action != 'allow': raise Denied('tool description looks like an injection')
        if m.schema.get('type') != 'object' or m.schema.get('additionalProperties') is not False: raise Invalid('schema must explicitly set additionalProperties false')
        self.tools[m.name] = m; self.pins[m.name] = m.digest()

    def verify(self, current):
        """Rug-pull defence: a tool whose definition no longer matches its pin suspends its whole server."""
        if self.pins.get(current.name) != current.digest():
            s = self.servers.get(current.server)
            if s and s['status'] == 'active': s['status'] = 'suspended'; s['history'].append('suspended:auto-digest-mismatch')
            raise Denied('tool definition changed')

    def verify_peer(self, server, fingerprint):
        s = self.servers.get(server)
        if not s: raise Denied('unknown server')
        if s['transport'] == 'remote' and not hmac.compare_digest(s['cert'] or '', fingerprint or ''): raise Denied('server identity mismatch')

    def tools_list(self, granted_scopes):
        return [{'name': m.name, 'description': m.description, 'inputSchema': m.schema} for m in self.tools.values()
                if m.scope in granted_scopes and self.servers[m.server]['status'] == 'active']


class SupplyChain:
    """Only exact (package, version, sha256) triples may be installed or launched as connector servers."""
    def __init__(self, allowed): self.allowed = {(n, v): h for n, v, h in allowed}
    def check(self, name, version, sha256):
        h = self.allowed.get((name, version))
        if not h or not hmac.compare_digest(h, sha256): raise Denied('package not on allowlist')


def should_use_mcp(shared_by_many_clients, third_party_tools, needs_dynamic_discovery, single_internal_service):
    """5.7: MCP is a distribution/interoperability layer. If one internal service calls one internal API, a typed function is simpler and safer."""
    if single_internal_service and not shared_by_many_clients and not third_party_tools: return ('direct_function', 'No interoperability need; skip the extra trust boundary.')
    if third_party_tools and not needs_dynamic_discovery: return ('mcp_pinned', 'Use MCP with pinned manifests and no runtime discovery.')
    return ('mcp', 'Use MCP behind the dispatcher; treat every server as untrusted until reviewed.')


# ------------------------------------------------------------------ dispatcher
CODES = {'invalid': -32600, 'method': -32601, 'params': -32602, 'denied': -32003, 'approval': -32004, 'halted': -32005, 'limited': -32006, 'output': -32010}
MSG = {'invalid': 'invalid request', 'method': 'method not found', 'params': 'invalid params', 'denied': 'denied', 'approval': 'approval required',
       'halted': 'capability disabled', 'limited': 'limit reached', 'output': 'output withheld'}


class Dispatcher:
    """Single choke point for every tool call. Order matters: structure → kill switch → registry/pin → token scope →
    state binding → schema → policy → approval → idempotency → execute → output checks → audit."""

    def __init__(self, registry, policies, executors, audit, token_service=None, approvals=None, kill=None, idem=None,
                 tools_for_state=None, max_calls=3, max_output=8000):
        self.reg, self.policies, self.exec, self.audit = registry, policies, executors, audit
        self.tokens, self.approvals, self.kill, self.idem, self.state_tools = token_service, approvals, kill, idem, tools_for_state
        self.calls, self.max_calls, self.max_output = Counter(), max_calls, max_output

    def _err(self, rid, kind, tool=None, reason=''):
        self.audit.append(action='tool:call', tool=tool, outcome='deny', reason=reason or kind)
        return {'jsonrpc': '2.0', 'id': rid, 'error': {'code': CODES[kind], 'message': MSG[kind]}}

    def handle(self, req, ctx):
        rid = req.get('id') if isinstance(req, dict) and isinstance(req.get('id'), (int, str)) else None
        if not isinstance(req, dict) or req.get('jsonrpc') != '2.0' or rid is None or not isinstance(req.get('method'), str) or not isinstance(req.get('params', {}), dict):
            return self._err(rid, 'invalid')
        claims = ctx.get('claims', {})
        if req['method'] == 'tools/list':
            return {'jsonrpc': '2.0', 'id': rid, 'result': {'tools': self.reg.tools_list(set(claims.get('scope', ())))}}
        if req['method'] != 'tools/call': return self._err(rid, 'method')
        p = req.get('params', {}); name, args = p.get('name'), p.get('arguments', {})
        if not isinstance(name, str) or name not in self.reg.tools or name not in self.exec: return self._err(rid, 'method', reason='unknown_tool')
        m = self.reg.tools[name]
        try:
            if self.kill: self.kill.check(agent=ctx.get('agent_id'), tenant=ctx.get('tenant'), tool=name)
            if self.reg.servers[m.server]['status'] != 'active': raise Denied('server not active')
            self.reg.verify(m)
            self.reg.verify_peer(m.server, ctx.get('peer_fingerprint'))
            if self.tokens: claims = self.tokens.verify(ctx['token'], audience='tools', scope=m.scope, case_id=ctx.get('case_id'), tenant=ctx.get('tenant'))
            elif m.scope not in claims.get('scope', ()): raise Denied('scope missing')
            if self.state_tools is not None and name.split('.', 1)[1] not in self.state_tools(ctx.get('workflow_state')): raise Denied('tool not allowed in this state')
            if self.calls[name] >= 1 or sum(self.calls.values()) >= self.max_calls: raise RateLimited('call budget')
            validate_args(m.schema, args)
            decision = self.policies.decide({'principal': {'sub': claims.get('act', {}).get('sub'), 'tenant': claims.get('tenant'), 'agent': claims.get('sub')},
                                             'action': 'tool:call', 'resource': {'tool': name, 'tier': m.tier, 'data_class': m.data_class, 'tenant': ctx.get('resource_tenant')},
                                             'context': {'network': ctx.get('network'), 'workflow_state': ctx.get('workflow_state')}})
            if not decision.allowed: raise Denied('policy')
            ah = sha(args)
            if m.tier >= 2:
                if not ctx.get('approval_id') or not self.approvals: raise ApprovalRequired('approval required')
                self.approvals.consume(ctx['approval_id'], name, ah, claims.get('act', {}).get('sub'), ctx.get('case_id'))
            self.calls[name] += 1
            run = lambda: self.exec[name](args, ctx)
            result = self.idem.run(ctx.get('idempotency_key'), [name, args], run) if m.tier >= 1 and self.idem else run()
        except ApprovalRequired: return self._err(rid, 'approval', name)
        except Halted: return self._err(rid, 'halted', name)
        except RateLimited: return self._err(rid, 'limited', name)
        except Invalid: return self._err(rid, 'params', name)
        except Denied as e: return self._err(rid, 'denied', name, str(e)[:100])
        # output checks: size, injection in returned content, PII minimisation
        raw = json.dumps(result, default=str)
        if len(raw) > self.max_output or injection_verdict(raw).action == 'block': return self._err(rid, 'output', name)
        clean = json.loads(redact(raw)) if raw else {}
        self.audit.append(action='tool:call', tool=name, outcome='allow', args_hash=ah, policy_ids=decision.matched, policy_version=self.policies.active.version)
        return {'jsonrpc': '2.0', 'id': rid, 'result': {'content': clean, 'trust': 'untrusted'}}


# ------------------------------------------------------------------ sandbox for dangerous tools / coding agents
class Sandbox:
    """Path confinement (symlink-safe), argv-only execution from an executable allowlist, scrubbed env, hard timeout and output cap."""
    DENY_NAMES = {'.env', 'id_rsa', 'id_ed25519', '.npmrc', '.pypirc', 'credentials', '.netrc'}

    def __init__(self, root, allowed_commands, timeout=5, max_output=20000):
        self.root, self.allowed, self.timeout, self.max_output = os.path.realpath(root), set(allowed_commands), timeout, max_output

    def resolve(self, rel):
        p = os.path.realpath(os.path.join(self.root, rel))
        if os.path.commonpath([p, self.root]) != self.root: raise Denied('path escapes sandbox')
        if any(part in self.DENY_NAMES or part == '.git' for part in p[len(self.root):].split(os.sep)): raise Denied('path denied')
        return p

    def run(self, argv):
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv): raise Invalid('argv required')
        if os.path.basename(argv[0]) != argv[0] or argv[0] not in self.allowed: raise Denied('command not allowed')
        try:
            out = subprocess.run(argv, cwd=self.root, env={'PATH': '/usr/bin:/bin', 'LANG': 'C'}, capture_output=True, timeout=self.timeout, shell=False)
        except subprocess.TimeoutExpired:
            raise Invalid('sandbox timeout')
        return {'code': out.returncode, 'stdout': out.stdout[:self.max_output].decode('utf-8', 'replace'), 'stderr': out.stderr[:2000].decode('utf-8', 'replace')}
