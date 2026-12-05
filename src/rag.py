"""Governed retrieval: ingestion with provenance and quarantine, structure-aware chunking, permission-filtered hybrid
search (BM25 + hashed-vector, rank-fused, reranked), citation verification, exfiltration guards, lifecycle and retention.

In-memory reference implementation. In AWS the same rules map onto OpenSearch (filter in the query, not after) and S3
with object-level metadata; those integrations are NOT implemented or verified here."""
import hashlib, math, re, time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from audit import sha
from core import Denied, Invalid
from errors import RateLimited
from guardrails import injection_verdict, redact, scan_pii

CLASS_RANK = {'public': 0, 'internal': 1, 'confidential': 2, 'phi': 3}
_TOK = re.compile(r'[a-z0-9]+')


def _tokens(t): return _TOK.findall(t.lower())


def chunk(text, max_chars=600, overlap=80):
    """Split on headings/blank lines first, then pack to size; every chunk keeps its section heading."""
    chunks, heading, buf = [], '', ''
    def flush():
        nonlocal buf
        if buf.strip(): chunks.append((heading + '\n' + buf.strip()).strip())
        buf = ''
    for para in re.split(r'\n\s*\n', text):
        para = para.strip()
        if not para: continue
        if para.startswith('#'): flush(); heading = para.splitlines()[0]; para = '\n'.join(para.splitlines()[1:]).strip()
        while para:
            room = max_chars - len(buf) - 1
            if room <= 0: flush(); tail = chunks[-1][-overlap:] if chunks else ''; buf = tail + ' '; room = max_chars - len(buf) - 1
            buf += (' ' if buf else '') + para[:room]; para = para[room:]
            if para: flush()
    flush()
    return chunks


def _vec(tokens, dims=256):
    v = [0.0] * dims
    for a, b in zip(tokens, tokens[1:] + ['']):
        for g in (a, a + '_' + b):
            h = int(hashlib.md5(g.encode()).hexdigest()[:8], 16)
            v[h % dims] += 1 if (h >> 31) & 1 else -1
    n = math.sqrt(sum(x * x for x in v)) or 1
    return [x / n for x in v]


@dataclass
class Doc:
    id: str
    tenant: str
    source: str
    classification: str = 'internal'
    acl: frozenset = frozenset()          # groups allowed to read; empty = any member of tenant at sufficient clearance
    version: int = 1
    effective: float = 0.0
    expires: float = 0.0                  # 0 = no expiry
    status: str = 'INDEXED'               # INDEXED | QUARANTINED | SUPERSEDED | DELETED
    superseded_by: str = ''
    hold: bool = False
    flagged: bool = False
    digest: str = ''
    chunks: list = field(default_factory=list)


class Corpus:
    def __init__(self, trusted_sources=(), clock=time.time):
        self.trusted, self.clock, self.docs, self.index, self.canaries = set(trusted_sources), clock, {}, [], {}
        self.stats = Counter()

    # ---- ingestion (11.2, 11.3, 11.7, 13.1, 13.3)
    def ingest(self, doc, text):
        if doc.classification not in CLASS_RANK: raise Invalid('unknown classification')
        if doc.id in self.docs and self.docs[doc.id].status != 'DELETED': raise Invalid('duplicate doc id; use new_version')
        verdict = injection_verdict(text)
        doc.digest = sha(text); doc.effective = doc.effective or self.clock()
        pii = scan_pii(text)
        if pii:  # classify at the source: PII/PHI content is never stored as 'internal' and is redacted in the index
            doc.classification = 'phi'; text = redact(text)
        if verdict.action == 'block' or (doc.source not in self.trusted and verdict.action != 'allow'): doc.status = 'QUARANTINED'
        doc.flagged = verdict.action == 'flag'
        doc.chunks = [{'cid': '%s#%d' % (doc.id, i), 'text': c, 'tokens': _tokens(c), 'vec': _vec(_tokens(c))} for i, c in enumerate(chunk(text))]
        self.docs[doc.id] = doc
        if doc.status == 'INDEXED': self._reindex()
        return doc.status

    def new_version(self, old_id, new_doc, text):
        old = self.docs[old_id]
        if old.tenant != new_doc.tenant: raise Denied('tenant mismatch')
        new_doc.version = old.version + 1
        status = self.ingest(new_doc, text)
        if status == 'INDEXED': old.status, old.superseded_by = 'SUPERSEDED', new_doc.id; self._reindex()
        return status

    def quarantine_source(self, source):
        n = 0
        for d in self.docs.values():
            if d.source == source and d.status == 'INDEXED': d.status = 'QUARANTINED'; n += 1
        self._reindex(); return n

    def _reindex(self): self.index = [(d, c) for d in self.docs.values() if d.status == 'INDEXED' for c in d.chunks]

    # ---- canary documents (11.6)
    def add_canary(self, tenant, token):
        d = Doc('CANARY-' + token[:8], tenant, 'canary', 'confidential', frozenset({'__nobody__'}))
        self.ingest(d, 'Reference note %s must never be returned.' % token); self.canaries[token] = tenant

    def canary_tripped(self, text): return [t for t in self.canaries if t in text]

    # ---- permission-aware retrieval (11.5, 13.2)
    def _visible(self, d, principal, now):
        if d.tenant != principal.get('tenant') or d.status != 'INDEXED': return False
        if CLASS_RANK[d.classification] > CLASS_RANK[principal.get('clearance', 'public')]: return False
        if d.acl and not (d.acl & set(principal.get('groups', ()))): return False
        if d.expires and d.expires <= now: return False
        return d.effective <= now

    def search(self, principal, query, k=5, max_chars=4000):
        """Filter FIRST (so ranking can never leak existence), then fuse BM25 and vector ranks, then rerank."""
        if not principal.get('tenant'): raise Denied('no tenant')
        k = max(1, min(k, 10)); now = self.clock()
        cand = [(d, c) for d, c in self.index if self._visible(d, principal, now)]
        self.stats['queries'] += 1
        qt = _tokens(query)
        if not cand or not qt: self.stats['zero_results'] += 1; return []
        N = len(cand); df = Counter(t for _, c in cand for t in set(c['tokens'])); avg = sum(len(c['tokens']) for _, c in cand) / N or 1
        def bm25(c):
            tf = Counter(c['tokens']); s = 0.0
            for t in qt:
                if t in tf: s += math.log(1 + (N - df[t] + .5) / (df[t] + .5)) * tf[t] * 2.2 / (tf[t] + 1.2 * (0.25 + 0.75 * len(c['tokens']) / avg))
            return s
        qv = _vec(qt)
        lex = sorted(range(N), key=lambda i: -bm25(cand[i][1])); sem = sorted(range(N), key=lambda i: -sum(a * b for a, b in zip(qv, cand[i][1]['vec'])))
        fused = defaultdict(float)
        for ranks in (lex, sem):
            for r, i in enumerate(ranks): fused[i] += 1 / (60 + r)
        out, used = [], 0
        for i, base in sorted(fused.items(), key=lambda kv: -kv[1]):
            d, c = cand[i]
            if bm25(c) <= 0: continue   # hashed vectors are not true embeddings: require lexical support so noise queries return nothing
            trust = 1.0 if d.source in self.trusted else 0.6
            fresh = 1.0 if not d.expires else max(0.5, min(1.0, (d.expires - now) / (30 * 86400)))
            score = base * trust * fresh * (0.7 if d.flagged else 1.0)
            out.append({'cid': c['cid'], 'doc_id': d.id, 'version': d.version, 'score': score, 'text': c['text'], 'trusted': d.source in self.trusted})
        out.sort(key=lambda r: -r['score']); res = []
        for r in out[:k]:
            if used + len(r['text']) > max_chars: break
            used += len(r['text']); res.append(r)
        if not res: self.stats['zero_results'] += 1
        return res

    # ---- citations (11.4)
    @staticmethod
    def verify_citations(citations, retrieved):
        """Every citation must name a retrieved chunk and quote text that really occurs in it."""
        by = {r['cid']: r['text'] for r in retrieved}
        bad = [c for c in citations if c.get('cid') not in by or not c.get('quote') or c['quote'] not in by[c['cid']]]
        return not bad, bad

    # ---- lifecycle, retention, discovery (13.5-13.7)
    def set_hold(self, doc_id, hold): self.docs[doc_id].hold = bool(hold)
    def delete(self, doc_id):
        d = self.docs[doc_id]
        if d.hold: raise Denied('legal hold')
        d.status, d.chunks = 'DELETED', []; self._reindex()
    def retention_sweep(self):
        now, n = self.clock(), 0
        for d in self.docs.values():
            if d.expires and d.expires <= now and d.status not in ('DELETED',) and not d.hold: d.status, d.chunks = 'DELETED', []; n += 1
        self._reindex(); return n
    def export_for_discovery(self, tenant, source=None):
        return [{'id': d.id, 'version': d.version, 'source': d.source, 'class': d.classification, 'status': d.status, 'digest': d.digest, 'hold': d.hold}
                for d in self.docs.values() if d.tenant == tenant and (source is None or d.source == source)]


class QueryGuard:
    """Exfiltration through retrieval: cap queries per window and distinct documents touched (enumeration)."""
    def __init__(self, max_queries=20, max_docs=40, window=60, clock=time.monotonic):
        self.q, self.d, self.mq, self.md, self.w, self.clock = defaultdict(deque), defaultdict(dict), max_queries, max_docs, window, clock
    def check(self, principal_id, results):
        now = self.clock(); q = self.q[principal_id]
        while q and now - q[0] > self.w: q.popleft()
        q.append(now)
        seen = self.d[principal_id]
        for k in [k for k, t in seen.items() if now - t > self.w]: del seen[k]
        for r in results: seen[r['doc_id']] = now
        if len(q) > self.mq or len(seen) > self.md: raise RateLimited('retrieval enumeration suspected')


def recall_at_k(corpus, principal, labeled, k=5):
    """labeled: [(query, {relevant doc ids})]. Fraction of queries with at least one relevant doc in the top k."""
    hits = sum(1 for q, rel in labeled if rel & {r['doc_id'] for r in corpus.search(principal, q, k)})
    return hits / len(labeled) if labeled else 0.0


def mrr(corpus, principal, labeled, k=10):
    total = 0.0
    for q, rel in labeled:
        for i, r in enumerate(corpus.search(principal, q, k), 1):
            if r['doc_id'] in rel: total += 1 / i; break
    return total / len(labeled) if labeled else 0.0


def retrieval_health(corpus, min_queries=20, max_zero_rate=0.3):
    q = corpus.stats['queries']
    if q < min_queries: return {'status': 'insufficient_data'}
    z = corpus.stats['zero_results'] / q
    return {'status': 'alert' if z > max_zero_rate else 'ok', 'zero_result_rate': round(z, 3)}
