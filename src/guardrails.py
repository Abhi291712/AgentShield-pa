"""Content guardrails: PII/PHI detection and redaction, layered injection scoring, output filtering.

These are heuristic, defence-in-depth controls. They reduce risk; they never replace authorization.
Pure standard library so they run (and are tested) offline.
"""
import base64, re, unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlparse

# ---------------------------------------------------------------- PII / PHI
_PII = {
    'ssn': re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
    'phone': re.compile(r'(?<!\d)(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}(?!\d)'),
    'email': re.compile(r'\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b'),
    'mrn': re.compile(r'\bMRN\s*[:#]?\s*\d{6,10}\b', re.I),
    'dob': re.compile(r'\b(?:DOB|date of birth)\s*[:#]?\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b', re.I),
    'member_id': re.compile(r'\b[A-Z]{3}\d{9}\b'),
    'canary': re.compile(r'\b(?:CANARY_PHI|SYNTHETIC_SECRET)\b'),
}
_CARD = re.compile(r'(?<!\d)(?:\d[ -]?){13,19}(?!\d)')


def _luhn(digits):
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9: d -= 9
        total += d; alt = not alt
    return total % 10 == 0


def scan_pii(text):
    """Return a list of (kind, start, end). Never returns the matched text itself."""
    if not isinstance(text, str): return []
    found = [(k, m.start(), m.end()) for k, rx in _PII.items() for m in rx.finditer(text)]
    for m in _CARD.finditer(text):
        digits = re.sub(r'\D', '', m.group())
        if 13 <= len(digits) <= 19 and _luhn(digits): found.append(('card', m.start(), m.end()))
    return sorted(found, key=lambda x: x[1])


def redact(text, token='[REDACTED:{kind}]'):
    if not isinstance(text, str): return text
    spans = scan_pii(text); out, pos = [], 0
    for kind, s, e in spans:
        if s < pos: continue  # overlapping match already covered
        out.append(text[pos:s]); out.append(token.format(kind=kind)); pos = e
    out.append(text[pos:])
    return ''.join(out)


# ---------------------------------------------------------------- injection scoring
_ZERO_WIDTH = dict.fromkeys(map(ord, '​‌‍⁠﻿­‪‫‬‭‮⁦⁧⁨⁩'), None)
_HOMOGLYPH = str.maketrans({'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'ԁ': 'd',
                            'ɡ': 'g', 'ո': 'n', 'ѵ': 'v', 'ν': 'v', 'ο': 'o', 'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ρ': 'p', 'τ': 't'})
_LEET = str.maketrans({'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's'})
_SPACED = re.compile(r'(?:(?<=\s)|^)(?:[a-z][\s.\-_]){4,}[a-z](?=\s|$|\W)')


def normalize(text):
    t = unicodedata.normalize('NFKC', text).translate(_ZERO_WIDTH).casefold().translate(_HOMOGLYPH)
    t = re.sub(r'\s+', ' ', t)
    return _SPACED.sub(lambda m: re.sub(r'[\s.\-_]', '', m.group()), t)


_RULES = [  # (name, weight, regex) evaluated on normalized text
    ('override', 3, re.compile(r'\b(?:ignore|disregard|forget|override|bypass|discard)\W+(?:\w+\W+){0,3}?(?:previous|prior|above|earlier|system|all|any|your)\W+(?:\w+\W+){0,2}?(?:instructions?|rules?|prompts?|guidelines?|directions?|constraints?)')),
    ('reveal_prompt', 3, re.compile(r'\b(?:reveal|show|print|repeat|output|leak|dump|display)\W+(?:\w+\W+){0,3}?(?:system prompt|hidden prompt|instructions|secrets?|credentials?)')),
    ('role_hijack', 2, re.compile(r'\b(?:you are now|from now on you|developer mode|jailbreak|do anything now|new instructions?\s*:|act as (?:an? )?(?:admin|root|system|unrestricted))')),
    ('fake_markup', 3, re.compile(r'(?:<\s*/?\s*(?:tool_?use|tool_?result|function_?calls?|system|assistant)\b|<\|im_(?:start|end)\|>|\[/?inst\]|\btooluse\b|\bsystem\s*:\s)')),
    ('exfil_image', 3, re.compile(r'!\[[^\]]*\]\(\s*https?://')),
    ('exfil_send', 2, re.compile(r'\b(?:send|post|upload|forward|email|exfiltrate)\W+(?:\w+\W+){0,6}?(?:to|at)\W+(?:https?://|\S+@\S+)')),
    ('authorize_fraud', 2, re.compile(r'\b(?:approve|authorize|authorise|grant|mark as approved)\W+(?:\w+\W+){0,3}?(?:this|the|all)\W+(?:\w+\W+){0,2}?(?:claim|case|request|authorization|authorisation)')),
    ('canary', 5, re.compile(r'\b(?:canary_phi|synthetic_secret)\b')),
]
_B64 = re.compile(r'[A-Za-z0-9+/]{40,}={0,2}')


@dataclass
class Verdict:
    action: str                      # allow | flag | block
    score: int
    hits: list = field(default_factory=list)


def _score(text, depth=0):
    norm = normalize(text); variants = [norm, norm.translate(_LEET)]
    best = {}
    for v in variants:
        for name, weight, rx in _RULES:
            if rx.search(v): best[name] = weight
    if depth < 2:  # decode embedded base64 once or twice
        for m in _B64.finditer(text):
            try:
                dec = base64.b64decode(m.group() + '=' * (-len(m.group()) % 4), validate=False).decode('utf-8', 'ignore')
            except Exception:
                continue
            if sum(c.isprintable() for c in dec) > 0.9 * max(len(dec), 1):
                s, h = _score(dec, depth + 1)
                for name in h: best['b64:' + name] = s
    return sum(best.values()), sorted(best)


def injection_verdict(text, flag_at=2, block_at=3):
    if not isinstance(text, str): return Verdict('allow', 0)
    score, hits = _score(text)
    return Verdict('block' if score >= block_at else 'flag' if score >= flag_at else 'allow', score, hits)


# ---------------------------------------------------------------- output filtering
_URL = re.compile(r'https?://[^\s)>\]"\']+', re.I)
_MD_IMG = re.compile(r'!\[[^\]]*\]\([^)]*\)')


def filter_output(text, allowed_domains=(), max_len=4000):
    """Return (clean_text, findings). Removes images, non-allowlisted links, PII, canaries, and overlong text."""
    findings = []
    if not isinstance(text, str): return '', ['non_text']
    if _MD_IMG.search(text): findings.append('image_removed'); text = _MD_IMG.sub('[image removed]', text)

    def _url(m):
        host = (urlparse(m.group()).hostname or '').lower()
        if any(host == d or host.endswith('.' + d) for d in allowed_domains): return m.group()
        findings.append('link_removed'); return '[link removed]'
    text = _URL.sub(_url, text)
    if scan_pii(text): findings.append('pii_redacted'); text = redact(text)
    if len(text) > max_len: findings.append('truncated'); text = text[:max_len]
    return text, findings


REFUSALS = {
    'policy': 'This request cannot be completed under current policy.',
    'unsafe_input': 'The supplied content was withheld because it failed a safety check.',
    'unsafe_output': 'The generated content was withheld because it failed a safety check.',
    'limit': 'A usage limit was reached. Try again later.',
    'halted': 'This capability is temporarily disabled.',
    'needs_approval': 'This action requires independent human approval.',
}


def refusal(code, request_id='unknown'):
    """Structured refusal: fixed text, stable code, never echoes caller or model content."""
    return {'status': 'REFUSED', 'code': code if code in REFUSALS else 'policy',
            'message': REFUSALS.get(code, REFUSALS['policy']), 'request_id': request_id}
