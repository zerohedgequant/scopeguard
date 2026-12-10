"""Data classification: what is this resource and how sensitive is it?

Layers, cheapest first (blueprint 4.5):
  1. Path rules set by the customer (a glob on the resource URI).
  2. Pattern + checksum detectors on content (Aadhaar, PAN, card, IFSC, UPI, ...),
     plus the country packs in detectors.py (SSN, NINO, IBAN, NRIC, Emirates ID ...)
     for the regions a tenant turns on.
NER (Presidio) and an LLM fallback are later layers, not in the MVP.

Why checksums matter: a 12-digit number is not an Aadhaar. Loan account numbers,
phone numbers with a prefix and invoice IDs are also 12 digits. Aadhaar's last
digit is a Verhoeff check digit, so a random 12-digit number passes only about
1 time in 10. That cuts false positives by ~90% for free.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from .detectors import COUNTRY_IDS, COUNTRY_PHONES, Detector, luhn_valid, normalize_regions
from .sectors import ALL_DETECTORS as SECTOR_DETECTORS
from .sectors import detectors_for

__all__ = ["luhn_valid"]  # re-exported: tests and older code import it from here

RANK = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
LEVELS = list(RANK)


def max_level(*levels: str | None) -> str:
    present = [lvl for lvl in levels if lvl]
    return max(present, key=lambda lvl: RANK[lvl]) if present else "public"


# ---------------------------------------------------------------- Verhoeff (Aadhaar)
_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(digits: str) -> str:
    """Digit to append so the result is Verhoeff-valid (used to make test data)."""
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


# ---------------------------------------------------------------- detectors
AADHAAR_RE = re.compile(r"(?<!\d)([2-9]\d{3})[ -]?(\d{4})[ -]?(\d{4})(?!\d)")
# 4th letter of a PAN is the holder type: P person, C company, H HUF, F firm, ...
PAN_RE = re.compile(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
UPI_RE = re.compile(r"\b[\w.-]{2,64}@(?:ok)?[a-z]{2,20}\b(?!\.)")
PHONE_RE = re.compile(r"(?<!\d)(?:\+91[ -]?)?[6-9]\d{9}(?!\d)")
# Bank/loan account numbers have no checksum, so we need context: digits only
# count when a keyword like "a/c" or "account no" sits right before them.
# "Account no. 50100234567812" -> account. "Invoice 50100234567812" -> not.
ACCOUNT_RE = re.compile(r"(?i)\b(?:a/c|acct|account)(?:\s*(?:no\.?|number|#))?\s*[:.#-]?\s*(\d{9,18})(?!\d)")
SECRET_RES = [
    re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]



def _rx(rx: re.Pattern, ok=lambda m: True, group: int = 0):
    def find(text: str):
        for m in rx.finditer(text):
            if ok(m):
                yield m.start(group), m.end(group)
    return find


def _find_secrets(text: str):
    for rx in SECRET_RES:
        for m in rx.finditer(text):
            yield m.start(), m.end()


def _card_ok(m: re.Match) -> bool:
    digits = re.sub(r"\D", "", m.group())
    return 13 <= len(digits) <= 19 and luhn_valid(digits)


# Every detector, in priority order: when two overlap, the earlier one wins.
# Secrets and checksummed IDs first, generic shapes (email, phone) last.
DETECTORS: list[Detector] = [
    Detector("secret", "global", "restricted", _find_secrets, "pattern"),
    Detector("aadhaar", "in", "restricted",
             _rx(AADHAAR_RE, lambda m: verhoeff_valid("".join(m.groups()))), "checksum"),
    *COUNTRY_IDS,
    Detector("account", "global", "confidential", _rx(ACCOUNT_RE, group=1), "context"),
    Detector("card", "global", "restricted", _rx(CARD_RE, _card_ok), "checksum"),
    Detector("pan", "in", "confidential", _rx(PAN_RE), "structure"),
    Detector("ifsc", "in", "internal", _rx(IFSC_RE), "structure"),
    Detector("email", "global", "confidential", _rx(EMAIL_RE), "pattern"),
    Detector("upi", "in", "confidential", _rx(UPI_RE), "pattern"),
    Detector("phone", "in", "confidential", _rx(PHONE_RE), "pattern"),
    *COUNTRY_PHONES,
]

# What finding each detector produces, and how sensitive that makes the content.
DETECTOR_LEVEL = ({d.kind: d.level for d in SECTOR_DETECTORS} | {d.kind: d.level for d in DETECTORS}
                  | {"person": "confidential"})


@dataclass
class Finding:
    kind: str
    start: int
    end: int


@dataclass
class Classification:
    sensitivity: str = "public"
    tags: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    content_hash: str | None = None
    redacted_snippet: str | None = None


def find_pii(text: str, names: bool = False, regions=None, sectors=None) -> list[Finding]:
    """names=True adds personal-name detection (NER). It is off for access-time
    classification, where a name alone should not raise a file's sensitivity,
    and on for the LLM proxy, where names must not reach the model.

    regions: the tenant's pii_regions, e.g. ["in", "eu"]. None means India only
    (the default for tenants created before regions existed). "global"
    detectors (secrets, cards, IBAN, email, account numbers, +country phones)
    always run.

    sectors: the tenant's sector packs, e.g. ["health", "insurance"] (sectors.py).
    Their detectors run first, so a labelled UAN or IMEI is not reported as an
    Aadhaar or a card. Each still respects regions (ABHA only with "in")."""
    active = normalize_regions(regions)
    found: list[Finding] = []
    taken: list[tuple[int, int]] = []

    def add(kind: str, s: int, e: int) -> None:
        if all(e <= a or s >= b for a, b in taken):
            found.append(Finding(kind, s, e))
            taken.append((s, e))

    for d in [*detectors_for(sectors), *DETECTORS]:
        if d.region in active:
            for s, e in d.find(text):
                add(d.kind, s, e)
    if names:
        from .ner import name_spans
        for st, en in name_spans(text):
            add("person", st, en)
    return sorted(found, key=lambda f: f.start)


def redact(text: str, findings: list[Finding] | None = None) -> str:
    """Replace PII with labels. Aadhaar keeps its last 4 digits (UIDAI masked format)."""
    findings = find_pii(text) if findings is None else findings
    out, pos = [], 0
    for f in findings:
        out.append(text[pos : f.start])
        val = text[f.start : f.end]
        if f.kind == "aadhaar":
            out.append("XXXX-XXXX-" + re.sub(r"\D", "", val)[-4:])
        else:
            out.append(f"[{f.kind.upper()}]")
        pos = f.end
    out.append(text[pos:])
    return "".join(out)


def classify_text(text: str, snippet_len: int = 160, regions=None, sectors=None) -> Classification:
    findings = find_pii(text, regions=regions, sectors=sectors)
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.kind] = counts.get(f.kind, 0) + 1
    level = max_level("public" if not text.strip() else "internal",
                      *(DETECTOR_LEVEL[k] for k in counts))
    snippet = redact(text[: snippet_len * 2], [f for f in findings if f.end <= snippet_len * 2])[:snippet_len]
    return Classification(
        sensitivity=level,
        tags=sorted(counts),
        counts=counts,
        content_hash=hashlib.sha256(text.encode()).hexdigest() if text else None,
        redacted_snippet=snippet or None,
    )


# ---------------------------------------------------------------- URI globs
_glob_cache: dict[str, re.Pattern] = {}


def glob_to_regex(pattern: str) -> re.Pattern:
    """'*' matches within one path segment, '**' matches across segments.

    Python's fnmatch lets '*' cross '/', so a scope of loans://LN-1042/* would
    also match loans://LN-1042/x/../../LN-9999/kyc. Segment-aware globs plus
    rejecting '..' (see policy.suspicious_uri) close that hole.
    """
    rx = _glob_cache.get(pattern)
    if rx is None:
        out, i = [], 0
        while i < len(pattern):
            if pattern.startswith("**", i):
                out.append(".*")
                i += 2
            elif pattern[i] == "*":
                out.append("[^/]*")
                i += 1
            elif pattern[i] == "?":
                out.append("[^/]")
                i += 1
            else:
                out.append(re.escape(pattern[i]))
                i += 1
        rx = re.compile("^" + "".join(out) + "$")
        _glob_cache[pattern] = rx
    return rx


def glob_match(uri: str, pattern: str) -> bool:
    return bool(glob_to_regex(pattern).match(uri))


# ---------------------------------------------------------------- reversible tokenization
PLACEHOLDER_RE = re.compile(r"<([A-Z]+)_(\d+)>")


class Vault:
    """Per-request map between real values and placeholders, kept only in memory.

    The same value always gets the same placeholder within one request, so the
    model can still reason ("<PAN_1> appears in both statements") without ever
    seeing the value. After the reply comes back, restore() swaps them back.
    """

    def __init__(self, min_level: str = "confidential", names: bool = True, regions=None, sectors=None):
        self.names = names
        self.regions = regions
        self.sectors = sectors
        # IFSC codes ("internal") identify a bank branch, not a person, and help
        # the model; only confidential-and-above values are swapped out.
        self.min_level = min_level
        self.by_value: dict[str, str] = {}
        self.by_token: dict[str, str] = {}
        self.counts: dict[str, int] = {}

    def token_for(self, kind: str, value: str) -> str:
        norm = value if kind in ("email", "upi", "person", "secret", "address", "abhaaddr") else re.sub(r"[\s.()-]", "", value)
        key = f"{kind}:{norm}"
        tok = self.by_value.get(key)
        if tok is None:
            n = sum(1 for k in self.by_value if k.startswith(kind + ":")) + 1
            tok = f"<{kind.upper()}_{n}>"
            self.by_value[key] = tok
            self.by_token[tok] = value
        self.counts[kind] = self.counts.get(kind, 0) + 1
        return tok

    def tokenize(self, text: str) -> str:
        findings = [f for f in find_pii(text, names=self.names, regions=self.regions,
                                                    sectors=self.sectors) if RANK[DETECTOR_LEVEL[f.kind]] >= RANK[self.min_level]]
        if not findings:
            return text
        out, pos = [], 0
        for f in findings:
            out.append(text[pos:f.start])
            out.append(self.token_for(f.kind, text[f.start:f.end]))
            pos = f.end
        out.append(text[pos:])
        return "".join(out)

    def restore(self, text: str) -> str:
        if not self.by_token:
            return text
        return PLACEHOLDER_RE.sub(lambda m: self.by_token.get(m.group(0), m.group(0)), text)
