"""Data classification: what is this resource and how sensitive is it?

Layers, cheapest first (blueprint 4.5):
  1. Path rules set by the customer (a glob on the resource URI).
  2. Pattern + checksum detectors on content (Aadhaar, PAN, card, IFSC, UPI, ...).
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


def luhn_valid(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# ---------------------------------------------------------------- detectors
AADHAAR_RE = re.compile(r"(?<!\d)([2-9]\d{3})[ -]?(\d{4})[ -]?(\d{4})(?!\d)")
# 4th letter of a PAN is the holder type: P person, C company, H HUF, F firm, ...
PAN_RE = re.compile(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
UPI_RE = re.compile(r"\b[\w.-]{2,64}@(?:ok)?[a-z]{2,20}\b(?!\.)")
PHONE_RE = re.compile(r"(?<!\d)(?:\+91[ -]?)?[6-9]\d{9}(?!\d)")
SECRET_RES = [
    re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]

# What finding each detector produces, and how sensitive that makes the content.
DETECTOR_LEVEL = {
    "aadhaar": "restricted",
    "card": "restricted",
    "secret": "restricted",
    "pan": "confidential",
    "upi": "confidential",
    "email": "confidential",
    "phone": "confidential",
    "ifsc": "internal",
}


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


def find_pii(text: str) -> list[Finding]:
    found: list[Finding] = []
    taken: list[tuple[int, int]] = []

    def free(s: int, e: int) -> bool:
        return all(e <= a or s >= b for a, b in taken)

    def add(kind: str, s: int, e: int) -> None:
        if free(s, e):
            found.append(Finding(kind, s, e))
            taken.append((s, e))

    for rx in SECRET_RES:
        for m in rx.finditer(text):
            add("secret", m.start(), m.end())
    for m in AADHAAR_RE.finditer(text):
        if verhoeff_valid("".join(m.groups())):
            add("aadhaar", m.start(), m.end())
    for m in CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            add("card", m.start(), m.end())
    for m in PAN_RE.finditer(text):
        add("pan", m.start(), m.end())
    for m in IFSC_RE.finditer(text):
        add("ifsc", m.start(), m.end())
    for m in EMAIL_RE.finditer(text):
        add("email", m.start(), m.end())
    for m in UPI_RE.finditer(text):
        add("upi", m.start(), m.end())
    for m in PHONE_RE.finditer(text):
        add("phone", m.start(), m.end())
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


def classify_text(text: str, snippet_len: int = 160) -> Classification:
    findings = find_pii(text)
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
