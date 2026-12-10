"""Layer 3 of classification: personal names in free text.

Names have no checksum and no fixed shape, so regexes alone can't find them.
Two detectors, used together:

1. Presidio (Microsoft, open source) on a spaCy model: statistical NER that
   finds "Asha Verma" in "please call Asha Verma tomorrow". Install with
   `pip install "scopeguard[ner]"` and `python -m spacy download en_core_web_sm`
   (or en_core_web_lg for better recall).
2. Context rules that need nothing extra and suit Indian business documents:
   an honorific (Mr, Mrs, Ms, Dr, Shri, Smt, Kumari) or a field label
   (Borrower:, Patient:, Policyholder:, Subscriber:, Ship to:, Employee:,
   Name:, Dear ...; sector labels come from sectors.py) followed by 1 to 4
   capitalised words. They catch "Smt. Lakshmi Devi" even where a model trained
   on Western news text hesitates.

SCOPEGUARD_NER = auto (default: Presidio if installed, plus rules) | rules | off.
"""
from __future__ import annotations

import logging
import os
import re
from functools import lru_cache

from .sectors import NAME_LABELS

log = logging.getLogger("scopeguard.ner")

_NAME = r"[A-Z][a-z]+(?:\s+[A-Z](?:\.|\b))?(?:\s+[A-Z][a-z]+){0,3}"
HONORIFIC_RE = re.compile(r"\b(?:Mr|Mrs|Ms|Dr|Shri|Smt|Sri|Kumari|Km)\.?\s+(" + _NAME + r")")
_LABELS = {"borrower", "co-?borrower", "applicant", "co-?applicant", "guarantor", "customer", "nominee",
           "account holder", "name", "beneficiary", "employee"} | {
    re.escape(x).replace(r"\ ", r"\s+").replace("co\\-", "co-?") for x in NAME_LABELS}
LABEL_RE = re.compile(
    r"(?i:\b(?:" + "|".join(sorted(_LABELS, key=len, reverse=True)) + r")(?:'s)?(?:\s+name)?\s*[:\-]\s*)("
    + _NAME + r")"
    r"|\bDear\s+(" + _NAME + r")")
# Words that look like names after a label but are not.
STOP = {"Not", "None", "The", "This", "Sir", "Madam", "Team", "Customer", "Borrower", "Applicant", "Yes", "No",
        "Patient", "Employee", "Subscriber", "User", "Unknown", "Same", "Self"}


def _rule_spans(text: str) -> list[tuple[int, int]]:
    spans = []
    for rx in (HONORIFIC_RE, LABEL_RE):
        for m in rx.finditer(text):
            g = next(i for i in range(1, (m.lastindex or 1) + 1) if m.group(i))
            if m.group(g).split()[0] in STOP:
                continue
            spans.append((m.start(g), m.end(g)))
    return spans


@lru_cache(maxsize=1)
def _presidio():
    mode = os.environ.get("SCOPEGUARD_NER", "auto")
    if mode != "auto":
        return None
    try:
        from presidio_analyzer import AnalyzerEngine
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        model = os.environ.get("SCOPEGUARD_NER_MODEL", "en_core_web_sm")
        nlp = NlpEngineProvider(nlp_configuration={
            "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": model}]}).create_engine()
        return AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
    except Exception as exc:  # not installed, or model not downloaded
        log.info("Presidio unavailable (%s); using rule-based name detection only", exc)
        return None


def presidio_available() -> bool:
    return _presidio() is not None


def name_spans(text: str, min_score: float = 0.6) -> list[tuple[int, int]]:
    if os.environ.get("SCOPEGUARD_NER", "auto") == "off" or not text:
        return []
    spans = _rule_spans(text)
    engine = _presidio()
    if engine is not None:
        for r in engine.analyze(text=text, language="en", entities=["PERSON"], score_threshold=min_score):
            word = text[r.start:r.end]
            # spaCy sometimes tags single lowercase words or our own placeholders; skip those.
            if word[:1].isupper() and not word.startswith("<") and len(word) > 2:
                spans.append((r.start, r.end))
    # merge overlaps, keep the longest
    spans.sort()
    merged: list[tuple[int, int]] = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(e, merged[-1][1]))
        else:
            merged.append((s, e))
    return merged
