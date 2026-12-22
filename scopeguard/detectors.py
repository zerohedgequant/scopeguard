"""Country PII detector packs: national IDs, bank numbers and phones outside India.

Each tenant picks the regions whose data it holds (`PATCH /v1/tenant
{"pii_regions": ["in", "eu", "uk"]}`). The "global" pack (secrets, cards,
IBAN, emails, account numbers, international phone numbers) is always on.

The rule from classify.py holds here too: a pattern alone is not enough when
the format has a check digit. A random 9-digit string is not an SSN, a random
22-character string is not a German IBAN. Each detector below says which test
it applies:

  checksum    the ID's own check digit / letter (Luhn, mod 97, mod 11, mod 23 ...)
  structure   no check digit, but issuing rules exclude many values (SSN areas)
  context     no check digit and too common a shape: needs a keyword before it

Region codes: in (India), us, uk, eu, sg (Singapore), ae (UAE).
Coverage is deliberately narrow: the IDs a lender or insurer in that market
actually stores. Add a detector here, add its region to REGIONS, add a test.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable

Span = tuple[int, int]


@dataclass(frozen=True)
class Detector:
    kind: str     # finding name; becomes the placeholder <KIND_n>, so letters only
    region: str   # "global" or a region code
    level: str    # sensitivity a hit gives the content
    find: Callable[[str], Iterable[Span]]
    test: str = "pattern"  # checksum | structure | context | pattern (documentation)


# ---------------------------------------------------------------- checksums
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


def mod97_iban_valid(iban: str) -> bool:
    """ISO 13616: move the first 4 chars to the end, letters to 10..35, the number mod 97 must be 1."""
    s = iban[4:] + iban[:4]
    num = "".join(str(int(c, 36)) for c in s)
    return int(num) % 97 == 1


def mod11_nhs_valid(digits: str) -> bool:
    """NHS number: weights 10..2 on the first 9 digits; 11 - (sum mod 11) is the 10th (11 -> 0, 10 invalid)."""
    if len(digits) != 10:
        return False
    total = sum(int(d) * w for d, w in zip(digits[:9], range(10, 1, -1)))
    check = 11 - total % 11
    check = 0 if check == 11 else check
    return check != 10 and check == int(digits[9])


def elf_proef_valid(digits: str) -> bool:
    """Dutch BSN '11-proof': weights 9..2 and -1; the sum must divide by 11."""
    if len(digits) != 9:
        return False
    total = sum(int(d) * w for d, w in zip(digits[:8], range(9, 1, -1))) - int(digits[8])
    return total % 11 == 0 and total != 0


def aba_valid(digits: str) -> bool:
    """US ABA routing number: weights 3,7,1 repeating; the sum must divide by 10."""
    if len(digits) != 9:
        return False
    return sum(int(d) * w for d, w in zip(digits, [3, 7, 1] * 3)) % 10 == 0


_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def dni_valid(s: str) -> bool:
    """Spanish DNI (8 digits + letter) and NIE (X/Y/Z + 7 digits + letter): number mod 23 picks the letter."""
    s = s.replace("-", "").upper()
    if s[0] in "XYZ":
        s = str("XYZ".index(s[0])) + s[1:]
    return _DNI_LETTERS[int(s[:-1]) % 23] == s[-1]


def nir_valid(s: str) -> bool:
    """French NIR (numéro de sécurité sociale): key = 97 - (first 13 digits mod 97).
    Corsica: department 2A counts as 19, 2B as 18 for the key."""
    s = re.sub(r"\s", "", s).upper()
    body, key = s[:13], s[13:]
    body = body.replace("2A", "19").replace("2B", "18")
    return body.isdigit() and int(key) == 97 - int(body) % 97


_CF_ODD = dict(zip("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                   [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 1, 0, 5, 7, 9, 13, 15, 17, 19, 21,
                    2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23]))


def codice_fiscale_valid(s: str) -> bool:
    """Italian codice fiscale: odd positions (1st, 3rd, ...) through a fixed table, even
    positions by value (0-9, A=0 .. Z=25); sum mod 26 is the 16th letter."""
    s = s.upper()
    total = 0
    for i, c in enumerate(s[:15]):
        if i % 2 == 0:
            total += _CF_ODD[c]
        else:
            total += int(c) if c.isdigit() else ord(c) - 65
    return chr(65 + total % 26) == s[15]


def nric_valid(s: str) -> bool:
    """Singapore NRIC/FIN (S, T, F, G prefixes): weights 2,7,6,5,4,3,2; T and G add 4.
    The M series (FIN from 2022) uses another table and is not checked here."""
    s = s.upper()
    total = sum(int(d) * w for d, w in zip(s[1:8], [2, 7, 6, 5, 4, 3, 2]))
    if s[0] in "TG":
        total += 4
    table = "JZIHGFEDCBA" if s[0] in "ST" else "XWUTRQPNMLK"
    return table[total % 11] == s[8]


# ---------------------------------------------------------------- finders
def _regex(rx: re.Pattern, ok: Callable[[re.Match], bool] = lambda m: True, group: int = 0):
    def find(text: str):
        for m in rx.finditer(text):
            if ok(m):
                yield m.start(group), m.end(group)
    return find


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


# IBAN lengths for the countries a customer is likely to send; others are skipped.
IBAN_LEN = {
    "AE": 23, "AT": 20, "BE": 16, "BH": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20,
    "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IT": 27, "LT": 20,
    "LU": 20, "LV": 21, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25, "QA": 29, "RO": 24, "SA": 24,
    "SE": 24, "SI": 19, "SK": 24,
}
_IBAN_START = re.compile(r"\b([A-Z]{2})(\d{2})")


def find_iban(text: str):
    """Read exactly the country's IBAN length, allowing single spaces between groups
    ("DE89 3704 0044 0532 0130 00"), so a following word is never swallowed."""
    for m in _IBAN_START.finditer(text):
        need = IBAN_LEN.get(m.group(1))
        if need is None:
            continue
        chars, i = list(m.group(0)), m.end()
        while len(chars) < need and i < len(text):
            c = text[i]
            if c.isalnum() and (c.isdigit() or c.isupper()):
                chars.append(c)
            elif not (c == " " and i + 1 < len(text) and text[i + 1].isalnum()):
                break
            i += 1
        if len(chars) == need and (i == len(text) or not text[i].isalnum()) and mod97_iban_valid("".join(chars)):
            yield m.start(), i


# US Social Security number. Shown with dashes in records; without dashes we need the word.
SSN_RE = re.compile(r"(?<![\d-])(\d{3})-(\d{2})-(\d{4})(?![\d-])")
SSN_CTX_RE = re.compile(r"(?i)\b(?:ssn|social security(?: number| no\.?)?)\s*[:#-]?\s*(\d{9})(?!\d)")


def _ssn_ok(area: str, group: str, serial: str) -> bool:
    # Never issued: area 000, 666, 900-999; group 00; serial 0000.
    return area not in ("000", "666") and area[0] != "9" and group != "00" and serial != "0000"


def find_ssn(text: str):
    for m in SSN_RE.finditer(text):
        if _ssn_ok(*m.groups()):
            yield m.start(), m.end()
    for m in SSN_CTX_RE.finditer(text):
        d = m.group(1)
        if _ssn_ok(d[:3], d[3:5], d[5:]):
            yield m.start(1), m.end(1)


ROUTING_RE = re.compile(r"(?i)\b(?:routing|aba|rtn)(?:\s*(?:no\.?|number|#))?\s*[:#-]?\s*(\d{9})(?!\d)")
US_PHONE_RE = re.compile(r"(?<![\d+])(?:\+?1[ .-]?)?\(?[2-9]\d{2}\)?[ .-][2-9]\d{2}[ .-]\d{4}(?!\d)")

# UK National Insurance number: two prefix letters (D, F, I, Q, U, V never; O not second;
# BG GB KN NK NT TN ZZ not allocated), six digits, suffix A-D.
NINO_RE = re.compile(r"\b(?!BG|GB|KN|NK|NT|TN|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b")
NHS_RE = re.compile(r"(?i)\bNHS(?:\s*(?:no\.?|number|#))?\s*[:#-]?\s*(\d{3}[ -]?\d{3}[ -]?\d{4})(?!\d)")
UK_PHONE_RE = re.compile(r"(?<![\d+])(?:\+44 ?7\d{3}|07\d{3}) ?\d{3} ?\d{3}(?!\d)")

DNI_RE = re.compile(r"\b(?:\d{8}|[XYZ]\d{7})-?[A-Z]\b")
NIR_RE = re.compile(r"(?<!\d)[12] ?\d{2} ?(?:0[1-9]|1[0-2]|[2-9]\d) ?(?:\d{2}|2[AB]) ?\d{3} ?\d{3} ?\d{2}(?!\d)")
CF_RE = re.compile(r"\b[A-Z]{6}\d{2}[A-EHLMPR-T]\d{2}[A-Z]\d{3}[A-Z]\b")
BSN_RE = re.compile(r"(?i)\b(?:bsn|burgerservicenummer)\s*[:#-]?\s*(\d{9})(?!\d)")

NRIC_RE = re.compile(r"\b[STFG]\d{7}[A-Z]\b")
EMIRATES_ID_RE = re.compile(r"(?<!\d)784-?\d{4}-?\d{7}-?\d(?!\d)")

# International format only (+country code), so plain digit runs never count as phones.
INTL_PHONE_RE = re.compile(r"(?<![\w+])\+[1-9]\d{0,2}(?:[ .-]?\(?\d{1,4}\)?){2,5}(?!\d)")


def find_intl_phone(text: str):
    for m in INTL_PHONE_RE.finditer(text):
        if 8 <= len(_digits(m.group())) <= 15:
            yield m.start(), m.end()


# ---------------------------------------------------------------- packs
# National IDs and bank numbers: run before cards and generic account numbers,
# because an Emirates ID is also a 15-digit Luhn-valid string.
COUNTRY_IDS: list[Detector] = [
    Detector("iban", "global", "confidential", find_iban, "checksum"),
    Detector("ssn", "us", "restricted", find_ssn, "structure"),
    Detector("routing", "us", "internal",
             _regex(ROUTING_RE, lambda m: aba_valid(m.group(1)), 1), "context+checksum"),
    Detector("nino", "uk", "restricted", _regex(NINO_RE), "structure"),
    Detector("nhs", "uk", "restricted",
             _regex(NHS_RE, lambda m: mod11_nhs_valid(_digits(m.group(1))), 1), "context+checksum"),
    Detector("dni", "eu", "restricted", _regex(DNI_RE, lambda m: dni_valid(m.group())), "checksum"),
    Detector("nir", "eu", "restricted", _regex(NIR_RE, lambda m: nir_valid(m.group())), "checksum"),
    Detector("codfisc", "eu", "restricted", _regex(CF_RE, lambda m: codice_fiscale_valid(m.group())), "checksum"),
    Detector("bsn", "eu", "restricted", _regex(BSN_RE, lambda m: elf_proef_valid(m.group(1)), 1), "context+checksum"),
    Detector("nric", "sg", "restricted", _regex(NRIC_RE, lambda m: nric_valid(m.group())), "checksum"),
    Detector("emiratesid", "ae", "restricted",
             _regex(EMIRATES_ID_RE, lambda m: luhn_valid(_digits(m.group()))), "checksum"),
]

COUNTRY_PHONES: list[Detector] = [
    Detector("phone", "us", "confidential", _regex(US_PHONE_RE), "pattern"),
    Detector("phone", "uk", "confidential", _regex(UK_PHONE_RE), "pattern"),
    Detector("phone", "global", "confidential", find_intl_phone, "pattern"),
]

REGIONS = {
    "in": "India: Aadhaar (Verhoeff), PAN, IFSC, UPI, +91 mobiles",
    "us": "United States: SSN, ABA routing number, US phone numbers",
    "uk": "United Kingdom: National Insurance number, NHS number, UK mobiles",
    "eu": "European Union: Spanish DNI/NIE, French NIR, Italian codice fiscale, Dutch BSN",
    "sg": "Singapore: NRIC/FIN",
    "ae": "United Arab Emirates: Emirates ID",
}
DEFAULT_REGIONS = ["in"]


def normalize_regions(regions: Iterable[str] | None) -> frozenset[str]:
    """None or empty means the default (India), kept for tenants created before regions existed."""
    rs = [r.lower() for r in (regions or DEFAULT_REGIONS)]
    unknown = [r for r in rs if r not in REGIONS]
    if unknown:
        raise ValueError(f"unknown region(s) {unknown}; choose from {sorted(REGIONS)}")
    return frozenset(rs) | {"global"}
