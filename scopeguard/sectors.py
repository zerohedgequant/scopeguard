"""Sector packs: what customer data looks like in each industry, and a starter policy for it.

ScopeGuard's engine (Task Contracts, walls, audit chain, LLM redaction) is the same
for every company that lets AI agents near customer data. What changes by sector:

  1. Which identifiers show up in the data. A hospital holds ABHA numbers and
     diagnosis codes; a telco holds IMEIs and SIM numbers; an online shop holds
     CVVs that PCI DSS says must never be stored at all.
  2. Which labels sit before a person's name ("Patient:", "Policyholder:", "Ship to:").
  3. Which resources are sensitive and which teams must be kept apart
     (research vs clinical care, marketing vs payments, one SaaS customer vs another).
  4. Which regulations a compliance officer will ask about.

A tenant turns sectors on with `PATCH /v1/tenant {"sectors": ["health", "insurance"]}`
or `POST /v1/sectors/{id}/apply`, which also loads the starter rules and walls.
The base detectors (Aadhaar, PAN, cards, IBAN, email, phones, secrets) and the
country packs in detectors.py always run; sector detectors add to them.

Detection rules follow detectors.py: a shape alone is not enough when the format
has a check digit (GSTIN mod 36, IMEI/ICCID Luhn), and identifiers with no check
digit and a common shape (policy numbers, UAN, MRN) need a keyword before them.
Sector detectors run before the base ones, so a 12-digit number labelled
"UAN" is a UAN, not an Aadhaar, and a 15-digit Luhn number labelled "IMEI" is
not reported as a card.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from .detectors import Detector, luhn_valid

# ---------------------------------------------------------------- helpers


def _rx(rx: re.Pattern, ok=lambda m: True, group: int = 0):
    def find(text: str):
        for m in rx.finditer(text):
            if ok(m):
                yield m.start(group), m.end(group)
    return find


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


# A value after a keyword: letters, digits, / and -, at least one digit (so "pending" is not an ID).
_ID = r"((?=[A-Za-z0-9/-]*\d)[A-Za-z0-9][A-Za-z0-9/-]{3,29})"
_SEP = r"\s*(?:no\.?|number|num|id|#)?\s*[:#.-]?\s*"


def _ctx(words: str, value: str = _ID, strict: bool = False) -> re.Pattern:
    """keyword(s), optional 'no./number/#' (required when strict), optional ':' then the value as group 1.
    strict is for everyday words: "policy no. HLT/2026/004512" is an ID, "policy 2026 renewal" is not."""
    sep = r"\s*(?:no\.?|number|num|id|#)\s*[:#.-]?\s*" if strict else _SEP
    return re.compile(r"(?i)\b(?:" + words + r")" + sep + value + r"(?![A-Za-z0-9])")


# ---------------------------------------------------------------- checksums
_GST_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_valid(g: str) -> bool:
    """GSTIN (India): 2-digit state + PAN + entity no. + 'Z' + check character.
    Check: for the first 14 chars, value x factor (1, 2 alternating); add the
    quotient and remainder of each product by 36; check = (36 - sum mod 36) mod 36."""
    g = g.upper()
    if len(g) != 15 or any(c not in _GST_CHARS for c in g):
        return False
    total = 0
    for i, c in enumerate(g[:14]):
        p = _GST_CHARS.index(c) * (2 if i % 2 else 1)
        total += p // 36 + p % 36
    return _GST_CHARS[(36 - total % 36) % 36] == g[14]


_PRIVATE_IP = re.compile(r"^(?:10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|22[4-9]\.|2[3-5]\d\.)")


def public_ipv4(ip: str) -> bool:
    return all(0 <= int(o) <= 255 for o in ip.split(".")) and not _PRIVATE_IP.match(ip)


# ---------------------------------------------------------------- detectors by sector
# Health
ABHA_DASHED_RE = re.compile(r"(?<![\d-])\d{2}-\d{4}-\d{4}-\d{4}(?![\d-])")
ABHA_CTX_RE = _ctx(r"ABHA|health\s*id", r"(\d{2}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4})")
ABHA_ADDR_RE = re.compile(r"\b[a-z0-9][a-z0-9._]{2,31}@(?:abdm|sbx)\b")
MRN_RE = _ctx(r"MRN|UHID|medical\s+record|patient\s+id|IP\s+no|hospital\s+no")
ICD_RE = _ctx(r"ICD(?:-?10)?(?:\s*code)?|diagnosis(?:\s*code)?|dx",
              r"([A-TV-Za-tv-z]\d{2}(?:\.\d{1,4})?)")
_MBI_A = "AC-HJKMNP-RT-Y"  # letters CMS uses: no S, L, O, I, B, Z
MBI_RE = re.compile(rf"\b[1-9][{_MBI_A}][{_MBI_A}0-9]\d-?[{_MBI_A}][{_MBI_A}0-9]\d-?[{_MBI_A}]{{2}}\d{{2}}\b")

# Insurance
POLICY_RE = _ctx(r"policy", strict=True)
CLAIM_RE = _ctx(r"claim", strict=True)
_STATES = ("AN|AP|AR|AS|BR|CH|CG|DD|DL|DN|GA|GJ|HR|HP|JK|JH|KA|KL|LA|LD|MP|MH|MN|ML|MZ|NL|OD|OR|"
           "PY|PB|RJ|SK|TN|TS|TG|TR|UP|UK|UA|WB")
VEHICLE_RE = re.compile(r"\b(?:(?:" + _STATES + r")[ -]?\d{1,2}[ -]?[A-Z]{1,3}[ -]?\d{4}|\d{2}[ -]?BH[ -]?\d{4}[ -]?[A-Z]{1,2})\b")

# Retail / e-commerce
GSTIN_RE = re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b")
CVV_RE = re.compile(r"(?i)\b(?:cvv2?|cvc2?|cid|card\s+security\s+code)\s*[:#-]?\s*(\d{3,4})(?!\d)")
EXPIRY_RE = re.compile(r"(?i)\b(?:exp(?:iry|iration)?(?:\s*date)?|valid\s+(?:thru|through|till|until))\s*[:#-]?\s*"
                       r"((?:0[1-9]|1[0-2])\s*/\s*(?:20)?\d{2})(?!\d)")
ADDRESS_RE = re.compile(r"(?i)\b(?:address|ship(?:ping)?\s+to|deliver(?:y)?\s+(?:to|address)|billing\s+address)"
                        r"\s*[:\-]\s*([^\n]{8,160}?)(?=\.\s|\.?\n|\.?$)")

# Telecom
IMEI_RE = _ctx(r"IMEI", r"(\d{2}[ -]?\d{6}[ -]?\d{6}[ -]?\d)")
ICCID_RE = re.compile(r"(?<!\d)89\d{17,18}(?!\d)")
IMSI_RE = _ctx(r"IMSI", r"(\d{14,15})")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
EPIC_RE = _ctx(r"voter\s*id|EPIC", r"([A-Z]{3}\d{7})")

# HR / payroll
UAN_RE = _ctx(r"UAN", r"(\d{12})")
ESIC_RE = _ctx(r"ESIC|ESI", r"(\d{10}|\d{17})")
PASSPORT_RE = _ctx(r"passport", r"([A-Z]{1,2}\d{6,8})")
SALARY_RE = re.compile(r"(?i)\b(?:salary|ctc|gross\s+pay|net\s+pay|basic\s+pay|take[- ]home|compensation|payslip)\b"
                       r"[^\d\n₹$£€]{0,25}((?:₹|rs\.?|inr|\$|usd|£|€)\s?\d[\d,]*(?:\.\d+)?(?:\s?(?:lpa|lakhs?|k|cr))?"
                       r"|\d[\d,.]*\s?(?:lpa|lakhs?|k|cr)\b|\d[\d,]{3,}(?:\.\d+)?)", re.UNICODE)

# SaaS / technology: secrets beyond the base list, and session material
SAAS_SECRET_RES = [
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}"),                 # OpenAI
    re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}"),                     # Stripe
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),                          # Google API key
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}"),                     # GitHub fine-grained
    re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"),   # Slack webhook
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),  # JWT
    re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:[^\s@/]+@\S+?(?=[.,;)]?(?:\s|$))"),
]
PASSWORD_RE = re.compile(r"(?i)\b(?:password|passwd|pwd|api[_-]?key|client[_-]?secret)\s*[=:]\s*[\"']?([^\s\"']{6,})")

# Lending
LOAN_ACCT_RE = _ctx(r"loan\s*(?:a/c|acct|account)|LAN", strict=True)
CKYC_RE = _ctx(r"CKYC(?:R)?|KIN", r"(\d{14})")
CREDIT_SCORE_RE = re.compile(r"(?i)\b(?:cibil|credit|bureau|experian|crif|equifax|fico)\s*score\s*(?:of|is|was|:|-)?\s*"
                             r"([3-9]\d{2})(?!\d)")


def _find_saas_secrets(text: str):
    for rx in SAAS_SECRET_RES:
        for m in rx.finditer(text):
            yield m.start(), m.end()


def _find_ipv4(text: str):
    for m in IPV4_RE.finditer(text):
        if public_ipv4(m.group()):
            yield m.start(), m.end()


def _find_abha(text: str):
    yield from _rx(ABHA_CTX_RE, group=1)(text)
    yield from _rx(ABHA_DASHED_RE)(text)


D = Detector
HEALTH = [
    D("abha", "in", "restricted", _find_abha, "context/structure"),
    D("abhaaddr", "in", "confidential", _rx(ABHA_ADDR_RE), "structure"),
    D("mrn", "global", "restricted", _rx(MRN_RE, group=1), "context"),
    D("diagnosis", "global", "restricted", _rx(ICD_RE, group=1), "context"),
    D("mbi", "us", "restricted", _rx(MBI_RE), "structure"),
]
INSURANCE = [
    D("policyno", "global", "confidential", _rx(POLICY_RE, group=1), "context"),
    D("claimno", "global", "confidential", _rx(CLAIM_RE, group=1), "context"),
    D("vehicle", "in", "confidential", _rx(VEHICLE_RE), "structure"),
]
RETAIL = [
    D("cvv", "global", "restricted", _rx(CVV_RE, group=1), "context"),
    D("cardexpiry", "global", "confidential", _rx(EXPIRY_RE, group=1), "context"),
    D("gstin", "in", "confidential", _rx(GSTIN_RE, lambda m: gstin_valid(m.group())), "checksum"),
    D("address", "global", "confidential", _rx(ADDRESS_RE, group=1), "context"),
]
TELECOM = [
    D("iccid", "global", "confidential", _rx(ICCID_RE, lambda m: luhn_valid(m.group())), "checksum"),
    D("imei", "global", "confidential", _rx(IMEI_RE, lambda m: luhn_valid(_digits(m.group(1))), 1),
      "context+checksum"),
    D("imsi", "global", "confidential", _rx(IMSI_RE, group=1), "context"),
    D("voterid", "in", "restricted", _rx(EPIC_RE, group=1), "context"),
    D("ip", "global", "confidential", _find_ipv4, "structure"),
]
HR = [
    D("uan", "in", "confidential", _rx(UAN_RE, group=1), "context"),
    D("esic", "in", "confidential", _rx(ESIC_RE, group=1), "context"),
    D("passport", "global", "restricted", _rx(PASSPORT_RE, group=1), "context"),
    D("salary", "global", "confidential", _rx(SALARY_RE, group=1), "context"),
]
SAAS = [
    D("secret", "global", "restricted", _find_saas_secrets, "pattern"),
    D("secret", "global", "restricted", _rx(PASSWORD_RE, group=1), "context"),
    D("ip", "global", "confidential", _find_ipv4, "structure"),
]
LENDING = [
    D("loanacct", "global", "confidential", _rx(LOAN_ACCT_RE, group=1), "context"),
    D("ckyc", "in", "restricted", _rx(CKYC_RE, group=1), "context"),
    D("creditscore", "global", "confidential", _rx(CREDIT_SCORE_RE, group=1), "context"),
    D("voterid", "in", "restricted", _rx(EPIC_RE, group=1), "context"),
]


# ---------------------------------------------------------------- sector templates
@dataclass(frozen=True)
class Sector:
    id: str
    title: str
    who: str                  # example buyers
    data: str                 # the customer data agents touch
    detectors: list[Detector]
    name_labels: tuple[str, ...]  # field labels that come before a person's name
    packs: tuple[str, ...]        # compliance packs a compliance officer will ask for (compliance.PACKS)
    rules: list[dict]             # starter ResourceRules
    barriers: list[tuple[str, str, str]]  # starter walls (group_a, group_b, why)
    tool_map: dict                # example MCP tool map for an agent in this sector
    example_task: dict            # example Task Contract
    sample: str                   # sample prompt for the redaction demo
    extra: dict = field(default_factory=dict)


BASE_PACKS = ("dpdp", "cert-in")  # every Indian company handling customer data

SECTORS: dict[str, Sector] = {s.id: s for s in [
    Sector(
        "lending", "Lending and NBFCs",
        "NBFCs, HFCs, fintech lenders, co-lending banks, collection agencies",
        "KYC (Aadhaar, PAN, voter ID, CKYC), loan accounts, bureau scores, repayment and collection history",
        LENDING, ("borrower", "co-borrower", "co-applicant", "guarantor"),
        ("rbi-itgov", "rbi-outsourcing", *BASE_PACKS),
        [{"pattern": "loans://*/kyc/**", "sensitivity": "restricted", "groups": [], "tags": ["kyc"]},
         {"pattern": "loans://**", "sensitivity": "confidential", "groups": ["own-book"], "tags": []},
         {"pattern": "colending://bank-x/**", "sensitivity": "confidential", "groups": ["colending-bank-x"], "tags": []},
         {"pattern": "bureau://**", "sensitivity": "confidential", "groups": [], "tags": ["credit-information"]}],
        [("own-book", "colending-bank-x", "A co-lending partner's borrowers stay separate from the lender's own book")],
        {"get_loan": {"action": "read", "uri": "loans://{loan_id}/record"},
         "get_kyc": {"action": "read", "uri": "loans://{loan_id}/kyc/aadhaar"},
         "send_email": {"action": "send", "uri": "mail://outbound", "destination_arg": "to"}},
        {"purpose": "Collections voicebot: remind borrower LN-1042 of the EMI due on the 5th",
         "allowed_scopes": ["loans://LN-1042/**"], "sensitivity_ceiling": "confidential",
         "allowed_destinations": ["lender.in"], "max_reads": 20, "ttl_minutes": 30},
        "Borrower: Ramesh Iyer, loan account no LN-88213-K, CIBIL score of 712, CKYC 30012345678901. "
        "Voter ID ABC1234567. Call him about the overdue EMI.",
    ),
    Sector(
        "health", "Healthcare",
        "Hospitals, diagnostic labs, telemedicine apps, health-tech platforms, pharmacies",
        "ABHA numbers and addresses, medical record numbers, diagnoses, lab results, prescriptions",
        HEALTH, ("patient", "attendant", "next of kin"),
        ("abdm-hdmp", *BASE_PACKS, "hipaa"),
        [{"pattern": "ehr://patients/*/notes/**", "sensitivity": "restricted", "groups": ["clinical-care"],
          "tags": ["health"]},
         {"pattern": "ehr://patients/*/labs/**", "sensitivity": "restricted", "groups": ["clinical-care"],
          "tags": ["health"]},
         {"pattern": "ehr://patients/*/demographics/**", "sensitivity": "confidential", "groups": [], "tags": []},
         {"pattern": "billing://**", "sensitivity": "confidential", "groups": ["billing"], "tags": []},
         {"pattern": "research://deidentified/**", "sensitivity": "internal", "groups": ["research"], "tags": []}],
        [("research", "clinical-care", "Research agents work on de-identified data, never the live patient record")],
        {"get_patient_notes": {"action": "read", "uri": "ehr://patients/{patient_id}/notes/latest"},
         "get_labs": {"action": "read", "uri": "ehr://patients/{patient_id}/labs/recent"},
         "send_message": {"action": "send", "uri": "msg://patient", "destination_arg": "to"}},
        {"purpose": "Draft the discharge summary for patient PT-2231 for the attending doctor to sign",
         "allowed_scopes": ["ehr://patients/PT-2231/**"], "sensitivity_ceiling": "restricted",
         "allowed_destinations": ["hospital.in"], "max_reads": 30, "ttl_minutes": 60},
        "Patient: Meera Nair, UHID MH-2231-77, ABHA 91-5512-3344-7788 (meera.nair@abdm). "
        "Diagnosis: E11.9, on metformin. Summarise for the discharge note.",
    ),
    Sector(
        "insurance", "Insurance",
        "Life, health and general insurers, brokers, TPAs, web aggregators, insurtechs",
        "Policies, proposals, claims (often with medical records), vehicle numbers, nominee and bank details",
        INSURANCE, ("policyholder", "insured", "proposer", "claimant", "life assured"),
        ("irdai-cyber", *BASE_PACKS, "abdm-hdmp"),
        [{"pattern": "claims://*/medical/**", "sensitivity": "restricted", "groups": ["claims"], "tags": ["health"]},
         {"pattern": "claims://**", "sensitivity": "confidential", "groups": ["claims"], "tags": []},
         {"pattern": "policies://**", "sensitivity": "confidential", "groups": [], "tags": []},
         {"pattern": "fraud://**", "sensitivity": "restricted", "groups": ["siu"], "tags": []},
         {"pattern": "distribution://**", "sensitivity": "internal", "groups": ["distribution"], "tags": []}],
        [("claims", "distribution", "Sales and broker agents never see claim files or medical records"),
         ("siu", "distribution", "Fraud investigations stay inside the special investigation unit")],
        {"get_policy": {"action": "read", "uri": "policies://{policy_no}/summary"},
         "get_claim_docs": {"action": "read", "uri": "claims://{claim_no}/medical/docs"},
         "approve_payout": {"action": "write", "uri": "claims://{claim_no}/payout",
                            "approval": {"arg": "amount", "gt": 200000}}},
        {"purpose": "Triage motor claim CL-55120: check documents are complete and flag gaps",
         "allowed_scopes": ["claims://CL-55120/**", "policies://PL-9001/**"], "sensitivity_ceiling": "confidential",
         "allowed_destinations": [], "max_reads": 25, "ttl_minutes": 45},
        "Claimant: Arjun Mehta, policy no. HLT/2026/004512, claim no CL-55120, vehicle MH 12 AB 4321. "
        "Nominee bank account no 50100234567812.",
    ),
    Sector(
        "retail", "E-commerce and retail",
        "D2C brands, marketplaces, quick-commerce, travel and food delivery apps, payment aggregators",
        "Customer profiles, delivery addresses, order history, card and UPI details, GSTINs of sellers",
        RETAIL, ("ship to", "bill to", "buyer", "recipient"),
        ("pci-dss", *BASE_PACKS, "gdpr"),
        [{"pattern": "orders://*/payment/**", "sensitivity": "restricted", "groups": ["payments"], "tags": ["pci"]},
         {"pattern": "orders://**", "sensitivity": "confidential", "groups": [], "tags": []},
         {"pattern": "customers://**", "sensitivity": "confidential", "groups": [], "tags": []},
         {"pattern": "marketing://segments/**", "sensitivity": "internal", "groups": ["marketing"], "tags": []}],
        [("marketing", "payments", "Marketing agents never touch card or payment data")],
        {"get_order": {"action": "read", "uri": "orders://{order_id}/summary"},
         "issue_refund": {"action": "write", "uri": "orders://{order_id}/refund",
                          "approval": {"arg": "amount", "gt": 5000}},
         "send_email": {"action": "send", "uri": "mail://outbound", "destination_arg": "to"}},
        {"purpose": "Support agent: answer the customer's question about order OD-77812 and refund if eligible",
         "allowed_scopes": ["orders://OD-77812/**"], "sensitivity_ceiling": "confidential",
         "allowed_destinations": ["shop.example"], "max_reads": 15, "ttl_minutes": 20},
        "Ship to: Kavya Rao, 14 MG Road, Bengaluru 560001. Card 4111 1111 1111 1111, expiry 08/28, CVV 123. "
        "Seller GSTIN 27AAPFU0939F1ZV.",
    ),
    Sector(
        "telecom", "Telecom and ISPs",
        "Mobile operators, broadband and fibre ISPs, MVNOs, CPaaS and SMS gateways",
        "Subscriber KYC, SIM and device IDs, call detail records, location, IP allocations, billing",
        TELECOM, ("subscriber", "consumer"),
        ("telecom-cyber", *BASE_PACKS),
        [{"pattern": "subscribers://*/kyc/**", "sensitivity": "restricted", "groups": [], "tags": ["kyc"]},
         {"pattern": "cdr://**", "sensitivity": "restricted", "groups": ["network-ops"], "tags": []},
         {"pattern": "location://**", "sensitivity": "restricted", "groups": ["network-ops"], "tags": []},
         {"pattern": "billing://**", "sensitivity": "confidential", "groups": ["customer-care"], "tags": []}],
        [("customer-care", "network-ops", "Care agents answer bill questions without reaching call records or location")],
        {"get_bill": {"action": "read", "uri": "billing://{msisdn}/latest"},
         "get_cdr": {"action": "read", "uri": "cdr://{msisdn}/recent"},
         "send_sms": {"action": "send", "uri": "sms://outbound", "destination_arg": "to"}},
        {"purpose": "Care bot: explain the roaming charge on subscriber 98xxxx1234's December bill",
         "allowed_scopes": ["billing://9812341234/**"], "sensitivity_ceiling": "confidential",
         "allowed_destinations": [], "max_reads": 10, "ttl_minutes": 15},
        "Subscriber: Farhan Shaikh, mobile 9812341234, IMEI 49-015420-323751-8, "
        "SIM 8991101200003204514, last session from 49.36.12.8.",
    ),
    Sector(
        "hr", "HR, payroll and staffing",
        "Payroll providers, HRMS vendors, staffing firms, every employer's HR team",
        "Employee IDs, salary and bank details, UAN/ESIC, passports, medical and performance records, candidate CVs",
        HR, ("employee", "candidate", "applicant"),
        (*BASE_PACKS, "gdpr"),
        [{"pattern": "hris://employees/*/payroll/**", "sensitivity": "restricted", "groups": ["payroll"], "tags": []},
         {"pattern": "hris://employees/*/medical/**", "sensitivity": "restricted", "groups": ["hr-medical"],
          "tags": ["health"]},
         {"pattern": "hris://employees/*/performance/**", "sensitivity": "confidential", "groups": ["hr-bp"], "tags": []},
         {"pattern": "recruiting://candidates/**", "sensitivity": "confidential", "groups": ["recruiting"], "tags": []}],
        [("recruiting", "payroll", "Recruiting agents never see what current staff are paid")],
        {"get_leave_balance": {"action": "read", "uri": "hris://employees/{emp_id}/leave"},
         "get_payslip": {"action": "read", "uri": "hris://employees/{emp_id}/payroll/latest"},
         "update_bank": {"action": "write", "uri": "hris://employees/{emp_id}/payroll/bank", "approval": True}},
        {"purpose": "Employee helpdesk: answer E-1043's question about their own leave balance",
         "allowed_scopes": ["hris://employees/E-1043/leave/**"], "sensitivity_ceiling": "internal",
         "allowed_destinations": [], "max_reads": 5, "ttl_minutes": 10},
        "Employee: Priya Sharma, UAN 100234567890, salary ₹18,50,000 CTC, passport no. Z1234567, "
        "account no 50100234567812.",
    ),
    Sector(
        "saas", "SaaS and technology",
        "B2B SaaS, AI startups, IT services firms and anyone running agents on customer tenants",
        "Each customer's tenant data, API keys and tokens, logs with IP addresses, support tickets",
        SAAS, ("user", "account owner", "contact"),
        ("soc2", "gdpr", "iso42001", *BASE_PACKS),
        [{"pattern": "tenants://acme/**", "sensitivity": "confidential", "groups": ["customer-acme"], "tags": []},
         {"pattern": "tenants://globex/**", "sensitivity": "confidential", "groups": ["customer-globex"], "tags": []},
         {"pattern": "secrets://**", "sensitivity": "restricted", "groups": [], "tags": []},
         {"pattern": "logs://prod/**", "sensitivity": "confidential", "groups": [], "tags": []}],
        [("customer-acme", "customer-globex", "An agent serving one customer never mixes in another customer's data")],
        {"search_tickets": {"action": "read", "uri": "tenants://{tenant}/tickets/{ticket_id}"},
         "query_logs": {"action": "read", "uri": "logs://prod/{service}"},
         "post_reply": {"action": "send", "uri": "mail://outbound", "destination_arg": "to"}},
        {"purpose": "Support copilot: draft a reply to Acme ticket T-4410 about failed webhooks",
         "allowed_scopes": ["tenants://acme/tickets/T-4410/**", "logs://prod/webhooks/**"],
         "sensitivity_ceiling": "confidential", "allowed_destinations": ["acme.com"], "max_reads": 20,
         "ttl_minutes": 30},
        "User: Dana Lee (dana@acme.com) pasted config: password=Hunter2Secret! and "
        "DATABASE_URL=postgres://app:s3cr3t@db.acme.internal/prod. Requests came from 203.0.113.7.",
    ),
]}

ALL_DETECTORS: list[Detector] = [d for s in SECTORS.values() for d in s.detectors]
NAME_LABELS: tuple[str, ...] = tuple(sorted({lbl for s in SECTORS.values() for lbl in s.name_labels}))


def normalize_sectors(sectors: Iterable[str] | None) -> frozenset[str]:
    """None or empty means no sector pack: only base and country detectors run."""
    ss = [s.lower() for s in (sectors or [])]
    unknown = [s for s in ss if s not in SECTORS]
    if unknown:
        raise ValueError(f"unknown sector(s) {unknown}; choose from {sorted(SECTORS)}")
    return frozenset(ss)


def detectors_for(sectors: Iterable[str] | None) -> list[Detector]:
    """Sector detectors in a stable order, each (kind, finder) once even if two sectors share it."""
    active = normalize_sectors(sectors)
    out, seen = [], set()
    for sid in SECTORS:
        if sid in active:
            for d in SECTORS[sid].detectors:
                if (d.kind, d.test) not in seen:
                    seen.add((d.kind, d.test))
                    out.append(d)
    return out


def summary(s: Sector) -> dict:
    return {"id": s.id, "title": s.title, "who": s.who, "data": s.data,
            "detectors": sorted({d.kind for d in s.detectors}), "compliance_packs": list(s.packs)}


def template(s: Sector) -> dict:
    return {**summary(s),
            "detectors": [{"kind": d.kind, "region": d.region, "level": d.level, "test": d.test} for d in s.detectors],
            "name_labels": list(s.name_labels),
            "rules": s.rules,
            "barriers": [{"group_a": a, "group_b": b, "description": why} for a, b, why in s.barriers],
            "tool_map": s.tool_map, "example_task": s.example_task, "sample": s.sample}
