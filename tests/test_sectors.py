"""Sector packs (sectors.py): detectors, name labels, tenant sectors, templates and sector compliance packs."""
import json

import pytest

from demo.mock_llm import SEEN
from scopeguard.classify import Vault, classify_text, find_pii
from scopeguard.compliance import PACKS, sector_packs
from scopeguard.ner import name_spans
from scopeguard.sectors import SECTORS, gstin_valid, normalize_sectors, public_ipv4

ALL_SECTORS = list(SECTORS)


def kinds(text, sectors=ALL_SECTORS, regions=("in", "us")):
    return [f.kind for f in find_pii(text, regions=list(regions), sectors=sectors)]


def values(text, kind, sectors=ALL_SECTORS):
    return [text[f.start:f.end] for f in find_pii(text, regions=["in", "us"], sectors=sectors) if f.kind == kind]


@pytest.mark.parametrize("text,kind,value,sector", [
    # health
    ("ABHA 91-5512-3344-7788", "abha", "91-5512-3344-7788", "health"),
    ("Health ID: 91551233447788", "abha", "91551233447788", "health"),
    ("linked to meera.nair@abdm today", "abhaaddr", "meera.nair@abdm", "health"),
    ("UHID MH-2231-77 admitted", "mrn", "MH-2231-77", "health"),
    ("Diagnosis: E11.9 type 2", "diagnosis", "E11.9", "health"),
    ("Medicare 1EG4-TE5-MK73", "mbi", "1EG4-TE5-MK73", "health"),
    # insurance
    ("Policy no. HLT/2026/004512 renewed", "policyno", "HLT/2026/004512", "insurance"),
    ("claim no CL-55120", "claimno", "CL-55120", "insurance"),
    ("vehicle MH 12 AB 4321 damaged", "vehicle", "MH 12 AB 4321", "insurance"),
    ("new car 22 BH 1234 AA", "vehicle", "22 BH 1234 AA", "insurance"),
    # retail
    ("CVV: 123", "cvv", "123", "retail"),
    ("valid thru 08/28", "cardexpiry", "08/28", "retail"),
    ("Seller GSTIN 27AAPFU0939F1ZV", "gstin", "27AAPFU0939F1ZV", "retail"),
    ("Ship to: 14 MG Road, Bengaluru 560001. Thanks", "address", "14 MG Road, Bengaluru 560001", "retail"),
    # telecom
    ("IMEI 49-015420-323751-8", "imei", "49-015420-323751-8", "telecom"),
    ("SIM 8991101200003204514 swapped", "iccid", "8991101200003204514", "telecom"),
    ("IMSI 404451234567890", "imsi", "404451234567890", "telecom"),
    ("session from 49.36.12.8.", "ip", "49.36.12.8", "telecom"),
    ("Voter ID ABC1234567", "voterid", "ABC1234567", "telecom"),
    # hr
    ("UAN 100234567890", "uan", "100234567890", "hr"),
    ("ESIC no 3112345678", "esic", "3112345678", "hr"),
    ("passport no. Z1234567", "passport", "Z1234567", "hr"),
    ("salary ₹18,50,000 CTC", "salary", "₹18,50,000", "hr"),
    ("CTC: 24 LPA", "salary", "24 LPA", "hr"),
    # saas
    ("key sk-proj-abcdefghijklmnopqrstuvwx", "secret", "sk-proj-abcdefghijklmnopqrstuvwx", "saas"),
    ("STRIPE=sk_live_abcdefghijklmnop1234", "secret", "sk_live_abcdefghijklmnop1234", "saas"),
    ("url postgres://app:s3cr3t@db.acme.internal/prod.", "secret",
     "postgres://app:s3cr3t@db.acme.internal/prod", "saas"),
    ("password=Hunter2Secret!", "secret", "Hunter2Secret!", "saas"),
    # lending
    ("loan account no LN-88213-K", "loanacct", "LN-88213-K", "lending"),
    ("CKYC 30012345678901", "ckyc", "30012345678901", "lending"),
    ("CIBIL score of 712", "creditscore", "712", "lending"),
])
def test_sector_detectors_find_their_ids(text, kind, value, sector):
    assert values(text, kind, [sector]) == [value], kinds(text, [sector])


@pytest.mark.parametrize("text,sector", [
    ("our policy covers 2 adults", "insurance"),       # strict: needs "no./number/#"
    ("claim your reward now", "insurance"),
    ("IMEI 490154203237519", "telecom"),               # Luhn fails
    ("SIM 8991101200003204515", "telecom"),            # Luhn fails
    ("call 10.0.0.12 or 192.168.1.4", "telecom"),      # private addresses are config, not people
    ("GSTIN 27AAPFU0939F1ZX", "retail"),               # check character wrong
    ("MRN pending", "health"),                         # no digit: not an ID
    ("ICD chapter overview", "health"),
    ("loan purpose: home 2026", "lending"),
])
def test_sector_lookalikes_are_not_found(text, sector):
    found = set(kinds(text, [sector])) - {"phone"}
    assert not found, found


def test_sector_detectors_off_unless_enabled():
    assert "uan" not in kinds("UAN 100234567890", sectors=None)
    # without the HR pack, a labelled 12-digit UAN falls through to the base detectors
    assert "uan" in kinds("UAN 100234567890", sectors=["hr"])
    assert "cvv" not in kinds("CVV 123", sectors=["health"])
    with pytest.raises(ValueError):
        normalize_sectors(["mining"])


def test_sector_detectors_beat_base_lookalikes():
    # a UAN that happens to pass Aadhaar's Verhoeff check: the label wins once the HR pack is on
    assert kinds("UAN 234567890107", None) == ["aadhaar"]
    assert kinds("UAN 234567890107", ["hr"]) == ["uan"]
    # a Luhn-valid IMEI is not reported as a card, an ICCID is not a card either
    assert kinds("IMEI 490154203237518", ["telecom"]) == ["imei"]
    assert "card" not in kinds("ICCID 8991101200003204514", ["telecom"])
    # credit-card number still found next to the retail detectors
    assert set(kinds("Card 4111 1111 1111 1111 CVV 123", ["retail"])) == {"card", "cvv"}


def test_sector_regions_still_apply():
    # ABHA is an Indian ID: a US-only tenant with the health pack does not run it
    assert "abha" not in kinds("ABHA 91-5512-3344-7788", ["health"], regions=("us",))
    assert "mbi" in kinds("MBI 1EG4-TE5-MK73", ["health"], regions=("us",))


def test_health_record_is_restricted():
    c = classify_text("Patient UHID MH-2231-77. Diagnosis: E11.9", sectors=["health"])
    assert c.sensitivity == "restricted" and c.counts["diagnosis"] == 1 and "mrn" in c.tags


def test_checksums():
    assert gstin_valid("27AAPFU0939F1ZV") and not gstin_valid("27AAPFU0939F1ZW")
    assert public_ipv4("49.36.12.8") and not public_ipv4("172.20.1.1") and not public_ipv4("999.1.1.1")


@pytest.mark.parametrize("text,name", [
    ("Patient: Meera Nair, UHID", "Meera Nair"),
    ("Policyholder - Arjun Mehta", "Arjun Mehta"),
    ("Ship to: Kavya Rao", "Kavya Rao"),
    ("Subscriber: Farhan Shaikh", "Farhan Shaikh"),
    ("Borrower: Ramesh Iyer, loan", "Ramesh Iyer"),        # was cut to "Ramesh I" before
    ("Borrower: Ramesh K. Iyer said", "Ramesh K. Iyer"),
])
def test_sector_name_labels(text, name):
    assert [text[s:e] for s, e in name_spans(text)] == [name]


@pytest.mark.parametrize("sid", ALL_SECTORS)
def test_every_sample_is_fully_redacted(sid):
    s = SECTORS[sid]
    v = Vault(sectors=[sid], regions=["in", "us"])
    out = v.tokenize(s.sample)
    assert len(v.counts) >= 4, (sid, out)
    for k in v.counts:
        assert f"<{k.upper()}_1>" in out
    assert v.restore(out) == s.sample


@pytest.mark.parametrize("sid", ALL_SECTORS)
def test_templates_are_consistent(sid):
    s = SECTORS[sid]
    assert all(p in PACKS for p in s.packs)
    groups = {g for r in s.rules for g in r["groups"]}
    for a, b, _ in s.barriers:
        assert a in groups and b in groups, f"wall {a}/{b} names a group no rule assigns"
    for scope in s.example_task["allowed_scopes"]:
        assert "://" in scope


def test_sector_packs_include_base():
    assert sector_packs(None) == ["dpdp", "cert-in"]
    ks = sector_packs(["insurance", "health"])
    assert ks[0] == "abdm-hdmp" and "irdai-cyber" in ks and ks.count("abdm-hdmp") == 1 and "cert-in" in ks


def test_tenant_sectors_api_and_apply(env):
    assert env.get("/v1/tenant")["sectors"] == []
    r = env.c.patch("/v1/tenant", json={"sectors": ["mining"]}, headers=env.admin)
    assert r.status_code == 422
    cat = env.get("/v1/sectors")
    assert {c["id"] for c in cat} == set(SECTORS) and not any(c["enabled"] for c in cat)
    assert env.get("/v1/sectors/health")["rules"]
    assert env.c.get("/v1/sectors/mining", headers=env.admin).status_code == 404

    out = env.post("/v1/sectors/health/apply", {"changed_by": "cio@hospital.in"})
    assert out["sectors"] == ["health"] and len(out["rules_added"]) == len(SECTORS["health"].rules)
    assert out["barriers_added"] == [["clinical-care", "research"]]
    again = env.post("/v1/sectors/health/apply", {})
    assert again["rules_added"] == [] and again["barriers_added"] == []   # idempotent
    env.post("/v1/sectors/insurance/apply", {"barriers": False})
    assert env.get("/v1/tenant")["sectors"] == ["health", "insurance"]
    assert len(env.get("/v1/barriers")) == 1

    rep = env.get("/v1/reports/compliance?framework=sector")
    fws = [p["framework"] for p in rep["packs"]]
    assert fws[0] == "abdm-hdmp" and {"hipaa", "irdai-cyber", "dpdp", "cert-in"} <= set(fws)
    assert len(fws) == len(set(fws))


def test_tenant_sectors_drive_llm_proxy(env):
    env.patch("/v1/tenant", {"sectors": ["health"]})
    a = env.agent()
    SEEN.clear()
    prompt = "Patient: Meera Nair, UHID MH-2231-77, ABHA 91-5512-3344-7788. Diagnosis: E11.9. Summarise."
    r = env.c.post("/llm/openai/v1/chat/completions", headers={"Authorization": f"Bearer {a['agent_key']}"},
                   json={"model": "gpt-x", "messages": [{"role": "user", "content": prompt}]})
    assert r.status_code == 200
    sent = json.dumps(SEEN[-1]["body"])
    for raw in ("Meera Nair", "MH-2231-77", "91-5512-3344-7788", "E11.9"):
        assert raw not in sent
    assert "<DIAGNOSIS_1>" in sent and "<ABHA_1>" in sent


@pytest.mark.parametrize("fw", ["cert-in", "irdai-cyber", "abdm-hdmp", "pci-dss", "telecom-cyber"])
def test_sector_compliance_packs(env, fw):
    r = env.c.get(f"/v1/reports/compliance?framework={fw}&format=md", headers=env.admin)
    assert r.status_code == 200, r.text
    assert PACKS[fw]["title"] in r.text


def test_compliance_role_can_apply_but_analyst_cannot(env):
    keys = {role: env.post("/v1/keys", {"name": f"{role}@x.in", "role": role})["key"]
            for role in ("compliance", "analyst")}
    ok = env.c.post("/v1/sectors/retail/apply", json={}, headers={"Authorization": f"Bearer {keys['compliance']}"})
    assert ok.status_code == 200
    no = env.c.post("/v1/sectors/retail/apply", json={}, headers={"Authorization": f"Bearer {keys['analyst']}"})
    assert no.status_code == 403
    assert env.c.get("/v1/sectors", headers={"Authorization": f"Bearer {keys['analyst']}"}).status_code == 200
