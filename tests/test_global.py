"""Country PII packs (detectors.py), tenant pii_regions, and the non-Indian compliance packs."""
import json

import pytest

from demo.mock_llm import SEEN
from scopeguard.classify import Vault, classify_text, find_pii
from scopeguard.compliance import PACKS
from scopeguard.detectors import normalize_regions

ALL = ["in", "us", "uk", "eu", "sg", "ae"]


def kinds(text, regions=ALL):
    return [f.kind for f in find_pii(text, regions=regions)]


@pytest.mark.parametrize("text,kind,region", [
    ("SSN 123-45-6789 on file", "ssn", "us"),
    ("ssn: 123456789", "ssn", "us"),
    ("Routing no. 021000021", "routing", "us"),
    ("NI number AB 12 34 56 C", "nino", "uk"),
    ("NHS number 943 476 5919", "nhs", "uk"),
    ("Pay to DE89 3704 0044 0532 0130 00 today", "iban", "eu"),
    ("IBAN GB82WEST12345698765432", "iban", "uk"),
    ("DNI 12345678Z", "dni", "eu"),
    ("NIE X1234567L", "dni", "eu"),
    ("NIR 1 85 05 78 006 084 91", "nir", "eu"),
    ("CF RSSMRA85T10A562S", "codfisc", "eu"),
    ("BSN 111222333", "bsn", "eu"),
    ("NRIC S1234567D", "nric", "sg"),
    ("Emirates ID 784-1990-1234567-6", "emiratesid", "ae"),
    ("call +44 7700 900123", "phone", "uk"),
    ("call (415) 555-0132", "phone", "us"),
    ("call +65 6123 4567", "phone", "sg"),
])
def test_valid_ids_are_found(text, kind, region):
    assert kind in kinds(text, [region])


@pytest.mark.parametrize("text", [
    "SSN 666-12-3456",                  # area 666 never issued
    "SSN 900-12-3456",                  # 9xx is ITIN space, not SSN
    "ref 123456789",                    # 9 digits with no SSN/BSN/routing keyword
    "Routing no. 021000022",            # ABA checksum fails
    "NHS number 943 476 5918",          # mod 11 fails
    "Pay to DE89 3704 0044 0532 0130 01",  # mod 97 fails
    "DNI 12345678A",                    # wrong control letter
    "NIR 1 85 05 78 006 084 92",        # wrong key
    "CF RSSMRA85T10A562T",              # wrong check letter
    "NRIC S1234567A",                   # wrong check letter
    "Emirates ID 784-1990-1234567-5",   # Luhn fails
    "GB123456A",                        # GB prefix is not allocated for NINO
])
def test_lookalikes_are_not_found(text):
    assert not set(kinds(text)) - {"phone"}, kinds(text)


def test_iban_does_not_swallow_next_word():
    text = "IBAN DE89 3704 0044 0532 0130 00 THANKS"
    f = [x for x in find_pii(text, regions=["eu"]) if x.kind == "iban"][0]
    assert text[f.start:f.end] == "DE89 3704 0044 0532 0130 00"


def test_regions_gate_detectors():
    text = "SSN 123-45-6789"
    assert "ssn" not in kinds(text, None)          # default tenant: India only
    assert "ssn" in kinds(text, ["us"])
    assert "aadhaar" not in kinds("x", ["us"])
    # global pack always runs
    assert "iban" in kinds("DE89370400440532013000", ["in"])
    with pytest.raises(ValueError):
        normalize_regions(["xx"])


def test_emirates_id_not_mistaken_for_card():
    assert kinds("784-1990-1234567-6", ["ae"]) == ["emiratesid"]
    assert classify_text("Emirates ID 784199012345676", regions=["ae"]).sensitivity == "restricted"


def test_vault_tokenizes_and_restores_country_ids():
    v = Vault(regions=["us", "eu"], names=False)
    out = v.tokenize("SSN 123-45-6789 and again 123-45-6789, IBAN DE89 3704 0044 0532 0130 00")
    assert out == "SSN <SSN_1> and again <SSN_1>, IBAN <IBAN_1>"
    assert v.restore("ok <SSN_1>") == "ok 123-45-6789"


def test_tenant_regions_drive_llm_proxy(env):
    assert env.get("/v1/tenant")["pii_regions"] == ["in"]
    r = env.c.patch("/v1/tenant", json={"pii_regions": ["mars"]}, headers=env.admin)
    assert r.status_code == 422
    env.patch("/v1/tenant", {"pii_regions": ["IN", "us", "uk"]})
    assert env.get("/v1/tenant")["pii_regions"] == ["in", "uk", "us"]
    a = env.agent()
    SEEN.clear()
    prompt = "Applicant SSN 123-45-6789, NI AB123456C. Summarise risk."
    env.c.post("/llm/openai/v1/chat/completions", headers={"Authorization": f"Bearer {a['agent_key']}"},
               json={"model": "gpt-x", "messages": [{"role": "user", "content": prompt}]})
    sent = json.dumps(SEEN[-1]["body"])
    assert "123-45-6789" not in sent and "AB123456C" not in sent
    assert "<SSN_1>" in sent and "<NINO_1>" in sent


@pytest.mark.parametrize("fw", ["gdpr", "eu-ai-act", "soc2", "hipaa", "mas-airm"])
def test_global_compliance_packs(env, fw):
    assert fw in PACKS
    r = env.c.get(f"/v1/reports/compliance?framework={fw}", headers=env.admin)
    assert r.status_code == 200, r.text
    pack = r.json()["packs"][0]
    assert pack["framework"] == fw and len(pack["controls"]) >= 5
    assert all(c["status"] in ("evidenced", "partial", "gap") for c in pack["controls"])
