"""LLM proxy demo: what the app sends, what the model sees, what the app gets back.

    python demo/llm_proxy_demo.py

Runs a fake model provider on :9200 and ScopeGuard on :8091. Uses plain HTTP so
it needs no SDK; the README shows the same with the OpenAI and Anthropic SDKs.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx
import uvicorn

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.update(SCOPEGUARD_OPENAI_BASE_URL="http://127.0.0.1:9200/v1", SCOPEGUARD_OPENAI_API_KEY="sk-demo-provider",
                  SCOPEGUARD_DB_URL=f"sqlite:///{tempfile.mkdtemp()}/llm.db")

from demo.mock_llm import SEEN, app as fake_model  # noqa: E402
from scopeguard.api import create_tenant_record  # noqa: E402
from scopeguard.app import create_app  # noqa: E402
from scopeguard.classify import verhoeff_check_digit  # noqa: E402

logging.getLogger("scopeguard").setLevel(logging.ERROR)
SG = "http://127.0.0.1:8091"


def main() -> None:
    sg = create_app(sweep_seconds=0)
    for app, port in ((fake_model, 9200), (sg, 8091)):
        threading.Thread(target=uvicorn.Server(uvicorn.Config(app, port=port, log_level="error")).run,
                         daemon=True).start()
    time.sleep(1.5)
    with sg.state.Session() as db:
        ten = create_tenant_record(db, "Demo NBFC Ltd")
    admin = {"Authorization": f"Bearer {ten['admin_key']}"}
    agent = httpx.post(f"{SG}/v1/agents", headers=admin,
                       json={"name": "credit-memo-writer", "owner_email": "credit@demo-nbfc.in"}).json()

    a = "4567890123" + "4"
    aadhaar = a + verhoeff_check_digit(a)
    prompt = (f"Draft a credit memo. Borrower: Asha Verma, PAN ABCPE1234K, Aadhaar {aadhaar[:4]} {aadhaar[4:8]} "
              f"{aadhaar[8:]}, salary a/c no. 50100234567812 (IFSC HDFC0001234), mobile 9876543210, "
              f"email asha.verma@gmail.com. Monthly income Rs 1.2 lakh, EMI obligations Rs 30,000.")
    print("\n1. The app sends (unchanged code, base_url points at ScopeGuard):\n  ", prompt)
    r = httpx.post(f"{SG}/llm/openai/v1/chat/completions", headers={"Authorization": f"Bearer {agent['agent_key']}"},
                   json={"model": "gpt-4o", "messages": [{"role": "user", "content": prompt}]}).json()
    print("\n2. The model provider receives:\n  ", SEEN[-1]["body"]["messages"][0]["content"])
    print("\n3. The app gets back (placeholders restored):\n  ", r["choices"][0]["message"]["content"])
    ev = [e for e in httpx.get(f"{SG}/v1/events", headers=admin).json() if e["action"] == "llm/send"][0]
    print("\n4. Audit-chain entry (no prompt text, only counts and a hash):")
    print("  ", json.dumps({k: ev[k] for k in ("seq", "decision", "reasons", "resource_uri", "resource_sensitivity",
                                                "destination")}))
    print("   pii_counts:", ev["detail"]["pii_counts"], " prompt_sha256:", ev["detail"]["prompt_sha256"][:16] + "…")
    print("   chain verified:", httpx.get(f"{SG}/v1/audit/verify", headers=admin).json()["ok"])


if __name__ == "__main__":
    main()
