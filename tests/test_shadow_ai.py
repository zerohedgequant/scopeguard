import json
import subprocess
import sys
from pathlib import Path

from scopeguard.shadow_ai import anonymize, classify_app, parse_google, parse_microsoft, scan, scope_reach, to_html

ROOT = Path(__file__).resolve().parents[1]
G = (ROOT / "demo/sample_exports/google_tokens.csv").read_text()
M = (ROOT / "demo/sample_exports/m365.json").read_text()


def findings():
    return {f["app"]: f for f in scan(parse_google(G) + parse_microsoft(M))["findings"]}


def test_classification():
    assert classify_app("Otter.ai")[2] == "known"
    assert classify_app("LoanDesk Summary Bot")[2] == "possible"
    assert classify_app("Zoom")[2] is None
    assert classify_app("Promotion Planner")[2] is None  # 'motion' inside a word is not Motion
    assert classify_app("Gmail Labeler")[2] is None      # 'ai' inside 'Gmail' is not AI


def test_scope_levels():
    assert scope_reach("google", "https://mail.google.com/")[1] == "critical"
    assert scope_reach("google", "https://www.googleapis.com/auth/drive.file")[1] == "low"
    assert scope_reach("google", "openid") is None
    assert scope_reach("microsoft", "Files.Read.All")[1] == "critical"
    assert scope_reach("microsoft", "User.Read") is None


def test_findings_from_samples():
    f = findings()
    assert "Zoom" not in f and "Adobe Acrobat" not in f
    assert f["Fireflies.ai Notetaker"]["level"] == "critical"
    assert f["ChatGPT"]["user_count"] == 3 and f["ChatGPT"]["level"] == "high"
    assert f["Read AI Meeting Notes"]["tenant_wide"] and f["Read AI Meeting Notes"]["persistent_access"]
    assert f["Collections GPT Helper"]["ai"] == "possible" and f["Collections GPT Helper"]["level"] == "critical"
    first = scan(parse_google(G) + parse_microsoft(M))["findings"][0]
    assert first["app"] == "Read AI Meeting Notes"  # admin consent for everyone ranks first


def test_google_json_format():
    data = {"items": [{"userKey": "a@x.in", "clientId": "9", "displayText": "Perplexity",
                       "scopes": ["https://www.googleapis.com/auth/gmail.readonly"]}]}
    g = parse_google(json.dumps(data))
    assert g[0].app == "Perplexity" and scan(g)["findings"][0]["level"] == "high"


def test_anonymize_and_html_escape():
    r = scan(parse_google(G) + parse_microsoft(M))
    a = anonymize(r, "salt")
    blob = json.dumps(a)
    assert "@demo-nbfc.in" not in blob and "ALL USERS (admin consent)" in blob
    evil = parse_google("user,clientId,displayText,scopes\nx@y.in,1,<script>alert(1)</script> AI,openid\n")
    assert "<script>alert" not in to_html(scan(evil))


def test_cli(tmp_path):
    out = tmp_path / "r.html"
    p = subprocess.run([sys.executable, "-m", "scopeguard", "shadow-scan", "--google", str(ROOT / "demo/sample_exports/google_tokens.csv"),
                        "--microsoft", str(ROOT / "demo/sample_exports/m365.json"), "--out", str(out), "--anonymize",
                        "--org", "Demo NBFC"], capture_output=True, text=True, cwd=ROOT)
    assert p.returncode == 0, p.stderr
    assert "7 AI apps (+2 possible)" in p.stdout
    assert "Shadow AI scan" in out.read_text() and "@demo-nbfc.in" not in out.read_text()


def test_api_records_summary_in_chain(env):
    r = env.post("/v1/shadow-ai/scan", {"google": G, "microsoft": M, "org": "Demo NBFC"})
    assert r["summary"]["ai_apps"] == 7 and r["anonymized"]
    ev = env.get("/v1/events")[0]
    assert ev["action"] == "shadow_ai/scan" and "@demo-nbfc.in" not in json.dumps(ev)
    assert env.get("/v1/audit/verify")["ok"]
