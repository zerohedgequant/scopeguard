from datetime import datetime, timedelta

from scopeguard.policy import Access, TaskView, domain_allowed, evaluate

NOW = datetime(2026, 12, 1, 10, 0)


def task(**kw):
    base = dict(id="t", status="open", expires_at=NOW + timedelta(hours=1), allowed_scopes=["loans://LN-1042/**"],
                sensitivity_ceiling="confidential", allowed_destinations=["lender.in"], max_reads=3,
                reads_so_far=0, touched_groups=[])
    base.update(kw)
    return TaskView(**base)


def ev(access, t=None, mode="enforce", owner="nbfc-support", barriers=(), approved=(), status="active"):
    return evaluate(now=NOW, mode=mode, approvals_enabled=True, agent_status=status, owner_group=owner,
                    task=t if t is not None else task(), access=access, barriers=set(barriers), approved=set(approved))


def test_allow_in_scope():
    assert ev(Access("read", "loans://LN-1042/record", "confidential")).action == "allow"


def test_out_of_scope_denied_in_enforce_flagged_in_monitor():
    a = Access("read", "loans://LN-2000/kyc", "restricted")
    d = ev(a)
    assert d.action == "deny" and {"out_of_scope", "sensitivity_exceeded"} <= set(d.reasons)
    assert ev(a, mode="monitor").action == "flag"


def test_post_task_access():
    d = ev(Access("read", "loans://LN-1042/record", "internal"), t=task(status="closed"))
    assert d.reasons == ["post_task_access"]
    d = ev(Access("read", "loans://LN-1042/record", "internal"), t=task(expires_at=NOW - timedelta(seconds=1)))
    assert d.reasons == ["post_task_access"]


def test_traversal_never_in_scope():
    d = ev(Access("read", "loans://LN-1042/../LN-2000/kyc", "internal"))
    assert "suspicious_uri" in d.reasons and d.action == "deny"


def test_volume_budget():
    d = ev(Access("read", "loans://LN-1042/record", "internal"), t=task(reads_so_far=3))
    assert d.reasons == ["volume_exceeded"]


def test_destination_lookalike_domain_is_external():
    assert domain_allowed("mail.lender.in", ["lender.in"])
    assert not domain_allowed("evil-lender.in", ["lender.in"])
    assert not domain_allowed("lender.in.attacker.io", ["lender.in"])
    d = ev(Access("send", "mail://x@lender-backup.io", "internal", destination="lender-backup.io"),
           t=task(allowed_scopes=["mail://**", "loans://LN-1042/**"]))
    assert d.reasons == ["external_destination"]


def test_wall_owner_vs_resource_asks_compliance():
    bars = [("colending-bank-x", "nbfc-support")]
    d = ev(Access("read", "loans://LN-1042/record", "internal", groups=["colending-bank-x"]), barriers=bars)
    assert d.action == "approve_required" and d.crossing.kind == "owner_vs_resource"
    d = ev(Access("read", "loans://LN-1042/record", "internal", groups=["colending-bank-x"]), barriers=bars,
           approved=[("colending-bank-x", "nbfc-support")])
    assert d.action == "allow"


def test_wall_taint_mix_inside_one_task():
    bars = [("colending-bank-x", "nbfc-own-book")]
    t = task(allowed_scopes=["loans://**", "colending://**"], touched_groups=["nbfc-own-book"])
    d = ev(Access("read", "colending://bank-x/book", "confidential", groups=["colending-bank-x"]), t=t,
           owner=None, barriers=bars)
    assert d.action == "approve_required" and d.crossing.kind == "taint_mix"
    assert d.crossing.groups == ("colending-bank-x", "nbfc-own-book")


def test_wall_plus_other_violation_is_plain_deny():
    bars = [("colending-bank-x", "nbfc-support")]
    d = ev(Access("read", "colending://bank-x/book", "confidential", groups=["colending-bank-x"]), barriers=bars)
    assert d.action == "deny" and "out_of_scope" in d.reasons


def test_quarantine_and_untracked():
    assert ev(Access("read", "loans://LN-1042/record", "internal"), status="quarantined").action == "deny"
    d = evaluate(now=NOW, mode="enforce", approvals_enabled=True, agent_status="active", owner_group=None,
                 task=None, access=Access("read", "x://y", "internal"), barriers=set(), approved=set())
    assert d.reasons == ["untracked_agent"]
