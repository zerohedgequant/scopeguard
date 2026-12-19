"""Database models.

Design choice: SQLAlchemy 2.0 on SQLite by default. A self-hosted pilot at an NBFC
is one container with one file on a volume, so there is nothing else to operate.
Setting SCOPEGUARD_DB_URL to a postgresql:// URL moves the same models to
Postgres when a customer needs it (row-level security, more write throughput).

IDs are short prefixed strings ("agt_3f9a1c2b7d10") rather than integers so a
log line or a support ticket says what kind of object it refers to.
"""
from __future__ import annotations

import os
import secrets
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    inspect,
    text,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


def utcnow() -> datetime:
    """Naive UTC timestamp. SQLite drops tz info, so we store naive UTC everywhere."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(6)}"


class Base(DeclarativeBase):
    pass


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("ten"))
    name: Mapped[str] = mapped_column(String)
    # monitor: never block, only flag. enforce: block what the contract does not allow.
    mode: Mapped[str] = mapped_column(String, default="monitor")
    approvals_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    default_sensitivity: Mapped[str] = mapped_column(String, default="internal")
    admin_key_hash: Mapped[str] = mapped_column(String, unique=True)
    slack_webhook: Mapped[str | None] = mapped_column(String, nullable=True)
    # Signing secret of the Slack app whose buttons call POST /slack/actions.
    slack_signing_secret: Mapped[str | None] = mapped_column(String, nullable=True)
    # LLM proxy: tokenize (redact, restore in reply) | mask (redact, keep masked) | off (count only)
    llm_mode: Mapped[str] = mapped_column(String, default="tokenize")
    # Domains that count as inside the firm (for MNPI egress); empty = no send allowed after MNPI.
    internal_domains: Mapped[list] = mapped_column(JSON, default=list)
    # Refuse MCP servers that are missing from the trust registry (enforce mode only).
    block_unverified_servers: Mapped[bool] = mapped_column(Boolean, default=False)
    # Early warning (early_warning.py). injection_guard: off | alert (alert only) | block (default:
    # after poisoned content, the task may not send or write) | withhold (enforce mode also
    # withholds the poisoned response itself, so the agent never reads it).
    injection_guard: Mapped[str] = mapped_column(String, default="block")
    # Enforce mode: refuse calls to tools whose definition changed since approval, and hide
    # them from tools/list until a human approves the new definition.
    block_tool_drift: Mapped[bool] = mapped_column(Boolean, default=False)
    # Blocked/flagged calls by one agent within 5 minutes that raise an attack_burst alert (0 = off).
    burst_threshold: Mapped[int] = mapped_column(Integer, default=10)
    # Quarantine the agent automatically when a burst trips.
    burst_quarantine: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ApiKey(Base):
    """Named, role-scoped keys for people and tools, besides the tenant's bootstrap admin key."""

    __tablename__ = "api_keys"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("key"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    name: Mapped[str] = mapped_column(String)  # who holds it, e.g. "cco@lender.in"
    role: Mapped[str] = mapped_column(String)  # admin | compliance | analyst | auditor
    key_hash: Mapped[str] = mapped_column(String, unique=True)
    created_by: Mapped[str] = mapped_column(String)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Person(Base):
    """A staff member pushed by the identity provider over SCIM (Okta, Microsoft Entra ID)."""

    __tablename__ = "people"
    __table_args__ = (UniqueConstraint("tenant_id", "user_name"),)
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("usr"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    external_id: Mapped[str | None] = mapped_column(String, nullable=True)
    user_name: Mapped[str] = mapped_column(String)  # usually the email / UPN
    display_name: Mapped[str | None] = mapped_column(String, nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class DirGroup(Base):
    """A directory group; its display name is what barriers and owner groups refer to."""

    __tablename__ = "dir_groups"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("grp"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    external_id: Mapped[str | None] = mapped_column(String, nullable=True)
    display_name: Mapped[str] = mapped_column(String)
    members: Mapped[list] = mapped_column(JSON, default=list)  # Person ids


class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("agt"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    name: Mapped[str] = mapped_column(String)
    owner_email: Mapped[str] = mapped_column(String)
    owner_group: Mapped[str | None] = mapped_column(String, nullable=True)
    key_hash: Mapped[str] = mapped_column(String, unique=True)
    upstream_url: Mapped[str | None] = mapped_column(String, nullable=True)
    # Maps MCP tool names to the resource they touch, e.g.
    # {"get_kyc": {"action": "read", "uri": "loans://{loan_id}/kyc"}}
    tool_map: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String, default="active")  # active | quarantined
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Task(Base):
    """The Task Contract: purpose, scopes, ceiling, destinations, budget, expiry."""

    __tablename__ = "tasks"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("tsk"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), index=True)
    requested_by: Mapped[str] = mapped_column(String)
    purpose: Mapped[str] = mapped_column(Text)
    allowed_scopes: Mapped[list] = mapped_column(JSON, default=list)
    sensitivity_ceiling: Mapped[str] = mapped_column(String, default="internal")
    allowed_destinations: Mapped[list] = mapped_column(JSON, default=list)
    max_reads: Mapped[int] = mapped_column(Integer, default=100)
    broad_scope_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    reads_so_far: Mapped[int] = mapped_column(Integer, default=0)
    # Taint set: groups whose data this task has already read. Only grows.
    touched_groups: Mapped[list] = mapped_column(JSON, default=list)
    # True once the task has read material non-public information (restricted-list hit).
    mnpi: Mapped[bool] = mapped_column(Boolean, default=False)
    # Highest sensitivity read so far; used to stop exfiltration after a sensitive read.
    max_sensitivity_read: Mapped[str] = mapped_column(String, default="public")
    status: Mapped[str] = mapped_column(String, default="open")  # open | closed
    opened_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    close_reason: Mapped[str | None] = mapped_column(String, nullable=True)
    # Red-team task: every call is evaluated and logged but never forwarded to the tool server,
    # and it pages nobody. Opened by `python -m scopeguard redteam`.
    redteam: Mapped[bool] = mapped_column(Boolean, default=False)
    # Set when a response this task read looked like a prompt injection. From then on the
    # task may not send or write (injection_followup) until compliance clears it.
    injection_seen: Mapped[bool] = mapped_column(Boolean, default=False)
    injection_source: Mapped[str | None] = mapped_column(String, nullable=True)


class ResourceRule(Base):
    """Layer-1 classification: path rules set by the customer.

    Example: pattern "colending://bank-x/**" -> sensitivity confidential,
    groups ["colending-bank-x"].
    """

    __tablename__ = "resource_rules"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("rr"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    pattern: Mapped[str] = mapped_column(String)
    sensitivity: Mapped[str | None] = mapped_column(String, nullable=True)
    groups: Mapped[list] = mapped_column(JSON, default=list)
    tags: Mapped[list] = mapped_column(JSON, default=list)


class ResourceTag(Base):
    """Cache of what content classification learned about a resource.

    We store tags, a content hash and a redacted snippet. Never raw content.
    """

    __tablename__ = "resource_tags"
    __table_args__ = (UniqueConstraint("tenant_id", "uri"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    uri: Mapped[str] = mapped_column(String)
    sensitivity: Mapped[str] = mapped_column(String)
    tags: Mapped[list] = mapped_column(JSON, default=list)
    content_hash: Mapped[str | None] = mapped_column(String, nullable=True)
    classified_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RestrictedTerm(Base):
    """Restricted / watch list entry: a ticker, company, deal code name or person.

    When it appears in content an agent reads, the content joins `group` for
    wall checks (walls on content, not just folders), and `mnpi` marks the
    task so nothing more may leave the firm or reach a trading tool.
    """

    __tablename__ = "restricted_terms"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("rt"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    term: Mapped[str] = mapped_column(String)
    kind: Mapped[str] = mapped_column(String, default="company")  # ticker | company | deal_code | person
    group: Mapped[str] = mapped_column(String)
    mnpi: Mapped[bool] = mapped_column(Boolean, default=True)
    added_by: Mapped[str] = mapped_column(String, default="compliance")
    added_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Barrier(Base):
    """An information barrier: a pair of groups whose data must not mix."""

    __tablename__ = "barriers"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("bar"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    group_a: Mapped[str] = mapped_column(String)
    group_b: Mapped[str] = mapped_column(String)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)


class Approval(Base):
    """A wall-crossing request and, once decided, the compliance decision."""

    __tablename__ = "approvals"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("apr"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id"), index=True)
    agent_id: Mapped[str] = mapped_column(String)
    group_a: Mapped[str] = mapped_column(String)
    group_b: Mapped[str] = mapped_column(String)
    resource_uri: Mapped[str] = mapped_column(String)
    kind: Mapped[str] = mapped_column(String, default="wall")  # wall | action
    # For action approvals: hash of tool + arguments, so an approval covers exactly one call.
    action_key: Mapped[str | None] = mapped_column(String, nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String, default="pending")  # pending | approved | denied
    requested_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    decided_by: Mapped[str | None] = mapped_column(String, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Event(Base):
    """One entry in the tenant's hash-chained audit log.

    kind="access" is an agent touching data; kind="admin" is a human action
    (task opened, wall approved, mode changed). Both live in the same chain so
    an auditor sees decisions and the accesses they allowed in one sequence.
    """

    __tablename__ = "events"
    __table_args__ = (UniqueConstraint("tenant_id", "seq"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    ts: Mapped[str] = mapped_column(String)  # ISO-8601 string so hashing round-trips exactly
    kind: Mapped[str] = mapped_column(String, default="access")
    source: Mapped[str] = mapped_column(String, default="mcp_gateway")
    agent_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    task_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    actor: Mapped[str | None] = mapped_column(String, nullable=True)
    action: Mapped[str] = mapped_column(String)
    tool: Mapped[str | None] = mapped_column(String, nullable=True)
    resource_uri: Mapped[str | None] = mapped_column(String, nullable=True)
    resource_sensitivity: Mapped[str | None] = mapped_column(String, nullable=True)
    resource_groups: Mapped[list] = mapped_column(JSON, default=list)
    destination: Mapped[str | None] = mapped_column(String, nullable=True)
    bytes: Mapped[int] = mapped_column(Integer, default=0)
    decision: Mapped[str] = mapped_column(String)
    reasons: Mapped[list] = mapped_column(JSON, default=list)
    snippet_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)
    server_name: Mapped[str | None] = mapped_column(String, nullable=True)
    server_version: Mapped[str | None] = mapped_column(String, nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String)
    hash: Mapped[str] = mapped_column(String)


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("alr"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("events.id"))
    detector: Mapped[str] = mapped_column(String)
    severity: Mapped[str] = mapped_column(String)
    score: Mapped[float] = mapped_column()
    status: Mapped[str] = mapped_column(String, default="open")  # open | acknowledged | resolved | false_positive
    dedupe_key: Mapped[str] = mapped_column(String, index=True)
    explanation: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Asset(Base):
    """Tool servers and clients seen in MCP initialize handshakes (inventory for later patch-lag work)."""

    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("tenant_id", "kind", "name", "version"),)
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("ast"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    kind: Mapped[str] = mapped_column(String)  # mcp_server | mcp_client
    name: Mapped[str] = mapped_column(String)
    version: Mapped[str] = mapped_column(String)
    agent_id: Mapped[str | None] = mapped_column(String, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Advisory(Base):
    """One vulnerability advisory for one MCP server package, imported in OSV format."""

    __tablename__ = "advisories"
    __table_args__ = (UniqueConstraint("tenant_id", "advisory_id", "package"),)
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("adv"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    advisory_id: Mapped[str] = mapped_column(String)  # e.g. GHSA-xxxx or CVE-2026-1234
    package: Mapped[str] = mapped_column(String)  # lower-cased package or MCP server name
    aliases: Mapped[list] = mapped_column(JSON, default=list)  # other names the server reports
    ranges: Mapped[list] = mapped_column(JSON, default=list)  # OSV range events
    versions: Mapped[list] = mapped_column(JSON, default=list)  # explicitly listed affected versions
    severity: Mapped[str] = mapped_column(String, default="high")
    summary: Mapped[str] = mapped_column(Text, default="")
    references: Mapped[list] = mapped_column(JSON, default=list)
    imported_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class TrustedServer(Base):
    """An entry of the MCP server trust registry: who publishes it and which versions are vetted."""

    __tablename__ = "trusted_servers"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("trs"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    name: Mapped[str] = mapped_column(String)
    publisher: Mapped[str] = mapped_column(String, default="")
    versions: Mapped[str] = mapped_column(String, default="")  # PEP 440 specifier, "" = any
    source: Mapped[str] = mapped_column(String, default="")
    added_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class VirtualPatch(Base):
    """A restrict-only rule that blocks (or flags) a known-bad call pattern until the real fix ships.

    Life cycle: draft -> shadow (log what it would block) -> active (block) -> retired.
    Active patches always carry an expiry so a forgotten patch cannot block forever.
    """

    __tablename__ = "virtual_patches"
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("vp"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    name: Mapped[str] = mapped_column(String)
    description: Mapped[str] = mapped_column(Text, default="")
    advisory_id: Mapped[str | None] = mapped_column(String, nullable=True)
    source: Mapped[str] = mapped_column(String, default="manual")  # manual | advisory | llm
    match: Mapped[dict] = mapped_column(JSON, default=dict)
    effect: Mapped[str] = mapped_column(String, default="deny")  # deny | flag
    state: Mapped[str] = mapped_column(String, default="draft")  # draft | shadow | active | retired
    on_trip: Mapped[str] = mapped_column(String, default="alert")  # alert | rollback
    max_blocks_per_hour: Mapped[int] = mapped_column(Integer, default=100)
    window_start: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    window_blocks: Mapped[int] = mapped_column(Integer, default=0)
    blocks: Mapped[int] = mapped_column(Integer, default=0)
    shadow_hits: Mapped[int] = mapped_column(Integer, default=0)
    last_replay: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    replayed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    tripped_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_by: Mapped[str] = mapped_column(String, default="admin")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class ToolBaseline(Base):
    """The approved definition of one MCP tool, to catch a rug pull (definition changed later)
    and tool poisoning (instructions hidden in the description the model reads)."""

    __tablename__ = "tool_baselines"
    __table_args__ = (UniqueConstraint("tenant_id", "server", "tool"),)
    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: new_id("tbl"))
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    server: Mapped[str] = mapped_column(String)
    tool: Mapped[str] = mapped_column(String)
    fingerprint: Mapped[str | None] = mapped_column(String, nullable=True)  # approved definition
    description: Mapped[str] = mapped_column(Text, default="")
    pending_fingerprint: Mapped[str | None] = mapped_column(String, nullable=True)  # seen, not yet approved
    pending_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String, default="approved")  # approved | pending
    poisoned: Mapped[bool] = mapped_column(Boolean, default=False)
    poison_signals: Mapped[list] = mapped_column(JSON, default=list)
    cleared_fingerprint: Mapped[str | None] = mapped_column(String, nullable=True)
    approved_by: Mapped[str | None] = mapped_column(String, nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


def make_engine(url: str | None = None):
    url = url or os.environ.get("SCOPEGUARD_DB_URL", "sqlite:///./scopeguard.db")
    kwargs = {}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    engine = create_engine(url, **kwargs)
    Base.metadata.create_all(engine)
    upgrade_schema(engine)
    return engine


def upgrade_schema(engine) -> list[str]:
    """Additive migrations: add any column the models have and the database lacks.

    ScopeGuard runs as one container with one database, and every schema change
    so far only adds a column. So instead of an Alembic history, compare the
    models with the live tables at startup and ALTER TABLE ... ADD COLUMN for
    what is missing, filling the model's default into existing rows. Renames or
    drops would need a real migration tool; add Alembic when the first one does.
    """
    added = []
    insp = inspect(engine)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            if not insp.has_table(table.name):
                continue
            have = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name in have:
                    continue
                ddl = f'ALTER TABLE {table.name} ADD COLUMN {col.name} {col.type.compile(engine.dialect)}'
                conn.execute(text(ddl))
                default = col.default.arg if col.default is not None and not callable(col.default.arg) else None
                if default is not None:
                    conn.execute(text(f"UPDATE {table.name} SET {col.name} = :v"), {"v": default})
                added.append(f"{table.name}.{col.name}")
    return added


def make_sessionmaker(engine):
    return sessionmaker(bind=engine, expire_on_commit=False)
