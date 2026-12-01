# Design decisions

This is a running log of why things are the way they are. Add new entries at the bottom.

## 1. Self-hosted single process, SQLite by default
NBFCs rarely let a startup's cloud sit in the path of borrower data (RBI outsourcing and IT-governance directions, data localisation). So the pilot runs as **one container inside the lender's network**, with one SQLite file on a volume. Set `SCOPEGUARD_DB_URL=postgresql://...` once volume or HA needs it, since the models are plain SQLAlchemy. Redis, queues and workers from the blueprint wait until a customer actually needs that scale.

## 2. Policy engine is pure
`policy.evaluate()` takes plain dataclasses and returns a `Decision`, with no DB and no network. That gives three things: it runs inline in about 1 ms, every rule has a unit test with no fixtures, and an auditor or pen-tester can read one ~150-line file to see exactly what is enforced.

## 3. Segment-aware globs, not `fnmatch`
With `fnmatch`, `*` matches `/`, so `loans://LN-1042/*` would also match `loans://LN-1042/x/../../LN-9999/kyc`. In our globs `*` stays inside one segment and `**` crosses segments. Any URI with a `..` or `.` segment is flagged `suspicious_uri`.

## 4. Tool arguments are percent-encoded into URI templates
The agent, or whoever injected text into it, controls tool arguments. If `loan_id="LN-1042/../LN-9"` were pasted raw into `loans://{loan_id}/kyc`, the attacker would control the URI the scope check sees. Encoding turns `/` into `%2F`, so the value stays inside one segment.

## 5. Approval only when a wall is the *only* problem
Out-of-scope, too-sensitive or post-task accesses are a plain deny. If a prompt-injected agent could page the compliance officer for approval, that would turn into an attack on the officer's attention. A wall crossing on its own can be legitimate (the analyst really was cleared), so it goes to approval. Once a crossing is denied, retries in the same task are denied without asking again.

## 6. Taint grows only on accesses that happened
A denied read put no data into the agent's context, so it does not add a group to the taint set. Otherwise one blocked attempt would poison the rest of a legitimate task.

## 7. Response inspection
Path rules can be wrong, for example when someone files KYC under `/record`. After the tool answers, the gateway classifies the content. If the content is above the ceiling, it withholds the answer (in enforce mode) and caches the tag, so the next call is blocked *before* it reaches the tool server.

## 8. One chain for accesses and admin actions
Task opened, barrier created, approval granted and mode switched all live in the same hash chain as agent accesses. An auditor sees the decision and the accesses it allowed in one ordered sequence, and an insider can't quietly back-date an approval.

## 9. SHA-256 for API keys, not bcrypt
Keys are 256-bit random values. bcrypt exists to slow down guessing of *low-entropy* human passwords, and nobody can guess a 256-bit key. A fast hash keeps per-call auth under a millisecond, and we still never store the key itself.

## 10. SSRF: allowlist plus always block link-local
A self-hosted gateway must reach internal tool servers on private IPs, so we can't block RFC 1918 ranges the way a SaaS would. Upstreams must be on `SCOPEGUARD_UPSTREAM_ALLOWLIST`, and link-local addresses (including the 169.254.169.254 cloud metadata service) are always refused.

## 11. Whole-system scopes need a reason
`loans://**` is allowed only with `broad_scope_reason` (10+ characters), which is written to the audit chain. Broad access stays possible but is always justified on the record. Walls still apply inside a broad scope.

## Known shortcuts (fix before a paying customer)
- Gateway handlers are async but make sync DB calls. That's fine for pilot volumes; move to an async driver or a threadpool later.
- The chain append lock is per process. Run one gateway process per DB, or move to Postgres with `SELECT ... FOR UPDATE`.
- Slack alerts are a plain webhook message. Interactive approve and deny buttons need a public callback URL.
- Admin auth is a single tenant admin key. RBAC (admin, compliance, analyst) and SSO come next.
