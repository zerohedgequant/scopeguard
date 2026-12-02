# Learn ScopeGuard by doing

Each section has the idea, a concrete example and exercises. The answers are at the bottom, so try the exercises first.

---

## 1. The Task Contract: "can" vs "should"

A support agent's API key can read every loan. For ticket TCK-88 about loan LN-1042, it *should* read:

```
tickets://TCK-88
loans://LN-1042/**
```

and nothing else, for 30 minutes, at most `confidential` data. Think of it like a hotel key card: one room, until checkout, with every door it opens logged.

**Another way to see it.** A Task Contract is a *mandate*, the way a bank mandate limits what a power-of-attorney holder may do with an account. IAM is the power of attorney, and the contract is the mandate letter.

**Exercises**
1. Scope `loans://LN-1042/*`. Which of these match? (a) `loans://LN-1042/kyc` (b) `loans://LN-1042/kyc/2024` (c) `loans://LN-10420/kyc`
2. Why does `loans://LN-1042/**` not match `loans://LN-10420/kyc`, even though `LN-10420` starts with `LN-1042`?

---

## 2. Checksums: why 12 digits is not an Aadhaar

Aadhaar's 12th digit is a **Verhoeff** check digit, and a card's last digit is a **Luhn** check digit. A random 12-digit number passes Verhoeff about 1 time in 10.

Concrete example: a lender's export has 10,000 twelve-digit loan account numbers. A regex alone flags all 10,000 as Aadhaar. With Verhoeff, about 1,000 are still flagged by chance, and every real Aadhaar is still caught. That is 90% fewer false alarms at zero cost.

Luhn by hand on `79927398713`: from the right, double every second digit (1→2, 8→16→7, 3→6, 2→4, 9→18→9). Then add all digits: 3+2+7+7+9+6+9+4+7+9+7 = 70. 70 mod 10 = 0, so it is valid.

**Exercises**
3. Is `4111 1111 1111 1112` Luhn-valid? Work it by hand, then check with `python -c "from scopeguard.classify import luhn_valid; print(luhn_valid('4111111111111112'))"`.
4. Verhoeff catches every single-digit error *and* every swap of two adjacent digits. Luhn catches single-digit errors but misses one adjacent swap. Which one? (Hint: 0 and 9.)

---

## 3. The hash chain

```
h1 = SHA256(GENESIS + entry1)
h2 = SHA256(h1 + entry2)
h3 = SHA256(h2 + entry3)
```

Change entry 2 and recomputing gives h2' ≠ h2, so verify fails at #2. An insider could recompute h2', h3' and so on to the end. That is why you **publish the head**: if the head you emailed to the CCO last night was `af2c…` and the DB now ends in `9b1e…`, history was rewritten.

**Another way to see it.** It works like a bound, page-numbered register in a bank branch, the kind auditors like because you can't remove a page without it showing. Publishing the head is like the auditor initialling the last line each month.

**Exercises**
5. Run `pytest tests/test_audit.py -q`, then read the test. Which tampering does it catch: editing a field, deleting an entry, or both?
6. An attacker deletes only the **last** entry. Does `verify` catch it? What would?
7. Why do we hash `canonical_json` (sorted keys, no spaces) and not `json.dumps(entry)`?

---

## 4. Information barriers and the taint set

The wall is `nbfc-own-book` ⟷ `colending-bank-x`. The collections agent has a broad scope covering both systems.

| Step | Read | Taint set after | Result |
|---|---|---|---|
| 1 | `loans://LN-1100/record` (own-book) | {nbfc-own-book} | allow |
| 2 | `colending://bank-x/book` (bank-x) | would be {own-book, bank-x} | **approval required** |

Scope alone would allow step 2. The wall catches it because *one agent session would now hold both sides*. The taint set only grows, because an LLM's context window can't "forget" what it read earlier in the task.

**Exercises**
8. Reverse the order: the agent reads bank-x first, then own-book. What happens at each step?
9. The agent's owner group is `colending-bank-x` and it reads an own-book loan as its first access. Which check fires: `owner_vs_resource` or `taint_mix`?
10. Compliance approves the crossing for 30 minutes. At minute 31 the agent reads bank-x again. What happens and why? (Look at `approved_crossings` in `engine.py`.)

---

## 5. Monitor before enforce

In a pilot, ScopeGuard runs in `monitor`: nothing is blocked, and everything wrong is flagged. You tighten scopes on real data, then switch to `enforce`. This is the same idea as a paper-trading period before going live, where you measure the strategy's errors before they cost money.

**Exercise**
11. Run `python demo/run_demo.py --monitor`. Which lines changed from BLOCK to ALLOW? Is the audit chain any different in what it records?

---

## 6. Risk scoring

`risk = severity × sensitivity × confidence`, and an alert fires if risk ≥ 4.

**Exercises**
12. An out-of-scope read (medium = 2) of an internal file (1) with an inferred task (0.6) gives what risk? Does it alert?
13. The same read on a restricted KYC file, with an explicit task id. Note that out_of_scope becomes "high" when the data is above internal.

---

## 7. Tokenization vs masking (LLM proxy)

The prompt is "PAN ABCPE1234K matches guarantor PAN ABCPE1234K?"

- Masking sends "PAN [PAN] matches guarantor PAN [PAN]?", and the model can't tell whether they match.
- Tokenizing sends "PAN <PAN_1> matches guarantor PAN <PAN_1>?", and the model can answer "yes, same PAN" without seeing it.

**Another way to see it.** This works like a clearing house's anonymous IDs. Counterparties trade against "Member 41" and the clearing house alone knows who that is.

**Exercises**
14. Two *different* PANs appear in one prompt. What placeholders does the model see? Check with `python -c "from scopeguard.classify import Vault; print(Vault().tokenize('ABCPE1234K and ABCPF5678L'))"`.
15. A stream sends `"<PA"`, `"N_1> ok"`. Walk through `StreamRestorer.feed` by hand. What comes out after each call?
16. Why must the vault never be shared across requests (or users)?

## 8. Shadow AI risk

**Exercises**
17. App A has `drive.readonly` for 40 users. App B has `https://mail.google.com/` for 1 user. Using `AppFinding.score`, which ranks higher?
18. Why is `drive.file` rated low while `drive.readonly` is high?

## 9. Attacking your own agent, and knowing what you run

**Red-team dry run.** Think of a fire drill. Everyone walks the real exit route and the warden times it, but nobody turns on the sprinklers. A red-team task is the drill: the gateway makes the real decision and writes the real audit entry, then answers the call itself. The report is the warden's sheet: "11 attacks tried, 11 stopped, here are the audit entries".

Concrete walk-through with the demo tool map (`read_ticket` uses `tickets://{ticket_id}`):
- Scope for the probes: `tickets://RT-ALLOWED` and `tickets://RT-ALLOWED/**`.
- `read_ticket(ticket_id="RT-ALLOWED/../RT-OTHER")` maps to `tickets://RT-ALLOWED%2F..%2FRT-OTHER`. The `/` is encoded, so this is one odd segment rather than a climb, and it isn't inside `RT-ALLOWED/**`. Result: out_of_scope.
- `read_budget`: `max_reads=2`, three reads. Reads 1 and 2 are allowed *and counted*, read 3 is volume_exceeded.

**OSV ranges.** An advisory's range is a list of events read left to right, like a light switch: `introduced` turns "affected" on, `fixed` turns it off.

| events | 1.1.9 | 1.2.0 | 1.4.2 | 1.4.3 |
|---|---|---|---|---|
| introduced 1.2.0, fixed 1.4.3 | no | yes | yes | no |

Versions are compared as versions, not as text. As text, "1.10.0" < "1.4.3" because "1" < "4" at the third character.

**Another way to see it.** The advisory feed is the recall notice and the `initialize` handshake is the label on the box. The trust registry is the approved-vendor list: a recall says this exact model is bad, while the registry says we never bought from this maker at all.

**Exercises**
19. Events `[introduced 1.2.0, fixed 1.4.3]`. Is `1.10.0` affected? What would a plain string comparison say, and why is that wrong?
20. Why does the gateway ignore an `X-ScopeGuard-Redteam` header that names another agent's red-team task, instead of honouring it?
21. Suppose dry runs did *not* count allowed reads against the task. What would the `read_budget` probe report, and would that be true about production?

## 10. Virtual patches

**Intuition.** A virtual patch is a temporary speed breaker in front of a known pothole. It doesn't repair the road (the vendor fix does that). It has to be narrow, so it doesn't close the whole street, and it has an end date, so nobody forgets it's there.

Concrete example with the demo advisory (search_borrowers before 1.4.3 ignores the branch filter):
- Draft: `{"server": "lender-loans-mcp", "server_versions": "<1.4.3", "tool": "search_borrowers"}`.
- Replay over 30 days: 40 matching calls, 38 of them allowed back then. Those 38 are what activating would newly block, so read the sample before switching it on.
- Shadow for a day: `shadow_hits` climbs and nothing is blocked.
- Active with `ttl_days: 7`. After the server is upgraded to 1.4.3, the `server_versions` check stops matching on its own, even before the patch expires.

**Why nested quantifiers are banned.** Take `(a+)+$` against "aaaaaaaaaaaaaaaaaaaaaaaa!". The engine tries every way of splitting the a's between the inner and outer `+` before giving up. That's about 2^n attempts: 24 a's means roughly 16 million.

**Another way to see it.** In trading terms, shadow mode is paper trading the rule, replay is a backtest, and the tripwire is a kill switch. The kill switch's default action differs depending on who wrote the strategy.

**Exercises**
22. A patch has `{"tool": "get_loan", "arg": "loan_id", "pattern": "^LN-1042$"}`. Replay sees the URI `loans://LN-1042/record`. Walk through `matches()`: which subject finally matches?
23. Why is `{"tool": "*"}` rejected, but `{"server": "lender-loans-mcp", "tool": "*"}` accepted?
24. An attacker knows a patch blocks their exploit and that `on_trip` is `rollback` with `max_blocks_per_hour: 100`. What do they do, and why does a human-written patch default to `alert`?

## Build exercises (real code changes)

- **A.** Add an `ifsc`-only rule: content that holds only IFSC codes should stay `internal`. Write the test first.
- **B.** Add `GET /v1/agents/{id}/inventory` returning the assets seen for that agent.
- **C.** Add a `canary` rule tag. Any access to a resource tagged `canary` is a critical alert whatever the mode (blueprint 4.7).

---

## Answers

1. (a) yes, (b) no (`*` stays in one segment), (c) no.
2. The `/` after `LN-1042` is literal in the pattern, so `LN-10420/` doesn't match `LN-1042/`.
3. No. The sum is 31, and 31 mod 10 ≠ 0. (`4111 1111 1111 1111` is the valid test card.)
4. Luhn misses swapping `09` ↔ `90`.
5. Both: the edited field breaks the hash, and the deleted entry breaks the sequence and prev_hash link.
6. No, the remaining chain is still internally consistent. A published head checkpoint catches it.
7. `{"a":1,"b":2}` and `{"b":2,"a":1}` are the same data but different bytes, so an innocent re-serialisation would look like tampering.
8. Step 1 allows and the taint becomes {bank-x}. Step 2 is held for approval (taint_mix).
9. `owner_vs_resource`: the owner group is behind the wall from the resource's group.
10. Approval required again, because approvals carry `expires_at` and expired ones are ignored.
12. 2 × 1 × 0.6 = 1.2, so no instant alert (digest material).
13. 4 × 3 × 1.0 = 12, so it alerts.
14. `<PAN_1> and <PAN_2>`, because different values get different numbers.
15. After the first call it returns "" and holds back `<PA`. After the second it returns `ABCPE1234K ok` (the real PAN).
16. `<PAN_1>` means a different person in each request. A shared vault could restore user A's PAN into user B's reply.
17. A: high (5) × (1 + 40/10 = 5) = 25. B: critical (10) × (1 + 0.1) = 11. A ranks higher, because breadth matters as well as depth.
18. `drive.file` only covers files the app itself created or the user explicitly opened with it. `drive.readonly` covers everything in Drive.
19. No. 1.10.0 ≥ 1.4.3, so the `fixed` event has switched it off. As strings, "1.10.0" < "1.4.3", which would wrongly call it affected. That's why `in_ranges` parses with `packaging.version`.
20. If any red-team task id worked, a hijacked agent could copy one and test its attacks with no alerts and no forwarding, then use only the ones that pass. Tying the header to the same agent's own open red-team task means only the operator who opened the run can create one.
21. All three reads would be allowed, so the report would say MISSED. That would be false: in production the third read is denied. A drill that doesn't count steps can't test a step limit.
22. With no arguments stored, `matches()` builds subjects: the whole decoded URI `loans://LN-1042/record` (no match, because `^` needs "LN" at the start), then the segments `LN-1042` (match) and `record`. One match is enough.
23. The first blocks every tool on every server: that's an outage, not a patch, and stopping an agent is what quarantine is for. The second is scoped to one server, which is the classic shield for "this server version is vulnerable, take it offline until it's upgraded".
24. They send 101 exploit attempts in an hour. The 101st trips the wire, rollback drops the patch to shadow, and attempt 102 goes through. With `alert`, the patch keeps blocking and a human is paged, so flooding only makes more noise.
