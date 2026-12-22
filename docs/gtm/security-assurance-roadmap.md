# Security assurance roadmap: pen test, ISO 27001, SOC 2

A security product gets asked "who secures you?" in the first vendor-risk questionnaire. The plan's order: **pen test before the first paid enterprise deal; ISO/IEC 27001 when Indian enterprise customers ask; SOC 2 when you sell abroad.** Indian BFSI buyers ask for ISO 27001 more often than SOC 2.

Costs and timelines below are rough planning ranges, not quotes. Get two or three quotes for each.

## Stage 0: now, before any paid customer (free to cheap, mostly your time)

- [ ] **Secure development basics** in the repo
  - [x] CI runs tests and lint on every PR
  - [x] Add dependency scanning (`pip-audit` in CI) and GitHub Dependabot alerts
  - [x] Add secret scanning (`gitleaks` in CI; also turn on GitHub's built-in if your plan has it)
  - [x] Add a SAST pass (`bandit -r scopeguard`) to CI and triage what it finds
  - [x] Sign release images (cosign) and publish an SBOM (CycloneDX) with every release
- [x] **SECURITY.md**: how to report a vulnerability, response targets, a dedicated security@ mailbox
- [ ] **Threat model** for the gateway (one page): trust boundaries are agent → gateway, gateway → tool server, admin API, Slack callback and the database. Most of this is already in DECISIONS.md, so collect it in one place.
- [ ] **Vendor-risk answer pack**: pre-filled answers to a typical NBFC vendor questionnaire (data location, encryption, access, incident response, BCP, sub-processors). Since ScopeGuard is self-hosted, many answers are "runs in your environment; we have no access by default", which is a strong position. Write it down once.
- [ ] **Your own hygiene**: hardware security keys on GitHub, Google and cloud accounts; a password manager; a separate laptop profile for client work.

## Stage 1: before the first paid enterprise deal (Rs. 2–5 lakh, 3–6 weeks)

- [ ] **Independent pen test / VAPT** of ScopeGuard itself
  - Use a **CERT-In empanelled auditor**. Indian regulated buyers recognise the list, and some require it.
  - Scope: the gateway (`/mcp`, `/llm`), admin API and role keys, Slack callback signature checks, SCIM, the dashboard, the container image and the Helm chart defaults.
  - Ask for a retest after fixes, and a **letter of attestation** you can share under NDA. Customers want the letter, not the raw report.
- [ ] Fix all critical and high findings before sharing the attestation; document accepted risks for the rest.
- [ ] **Insurance**: professional indemnity (E&O) and cyber liability before enforce mode goes live at any customer.
- [ ] **Incident response runbook**: who is on call (you), how customers reach you, the vulnerability disclosure timeline (subscription terms say 72 hours for high or critical), and a template customer notice.

## Stage 2: ISO/IEC 27001 (when 2–3 Indian customers ask; 6–9 months; roughly Rs. 6–15 lakh all-in for a tiny company)

For a 1–3 person company the ISMS is small, but it has to be real.

- [ ] Define scope: "development, release and support of the ScopeGuard software". Customer data is out of scope because it's self-hosted. This keeps the scope small.
- [ ] Risk assessment and Statement of Applicability (Annex A controls, 2022 version)
- [ ] Core policies (information security, access control, secure development, supplier, incident, BCP, acceptable use), kept short and actually followed
- [ ] Evidence habits from day one: access reviews quarterly, a change log (the git history and PRs already are one), backup tests, onboarding and offboarding records
- [ ] Internal audit and a management review (can be done by an independent consultant)
- [ ] Stage 1 and Stage 2 certification audits by an **accredited** certification body (check accreditation, for example through NABCB or an IAF member)
- [ ] Optional at the same time: **ISO/IEC 42001** (AI management system). Few vendors have it yet, so it helps a pitch to AI-heavy buyers, but only after 27001.

Tools: a compliance-automation platform can save time but costs money each year. With one product and a small team, a well-kept shared drive and a checklist (this file) is enough for a first certification.

## Stage 3: SOC 2 (when selling to US customers; 9–15 months)

- [ ] Choose Trust Services Criteria: Security (required), plus Availability and Confidentiality if customers ask
- [ ] **Type I** (design at a point in time) first, then **Type II** over a 3–12 month observation window
- [ ] Reuse the ISO 27001 ISMS evidence. Most controls map across.
- [ ] Engage a licensed CPA firm for the audit (it can't be the same firm that helped you prepare)

## Stage 4: product-specific assurance (as customers grow)

- [ ] Publish the red-team report (`python -m scopeguard redteam`) and the audit-chain verification method as part of a public security page
- [ ] Bug bounty: start private and small (invite-only) once there are paying customers
- [ ] Annual pen test, and a retest after any major architecture change (for example, moving to multi-process Postgres)

## What to show a customer at each stage

| Stage | You can say |
|---|---|
| 0 | "Self-hosted, no data leaves you, open design notes, CI-tested, SBOM with every release." |
| 1 | "Independently pen tested by a CERT-In empanelled firm, attestation available under NDA; insured." |
| 2 | "ISO/IEC 27001 certified for development and support." |
| 3 | "SOC 2 Type II report available under NDA." |
