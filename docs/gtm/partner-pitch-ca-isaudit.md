# CA / IS-audit firm partner kit

Why partners: they already audit NBFCs every year (IS audit, internal audit, concurrent audit), they're trusted, and their clients are starting to ask about AI. You bring a tool and the AI-specific method. They bring the client and the audit relationship. That replaces a full-time salesperson.

Who to approach: partners and directors of IS-audit practices at CA firms with NBFC or HFC clients, CISA/DISA holders, and small cyber-advisory firms on the CERT-In empanelled list that do VAPT for lenders.

---

## Pitch email

**Subject:** An AI-agent workstream for your NBFC IS-audit clients

Dear {name},

I'm a CA, and I've built a tool that answers a question your NBFC clients will soon be asked: which customer data can our AI assistants and agents read, and can we prove they only read what each task needed?

How it would work with your firm:
- You offer an **"AI and data-access review against RBI IT governance and DPDP"** as an add-on to the IS audit you already do, under your firm's name.
- I run the tooling and the AI-specific testing: an agent inventory, data reach, a red-team of the agent's permissions, and an evidence pack mapped to control themes. Your team owns the client relationship, the review and the opinion.
- Typical engagement: 2 to 3 weeks, fixed fee. A revenue split or referral fee is open for discussion (see terms below).

I can show you a 15-minute demo on dummy lender data, including a prompt-injection attempt being caught and the evidence report it produces. Would {day} work?

Regards,
{name}, CA
{phone}

## One-page brief (to attach or leave behind)

**The problem.** Lenders are wiring AI assistants into loan servicing, collections and support. These agents usually connect with a broad service account. Asked "could the bot have read any borrower's KYC?", the honest answer is often yes, and nobody can show what it did read.

**What the review delivers.**
1. An inventory of AI agents, tools and model providers in use, including "shadow AI" apps found from Google or Microsoft 365 OAuth grants.
2. Data reach for each agent: which systems and data classes it can access, against what its job needs.
3. An assume-breach test: a scripted set of attacks a hijacked agent would try, run as a dry run so nothing reaches production systems.
4. An evidence pack mapped to RBI IT governance, RBI IT outsourcing and DPDP themes, with a tamper-evident log of every access observed during the review window.
5. A remediation plan, with the option to keep the monitor running.

**Why it's credible.** The tool is self-hosted inside the client's network, so data doesn't leave them. During the review it runs in monitor mode with approvals switched off, so it records but never blocks. Its audit log is hash-chained, so the evidence can be verified independently.

**Not legal advice.** The firm forms the audit opinion. The pack lists control themes and evidence, and quotes regulation text only where it has been verified.

## Proposed commercial terms (starting point, adjust per firm)

| Model | How it works | Split |
|---|---|---|
| Referral | Firm introduces, ScopeGuard contracts and delivers | 15–20% of the first-year fee to the firm |
| Joint delivery | Firm contracts the client and leads; ScopeGuard subcontracted for tooling and testing | Firm 40–50% / ScopeGuard 50–60% of the review fee |
| Subscription follow-on | Client keeps ScopeGuard after the review | 10–15% of first-year subscription to the introducing firm |

Put any split in a short written partner agreement (non-exclusive, 12 months, a non-solicit of each other's staff, confidentiality, and who carries professional liability). Have it reviewed. Check that the firm's independence rules allow a referral fee where they are also the statutory or IS auditor of that client. Under ICAI rules, some arrangements may not be allowed for audit clients, so ask their partner to confirm.

## Joint engagement scope (2 weeks)

| Day | Activity | Owner |
|---|---|---|
| 1–2 | Kick-off, agent and tool inventory interviews, Shadow AI scan export | Firm + ScopeGuard |
| 3 | Install ScopeGuard in monitor mode in the client's environment (one container) | ScopeGuard + client IT |
| 3–9 | Observe live agent traffic; tune path rules | ScopeGuard |
| 8 | Red-team dry run against each agent's contract | ScopeGuard |
| 10–11 | Evidence pack and findings | ScopeGuard drafts, firm reviews |
| 12 | Read-out to CISO and CCO; remediation plan; optional pilot proposal | Firm leads |

## Objections you will hear

- **"Our clients don't have AI agents yet."** Then the Shadow AI scan is the finding. Staff have usually already connected AI apps to company mail and drives.
- **"We can do this with our existing checklist."** A checklist asks whether access is controlled. This shows what the agent actually accessed, with evidence.
- **"Liability if your tool breaks something."** During reviews it runs in monitor mode with approvals and virtual patches off. It passes every call through unchanged and only records it, and removing it is a one-line config change back to the original tool address.
