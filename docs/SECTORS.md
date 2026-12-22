# Sector packs

ScopeGuard is not a lending product. It is one engine for any company that lets AI agents near customer data: Task Contracts, information barriers, response inspection, the LLM proxy and the hash-chained audit log work the same way in a hospital as in an NBFC.

What changes from one sector to the next is four things, and a sector pack carries all four:

| | What changes | Lending | Healthcare | E-commerce |
|---|---|---|---|---|
| 1 | Identifiers in the data | CKYC, loan account, bureau score | ABHA number, UHID, ICD-10 diagnosis | CVV, card expiry, GSTIN, delivery address |
| 2 | Labels before a person's name | Borrower:, Guarantor: | Patient:, Next of kin: | Ship to:, Bill to: |
| 3 | Sensitive resources and walls | own book / co-lending partner | research / clinical care | marketing / payments |
| 4 | What compliance will ask for | RBI IT governance, RBI outsourcing | ABDM health data policy, HIPAA | PCI DSS |

DPDP and CERT-In apply to every company in India, so they are in every sector's evidence pack.

## The packs

| Sector (`id`) | For | Extra detectors | Starter walls | Evidence packs |
|---|---|---|---|---|
| Lending (`lending`) | NBFCs, HFCs, fintech lenders, co-lenders, collection agencies | `loanacct`, `ckyc`, `creditscore`, `voterid` | own book / co-lending partner | rbi-itgov, rbi-outsourcing, dpdp, cert-in |
| Healthcare (`health`) | Hospitals, labs, telemedicine, health-tech, pharmacies | `abha`, `abhaaddr`, `mrn`, `diagnosis`, `mbi` (US) | research / clinical care | abdm-hdmp, dpdp, cert-in, hipaa |
| Insurance (`insurance`) | Insurers, brokers, TPAs, web aggregators | `policyno`, `claimno`, `vehicle` | claims / distribution, SIU / distribution | irdai-cyber, dpdp, cert-in, abdm-hdmp |
| E-commerce and retail (`retail`) | D2C brands, marketplaces, quick-commerce, travel and food apps | `cvv`, `cardexpiry`, `gstin`, `address` | marketing / payments | pci-dss, dpdp, cert-in, gdpr |
| Telecom (`telecom`) | Mobile operators, ISPs, MVNOs, CPaaS | `iccid`, `imei`, `imsi`, `voterid`, `ip` | customer care / network ops | telecom-cyber, dpdp, cert-in |
| HR and payroll (`hr`) | Payroll and HRMS vendors, staffing firms, any HR team | `uan`, `esic`, `passport`, `salary` | recruiting / payroll | dpdp, cert-in, gdpr |
| SaaS and technology (`saas`) | B2B SaaS, AI startups, IT services | more `secret` formats (OpenAI, Stripe, Google, GitHub, Slack, JWT, DB URLs, `password=`), `ip` | customer A / customer B | soc2, gdpr, iso42001, dpdp, cert-in |

The base detectors always run: Aadhaar (Verhoeff), PAN, IFSC, UPI, cards (Luhn), IBAN, account numbers, email, phones and secrets, plus the country packs the tenant picked (see [REGIONS.md](REGIONS.md)).

## Turning a pack on

```bash
# See what is available, and the full template for one sector
curl -H "Authorization: Bearer $ADMIN" $SG/v1/sectors
curl -H "Authorization: Bearer $ADMIN" $SG/v1/sectors/health

# Turn it on: detectors start running, starter rules and walls are added (skipping ones you have)
curl -X POST -H "Authorization: Bearer $ADMIN" $SG/v1/sectors/health/apply -d '{"changed_by": "cio@hospital.in"}'

# Detectors only, no starter rules or walls
curl -X PATCH -H "Authorization: Bearer $ADMIN" $SG/v1/tenant -d '{"sectors": ["health", "insurance"]}'

# Evidence pack for this tenant's sectors (plus DPDP and CERT-In)
curl -H "Authorization: Bearer $ADMIN" "$SG/v1/reports/compliance?framework=sector&format=md"
```

`apply` can be run by an admin or compliance key. It is safe to run twice. The starter rules use example URIs such as `ehr://patients/*/notes/**`: change them to match the tool map of your own MCP servers.

See every pack redact its sample prompt:

```bash
python -m scopeguard sectors --demo
python -m scopeguard sectors --demo --sector telecom
```

```
before: Subscriber: Farhan Shaikh, mobile 9812341234, IMEI 49-015420-323751-8, SIM 8991101200003204514, last session from 49.36.12.8.
model:  Subscriber: <PERSON_1>, mobile <PHONE_1>, IMEI <IMEI_1>, SIM <ICCID_1>, last session from <IP_1>.
```

## How the detectors decide

The same rule as the country packs: **a shape alone is not enough**.

| Test | Used for | Why |
|---|---|---|
| checksum | GSTIN (mod 36), ICCID (Luhn), IMEI (Luhn, plus the word IMEI) | A random 15-character code almost never has the right check character. |
| structure | Medicare MBI, vehicle numbers (valid state codes), public IPv4 | Issuing rules exclude most look-alikes. Private IPs (10.x, 192.168.x) are config, not people. |
| context | Policy, claim and loan numbers, UAN, ESIC, CKYC, MRN/UHID, diagnosis codes, CVV, salary | No check digit and a common shape, so a keyword must come right before the value. Policy, claim and loan numbers need "no./number/#" too, because "policy 2026 renewal" is not an ID. |

Sector detectors run **before** the base ones. That matters because shapes collide:

- A UAN is 12 digits, like an Aadhaar. One that starts with 2-9 passes Aadhaar's Verhoeff check by chance about 1 time in 10 and would be reported as an Aadhaar. With the HR pack, the `UAN` label wins and it is reported as a UAN.
- `IMEI 490154203237518` is 15 digits and Luhn-valid, so the card detector would call it a card. With the telecom pack it is an IMEI.

Sector detectors still respect regions: ABHA numbers only run when the tenant has `in`, the Medicare MBI only with `us`.

## Adding a sector

1. Add detectors to `scopeguard/sectors.py` (a finder, a level, a test type) and a `Sector(...)` entry with its labels, packs, rules, walls, an example tool map and Task Contract, and a sample prompt.
2. If the sector has its own regulator, add a pack to `scopeguard/compliance.py` that reuses the evidence functions.
3. `tests/test_sectors.py` checks every sample is fully redacted and restored, every wall names groups the rules assign, and every pack exists. Add found and look-alike cases for each new detector.

Candidates for next packs: education (APAAR ID, student records), capital markets (`sebi-cscrf` already exists; add demat/BO IDs and UCC), government services, travel (PNRs, passport scans).

## Caveats

- Regulation texts in the packs are plain-language summaries of themes, not quotations. Check them against the current text with a compliance officer. The IRDAI pack follows the 2023 guidelines as revised in April 2026; confirm clause-level details against the current circular.
- Diagnosis detection only catches ICD-10 codes after a keyword. Free-text clinical notes ("known diabetic") need NER or path rules (`ehr://**/notes/**` is restricted in the health template for that reason).
- The address detector reads from a label (Address:, Ship to:) to the end of the sentence. Addresses in free text are not caught.

## Go-to-market: a horizontal product, one beachhead

The product is horizontal. The sales motion, for now, should not be. Here is why, with numbers.

**The bowling-alley idea.** You knock down one pin (one sector) so hard that it tips the next. Each sector you win gives you references, case studies and pre-built templates that make the next sale in that sector cheaper.

**A concrete example.** Say shrey has 10 to 12 hours a week, and one sales conversation (research, outreach, call, follow-up) takes about 3 hours.

- *Spread across 7 sectors:* 4 conversations a week, so roughly 1 per sector every 2 weeks. Each call starts cold: new jargon (TPA, UHID, ICCID), a new regulator, a new buyer title. After 3 months you have about 7 conversations per sector, maybe one warm lead in each, and no sector where a buyer has heard of you twice.
- *Focused on lending:* the same 4 conversations a week, all with NBFCs. By week 6 the CTO at NBFC #12 has heard of you from NBFC #4's CISO, your IS-audit partner refers two more, your demo already shows their exact co-lending wall, and your evidence pack quotes the RBI direction their auditor uses. After 3 months: about 50 conversations in one community, which is where the first 2 or 3 paying customers come from.

Same hours, very different outcome, because **word of mouth and credibility are per sector**. A hospital CIO does not care that an NBFC trusts you.

**Where sector packs do help right now:**

1. *Inbound you didn't plan for.* If an insurer finds you, you can demo the insurance pack the same day instead of saying "we only do lending".
2. *The second pin.* Pick the next sector by adjacency to the first. Insurance is the natural one after lending: same CA/IS-audit partners, similar compliance buyers, overlapping data (KYC, bank details), and many NBFCs sell insurance as corporate agents. Healthcare and telecom have different buyers and longer cycles, so they come later.
3. *AI vendors selling to many sectors.* A voicebot or support-AI company that serves lenders, insurers and e-commerce wants one gateway with all the packs. That buyer is horizontal by nature.
4. *The story for investors.* "Beachhead lending, product already works for six more sectors" is a much bigger market than "an NBFC tool".

**A simple rule:** say yes to any sector that comes to you; go out and hunt in one.

### Check your understanding

1. An e-commerce company and a hospital both ask for a pilot in the same week, and you have time for one. Which questions would you ask to decide? (Hint: think about which one makes the *next* sale easier.)
2. A health insurer's claims bot reads a hospital discharge summary. Which two packs should the tenant turn on, and which wall from which template matters most?
3. Run `find_pii("UAN 234567890107")` with and without `sectors=["hr"]`. Why is it an Aadhaar in one case and a UAN in the other? Now try `UAN 100234567890` without the pack: why is nothing found at all?
4. Write a detector for India's APAAR student ID (12 digits, no public checksum). Which of the three tests (checksum, structure, context) would you use, and what look-alike would you put in the test?
