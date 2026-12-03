# Running ScopeGuard outside India

ScopeGuard started with Indian lenders. Three things change per market: which personal data it must recognise, which regulation the evidence report speaks to, and where data may live.

## 1. Country PII packs

```bash
curl -X PATCH $SG/v1/tenant -H "Authorization: Bearer $ADMIN" -d '{"pii_regions": ["in", "uk", "eu"]}'
```

| Region | Detects | How it avoids false positives |
|---|---|---|
| `global` (always on) | secrets, cards, IBAN, emails, account numbers after "a/c", phones in `+country` form | Luhn for cards; ISO 13616 mod 97 and the country's exact length for IBAN |
| `in` (default) | Aadhaar, PAN, IFSC, UPI, Indian mobiles | Verhoeff for Aadhaar; PAN holder-type letter |
| `us` | SSN, ABA routing number, US phones | SSN: never-issued areas (000, 666, 9xx), group 00, serial 0000 rejected, and 9 bare digits need the word "SSN"; routing: keyword + 3-7-1 checksum |
| `uk` | National Insurance number, NHS number, UK mobiles | NINO: unallocated prefixes rejected; NHS: keyword + mod 11 |
| `eu` | Spanish DNI/NIE, French NIR, Italian codice fiscale, Dutch BSN | mod 23 letter, mod 97 key, odd/even check letter, keyword + 11-proof |
| `sg` | NRIC/FIN (S, T, F, G) | weighted mod 11 check letter (M-series FINs not yet checked) |
| `ae` | Emirates ID | `784` prefix + Luhn; checked before cards, since it is also a 15-digit Luhn number |

Tenants created before this change have no regions set and keep the India-only behaviour.

Adding a country: write a `Detector` in `scopeguard/detectors.py` (kind, region, level, finder), add the region to `REGIONS`, and add a valid and an invalid example to `tests/test_global.py`. Prefer an ID's own check digit; where there is none, require a keyword before it.

## 2. Regulation packs

`GET /v1/reports/compliance?framework=<pack>&format=md`

| Pack | Market | Who asks for it |
|---|---|---|
| `gdpr` | EU, UK (UK GDPR has the same article numbers) | DPO, customers' vendor questionnaires |
| `eu-ai-act` | EU | deployer duties: oversight, log retention, monitoring |
| `soc2` | US (and global SaaS buyers) | the auditor during a SOC 2 Type II |
| `hipaa` | US health | covered entities and business associates |
| `mas-airm` | Singapore | MAS AI Risk Management Guidelines (published Oct 2026, effective Oct 2027) |
| `iso42001` | everywhere | AI management system certification |

Same caveat as the Indian packs: the requirement texts are plain-language summaries, not quotations, and a compliance officer must check them against the current text.

## 3. Data residency

ScopeGuard is self-hosted, so the audit log and evidence stay in the customer's own cloud region. Two things still cross borders and must be configured per market:

- **The LLM provider.** Point `SCOPEGUARD_OPENAI_BASE_URL` at an in-region endpoint (for example an EU data-zone Azure OpenAI deployment, or Bedrock in `eu-central-1` / `me-central-1` through an OpenAI-compatible gateway). The LLM proxy's tokenization means the provider sees `<SSN_1>`, not the number, wherever it runs.
- **Slack alerts.** Alert text carries redacted snippets only, but customers with strict residency rules can leave `slack_webhook` empty and read alerts from the API.
