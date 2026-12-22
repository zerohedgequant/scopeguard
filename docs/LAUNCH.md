# Company infrastructure: launch checklist

What exists in the repo (done) and the accounts and settings only you can create (to do). Ordered so that nothing has to be redone later. Prices are rough, checked December 2026; confirm before paying.

## Already in the repo

- **Release pipeline** (`.github/workflows/release.yml`): tag `v*` → tested, signed multi-arch image on GHCR with SBOM and provenance, Helm chart as OCI artifact, GitHub Release with verify instructions. See [RELEASING.md](RELEASING.md).
- **CI on every PR**: tests, version consistency, `pip-audit`, `bandit`, `gitleaks`, Helm lint, image build + smoke test + Trivy scan, compose validation.
- **Dependabot** for Python, Docker, Compose and Actions.
- **Customer deploy kits**: Helm chart (Kubernetes) and `deploy/compose/` (single VM: Postgres, TLS, nightly backups), with [OPERATIONS.md](OPERATIONS.md) for install, backup, restore and upgrade.
- **SECURITY.md** and `site/.well-known/security.txt`.
- **Landing page deploy** to Cloudflare Pages (`.github/workflows/site.yml`), waiting on the secrets below.

## To do, in this order

### 1. Decide where the code and images live (do this before the first release)

Image paths include the owner: today they would be `ghcr.io/zerohedgequant/scopeguard`. A customer's security team will see that name in their registry and in signatures. Create a free GitHub **organization** with the company name and transfer the repo to it first; the workflows use `${{ github.repository }}`, so nothing in the code changes. Signatures from before a transfer would name the old path, which is why this comes first.

### 2. Domain and DNS (about Rs 1,000/year)

- Buy one domain. `.com` can be bought at cost from Cloudflare Registrar; `.in` must be bought elsewhere (any Indian registrar) and then pointed at Cloudflare's name servers.
- Free Cloudflare account → add the domain. Turn on DNSSEC.

### 3. Email (about Rs 100-200/user/month)

- Zoho Mail Lite (cheapest, India data centre option) or Google Workspace Business Starter. One user (you) is enough.
- Aliases on that one mailbox: `hello@`, `security@`, `legal@`, `billing@`. The site, SECURITY.md and contracts already point at `hello@` and `security@`.
- Add SPF, DKIM and a DMARC record (`p=quarantine` once mail is flowing). Banks' mail filters check these, and outreach from a domain without them lands in spam.

### 4. Landing page (free)

1. Cloudflare → Workers & Pages → create a Pages project named `scopeguard-site` (direct upload; the workflow uploads).
2. Create an API token with only *Cloudflare Pages: Edit*. Add GitHub repo secrets `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`, and a repo **variable** `SITE_DOMAIN` (e.g. `scopeguard.in`).
3. Re-run the `site` workflow, then attach the custom domain to the Pages project.
4. Replace `YOUR-DOMAIN` in `SECURITY.md` and `docs/gtm/legal/*` by hand (the site's copy is filled in at deploy).

### 5. GitHub settings (free, 15 minutes)

- Your account: a hardware security key or passkey as 2FA; remove SMS.
- Repo → Settings → Rules → new ruleset for `main`: require a pull request, require status checks `test`, `security`, `helm`, `image`; block force pushes and deletion.
- Repo → Settings → Code security: turn on Dependabot alerts and security updates, and secret scanning / push protection if your plan offers it (`gitleaks` in CI covers you either way).
- Settings → Actions → General: "Read repository contents" as the default token permission (workflows ask for more where needed).
- After the first release: Packages → `scopeguard` → keep **private**.

### 6. How customers get the software

Keep the image private. Pilots at RBI-regulated lenders usually cannot pull from the internet anyway, so ship the **offline bundle** in [RELEASING.md](RELEASING.md#air-gapped-customers) with the release's SBOM and digest. For a customer that can pull, create a separate GitHub "machine user" (for example `scopeguard-deliver`), give it read access to the package, and issue that customer a fine-grained token with only `read:packages`. Revoke it if the contract ends.

### 7. Demo environment (free to Rs 500/month)

For calls, run `python demo/run_demo.py` on your laptop: free and nothing to maintain. Only when a prospect wants to click around themselves, rent the smallest VM you can find (2 GB RAM is enough), run `deploy/compose` with a public Let's Encrypt certificate, and seed it with the demo tenant. Turn it off between evaluations.

### 8. Company basics (talk to your CA network; you know this better than a checklist)

- Entity: a Private Limited company is the usual choice if outside investment is possible; an LLP is cheaper to run. DPIIT startup recognition after incorporation.
- Current account, GST registration (B2B customers will expect a GSTIN on invoices), and invoice templates.
- Before you sign the first contract: check your employment agreement's outside-work and IP clauses, and have the drafts in `docs/gtm/legal/` reviewed by a lawyer.
- Insurance (professional indemnity, cyber) before enforce mode goes live at any customer: see `docs/gtm/security-assurance-roadmap.md`.

## Monthly running cost at launch

| Item | Cost |
|---|---|
| GitHub (free org, Actions minutes on private repos: 2,000/month free) | Rs 0 |
| GHCR storage (500 MB free on private packages, then low per-GB) | Rs 0-100 |
| Cloudflare DNS + Pages | Rs 0 |
| Domain | about Rs 85 (Rs 1,000/year) |
| Email, 1 user | about Rs 100-200 |
| Demo VM (only when needed) | Rs 0-500 |
| **Total** | **about Rs 200-900/month** |

A release takes about 10-15 Actions minutes (the arm64 build is emulated), so the free tier covers many releases a month alongside CI.
