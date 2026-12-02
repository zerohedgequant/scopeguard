# Identity sync (Okta / Microsoft Entra ID) via SCIM

1. Create a SCIM key: `POST /v1/keys {"name": "entra-scim", "role": "scim"}`. This key can only call `/scim/v2`.
2. In the IdP, add a SCIM 2.0 app:
   - **Entra ID:** Enterprise applications › New › non-gallery app › Provisioning › Automatic. Tenant URL `https://<scopeguard>/scim/v2`, secret token = the key.
   - **Okta:** create an app with SCIM provisioning. Base URL `https://<scopeguard>/scim/v2`, auth = HTTP header bearer token.
3. Assign the groups that matter for walls, for example `ib-deals`, `trading-desk`, `collections`, `colending-bank-x`.

What then happens automatically:

- An agent's owner (matched by `owner_email` = SCIM `userName`) inherits all their directory groups for barrier checks. Moving someone from `research` to `trading-desk` in Entra changes which walls their agents sit behind.
- **Leavers:** when the IdP sets `active=false` or deletes the user, every agent they own is quarantined in the same request. An `identity/leaver` entry in the audit chain lists the agents.
- Every user and group-membership change is written to the audit chain.
