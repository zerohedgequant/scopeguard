# Deploying inside a lender's network

## Kubernetes (Helm)

Each release publishes a signed image and the chart to GHCR (see [RELEASING.md](RELEASING.md)). Verify the signature, mirror the image into your registry, then install with the digest from the release notes:

```bash
helm pull oci://ghcr.io/zerohedgequant/charts/scopeguard --version 0.2.0
kubectl create namespace scopeguard
kubectl -n scopeguard create secret generic scopeguard-env \
  --from-literal=SCOPEGUARD_OPENAI_API_KEY=sk-...          # only if you use the LLM proxy
helm install sg scopeguard-0.2.0.tgz -n scopeguard \
  --set image.repository=registry.internal/scopeguard \
  --set image.digest=sha256:<digest from the release notes> \
  --set upstreamAllowlist="loans-mcp.lending.svc.cluster.local" \
  --set secretEnvFrom=scopeguard-env \
  --set networkPolicy.allowFromNamespaces={agents} \
  --set networkPolicy.egressNamespaces={lending}
kubectl -n scopeguard exec deploy/sg-scopeguard -- python -m scopeguard init-tenant --name "Your NBFC"
```

What the chart does, and why:

| Setting | Why |
|---|---|
| 1 replica, `Recreate` strategy | The audit chain has one writer. Two pods would fork it. |
| PVC with `helm.sh/resource-policy: keep` | `helm uninstall` must never delete the audit trail. |
| Non-root, read-only root FS, no capabilities, no service-account token | The gateway handles borrower data and should hold nothing an attacker could reuse. |
| NetworkPolicy on by default | Only named namespaces can call the gateway. It can reach only DNS, your MCP namespaces, and the CIDRs you list (LLM provider, Slack). |
| Secrets only via `existingSecret` / `secretEnvFrom` | No keys in `values.yaml` or in Git. |

For Postgres, create a Secret with key `SCOPEGUARD_DB_URL` and pass `--set database.existingSecret=<name>`.

## Docker Compose (single VM)

Production: `deploy/compose/` (Postgres, TLS via Caddy, nightly backups). See [OPERATIONS.md](OPERATIONS.md).
The root `docker-compose.yml` is a quick local trial only (SQLite, plain HTTP, builds from source).
