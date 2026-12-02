# Deploying inside a lender's network

## Kubernetes (Helm)

```bash
docker build -t registry.internal/scopeguard:0.2.0 . && docker push registry.internal/scopeguard:0.2.0
kubectl create namespace scopeguard
kubectl -n scopeguard create secret generic scopeguard-env \
  --from-literal=SCOPEGUARD_OPENAI_API_KEY=sk-...          # only if you use the LLM proxy
helm install sg deploy/helm/scopeguard -n scopeguard \
  --set image.repository=registry.internal/scopeguard \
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

See `docker-compose.yml`.
