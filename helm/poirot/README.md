# Poirot Helm Chart

Deploy Poirot DSPM on Kubernetes using Helm.

## Components

| Component | Image | Description |
|-----------|-------|-------------|
| Dashboard | `safernandez666/poirot-dashboard:latest` | Flask API + Next.js frontend (nginx) |
| Scanner | `safernandez666/poirot-scanner:latest` | Hawk scanner pod (optional, for manual ad-hoc scans; the dashboard runs scans itself) |
| Keycloak | `quay.io/keycloak/keycloak:26.1` | IAM / SSO (optional, enabled by default) |

> **Note:** In Kubernetes, the dashboard runs scans via local subprocess (scanner code is bundled in the dashboard image). The `KUBERNETES_SERVICE_HOST` env var is auto-detected. The standalone scanner pod is for manual ad-hoc scans only.

## Minikube Quickstart

```bash
# 1. Start Minikube (4GB RAM recommended for Keycloak)
minikube start --memory=4096 --cpus=2

# 2. Clone the repo
git clone https://github.com/safernandez666/poirot-public.git
cd poirot-public

# 3. Install the chart (ConfigMaps are built from helm/poirot/files/)
helm upgrade --install poirot ./helm/poirot -n poirot --create-namespace
#   or: ./helm/poirot/install.sh [RELEASE] [EXTRA_HELM_ARGS...]

# 4. Wait for pods to be ready (~2-3 min for Keycloak)
kubectl get pods -n poirot -w

# 5. Access the dashboard
minikube service dashboard -n poirot
```

To customize the default patterns, connection template or Keycloak realm/theme,
edit the files under `helm/poirot/files/` before installing.

> **Upgrading from an older chart?** Older versions created a `pods/exec` Role
> for the dashboard that is no longer used. Helm removes it automatically on
> `helm upgrade`.

## Configuration

Override values with `--set` or a custom `values.yaml`:

```bash
# Add a MySQL data source
helm install poirot k8s/charts/poirot -n poirot \
  --set 'dataSources.SOURCE_MYSQL_PROD={"host":"db.example.com","port":3306,"user":"scanner","password":"s3cr3t","database":"prod"}'

# Disable Keycloak
helm install poirot k8s/charts/poirot -n poirot \
  --set keycloak.enabled=false \
  --set auth.enabled=false

# Use Ingress instead of NodePort
helm install poirot k8s/charts/poirot -n poirot \
  --set dashboard.service.type=ClusterIP \
  --set ingress.enabled=true \
  --set ingress.host=poirot.example.com

# Enable OpenRouter AI
helm install poirot k8s/charts/poirot -n poirot \
  --set ai.provider=openrouter \
  --set ai.openrouter.apiKey=sk-or-... \
  --set ai.openrouter.model=google/gemma-2-9b-it:free
```

## Default Users (Keycloak)

| User | Password | Role | Temporary? |
|------|----------|------|------------|
| poirot-admin | admin | admin | yes |
| admin-user | Test1234! | admin | yes |
| analyst-user | Test1234! | analyst | yes |
| viewer-user | Test1234! | viewer | yes |

## Uninstall

```bash
helm uninstall poirot -n poirot
kubectl delete namespace poirot
```

## Key Values

| Parameter | Default | Description |
|-----------|---------|-------------|
| `dashboard.image` | `safernandez666/poirot-dashboard:latest` | Dashboard image |
| `scanner.image` | `safernandez666/poirot-scanner:latest` | Scanner image |
| `keycloak.enabled` | `true` | Deploy Keycloak |
| `auth.enabled` | `"true"` | Require authentication |
| `auth.dashboardPublicUrl` | `http://localhost:8080` | Dashboard URL as seen by the browser; only allowed login redirect (first realm import) |
| `dashboard.service.type` | `NodePort` | Service type |
| `dashboard.service.nodePort` | `30080` | NodePort port |
| `ingress.enabled` | `false` | Enable Ingress |
| `persistence.data.size` | `2Gi` | Data PVC size |
| `ai.provider` | `ollama` | AI provider (ollama/openrouter) |
| `dataSources` | `{}` | Data sources (SOURCE_TYPE_NAME: JSON) |
