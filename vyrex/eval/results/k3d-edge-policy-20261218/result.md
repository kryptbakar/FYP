# k3d edge + policy check (2026-12-18T09:19:21Z)
k3s v1.36.4+k3s1, traefik rancher/mirrored-library-traefik:3.7.8

PASS  agents host /v1/ reaches the API without SSO (FR-AIR-03) (got 200)
PASS  agents host response came from the API pod over verified HTTPS (got api-stub /v1/ping)
PASS  agents host does not route the console (/) (got 404)
PASS  agents host does not route non-/v1 API paths (got 404)
PASS  operator host is behind the oidc middleware (got 401)
PASS  operator host /v1/ is also behind the oidc middleware (got 401)
PASS  control: unlabelled pod reaches the console Service (got 200)
PASS  unlabelled pod cannot reach the API (FR-SEC-09) (got 000)
PASS  console-labelled pod can reach the API (got 200)
PASS  the console pod itself reaches the API (got api-stub /v1/ping)
PASS  pod labelled like Traefik but outside kube-system cannot reach the API (got 000)

11 passed, 0 failed
