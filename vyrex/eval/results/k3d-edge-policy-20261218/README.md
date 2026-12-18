# k3d edge and NetworkPolicy check (2026-12-18)

`result.md` is the raw output of `deploy/smoke/k3d-edge-policy.sh`. Read it with this in mind.

## What it shows

- The agents host serves only `/v1/`, with no SSO in front of it, and reaches the API pod over
  verified HTTPS.
- The operator host, `/v1/` included, is behind the forward-auth middleware.
- The API NetworkPolicy drops connections from unlabelled pods and from pods that copy
  Traefik's label outside `kube-system` (FR-SEC-09).

## What it does not show

- The API is an nginx stub (`k3d-edge-policy.sh`, the `api.conf` ConfigMap entry), not the
  `vyrex-api` image. The 200 on `agents.soc.internal/v1/ping` is the stub's reply.
- The 401s come from the SSO stub on the operator host (`auth.conf` always answers 401), not
  from the API rejecting a call with no agent credential.
- No agent was enrolled and no signed command was fetched.

So the line labelled FR-AIR-03 in `result.md` shows only the route. FR-AIR-03 on a cluster
(an enrolled agent fetches a signed command through the agents host; a call without the agent
credential gets 401) is not yet shown.
