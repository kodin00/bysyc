# Deploy files

`docker-compose.yml` at the repo root is the single entry point for a
self-hosted Instance; [docs/deployment.md](../docs/deployment.md) is the guide.

| File | |
|------|---|
| `init-env.sh` | Creates `.env` with random secrets, or adds the ones an existing `.env` is missing. Never changes a value that is set. |
| `Caddyfile` | Reverse proxy for a public Instance: TLS, the server, and presigned attachment URLs. |
| `dev-env.sh` | Environment for running the server on the host against the containers. Sourced by the mise tasks. |
| `smoke/smoke.py` | Builds the stack in a throwaway project and uses it from outside. Runs in CI and locally. |
