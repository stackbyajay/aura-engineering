# VPS deploy — verified 22 Dec 2026

AURA v0.2.1 is deployed and running on Ajay's Hostinger VPS
(xalarate.in, KVM 2) via Docker Manager → Compose, project
`/docker/aura-engineering`, container `aura-engineering`
(restart: unless-stopped, no public port — CLI-only).

Verified in container logs 22 Dec 2026 ~09:28 IST:
- `doctor` PASS (python 3.12.16), exit 0
- `demo` PASS (ring-buffer benchmark), exit 0
- 16/16 unit tests OK, exit 0

Honest caveats:
- Hostinger compose deploy is pull-only, so the VPS runs the
  `python:3.12` image with the GitHub `main` zip fetched into
  `/docker/aura-engineering/app/` — not a `git clone` + image build,
  and no `.git` on the VPS. Updates = redeploy compose / refetch zip.
- The repo `Dockerfile`/`compose.yaml` (non-root user since v0.2.2)
  are for local/self-hosted use; Docker build itself is NOT TESTED
  in the Muse VM (no Docker there) — test on Mac/VPS shell.
- To switch to a true git deployment: open VPS web console/SSH,
  `cd /docker && git clone https://github.com/stackbyajay/aura-engineering.git`,
  then `docker compose build && docker compose run --rm aura python3 -m aura doctor`.
- Each cloner runs their own copy with their own API keys in `.env`;
  Ajay's VPS instance is for Ajay's use only. First model route:
  local Ollama (no per-token cost); paid APIs only with approval.
