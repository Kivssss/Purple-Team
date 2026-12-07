# ATT&CK Purple-Team Lab (Option 2)

Single-repo, multi-tier Docker Compose sandbox for red/blue team testing and telemetry verification.

## Architecture

- `web` (`127.0.0.1:8080`): Corporate portal (`/`, `/directory`, `/login`, `/admin`, `/api/export`, `/api/webhook`, `/telemetry`).
- `idp` (`127.0.0.1:8081`): Mock OIDC/token service (`POST /token`, `GET /users`, `POST /verify`).
- `internal-api` (`internal_net` only): SQLite-backed service storing dummy employee records (`GET /records`).
- `egress-proxy` (`edge_net`): Sinkhole HTTP proxy logging outbound requests without forwarding off-host.
- `./logs/events.jsonl`: Structured JSONL telemetry tagged with MITRE ATT&CK tactic IDs.

## Usage

```bash
docker compose up --build
```

Run unit tests locally (Python 3.12+ stdlib only):

```bash
python -m unittest discover -s tests
```

## Safety

- Ports bind to `127.0.0.1` only.
- `internal_net` is marked `internal: true`.
- `egress-proxy` sinkholes outbound traffic so tests never hit external hosts.
