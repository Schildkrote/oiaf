# Open Identity Access Firewall (OIAF)

[![CI](https://github.com/Schildkrote/oiaf/actions/workflows/ci.yml/badge.svg)](https://github.com/Schildkrote/oiaf/actions/workflows/ci.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue.svg)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/Schildkrote/oiaf)](https://goreportcard.com/report/github.com/Schildkrote/oiaf)
[![Docs](https://img.shields.io/badge/docs-schildkrote.github.io%2Foiaf-indigo)](https://schildkrote.github.io/oiaf/)
[![Go](https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&logoColor=white)](https://go.dev/)

> Risk-based access control and MFA orchestration for hybrid identity.

> [!WARNING]
> **Experimental / pre-release (current tag: `v0.2.1-security`).** OIAF is pre-release
> software. Interfaces, data formats, and behavior may change without notice. Do not
> deploy in production without independent security review. The v0.2.x tags mark
> security fixes and merged MFA work, not a stability promise.

> [!NOTE]
> OIAF is an independent open-source project. It is not affiliated with or
> endorsed by any commercial identity-security vendor.

OIAF is an open-source identity access firewall that evaluates authentication
risk and enforces adaptive MFA across Linux, Windows, RADIUS, LDAP, web apps,
cloud identity providers, and machine identities.

## What it replaces

Nothing in production — yet. OIAF targets the same problem space as commercial
identity-security platforms (Silverfort, CyberArk, Delinea, Duo, Okta,
Microsoft Entra ID Protection and others), but it is pre-release. What exists
today:

- **Decision API and policy/risk engine:** enforced RBAC on every API route,
  stored-policy evaluation, an inline policy-test endpoint, and deterministic
  risk scoring.
- **MFA:** TOTP and push are functional; WebAuthn ceremonies are implemented
  and tested against a **software** authenticator, not a hardware key (hardware
  validation is still an open gate).
- **Storage:** `memory` remains the default and is ephemeral. A durable
  single-node `file` driver stores an atomic JSON snapshot across restarts; it
  is **not** HA, shared, or an external database.
- **Linux PAM:** the helper and installer are packaged and reviewed, but remain
  **experimental**. `test/live-pam/run.sh` exercises the reviewed installer and
  helper against real `sshd`/PAM in a **network-isolated disposable Linux
  container**; that proof does not generalize to production or
  multi-distribution certification. See the reviewed guidance in
  [`adapters/pam/INSTALL.md`](adapters/pam/INSTALL.md) and
  [`docs/adapters/pam.md`](docs/adapters/pam.md).
- **Adapters:** the Okta adapter is offline-tested only and has never been
  validated against a live Okta tenant; the remaining cloud-IdP adapters
  (Entra ID, Duo, generic webhook) are design-stage skeletons. The Windows
  DC agent contains real Windows Event Log code but is offline-tested only and
  has never run on a real domain controller.
- **Deferred:** live Okta/AD/Duo/Entra validation, HA/external databases,
  admin UI, Helm, and production readiness.

For a precise matrix of enforced capabilities, bounds, and deferred items, see
**[docs/status.md](docs/status.md)**. For the capability-by-capability
comparison against the commercial market — including what each maturity level
does and does not replace for you — see
**[OIAF vs commercial identity security](https://schildkrote.github.io/oiaf/comparison/)**
([docs/comparison.md](docs/comparison.md)).

## Architecture

```
            +-----------+
            | Adapters  |  (Linux PAM, RADIUS, LDAP, Web/OIDC, Cloud IdP, Machine)
            +-----+-----+
                  |
                  v
        +-------------------+
        |    Decision API   |  (evaluate, challenge, verify)
        +---------+---------+
                  |
        +---------+----------+
        |                    |
        v                    v
+---------------+    +---------------+
| Policy Engine |    |  Risk Engine  |
+-------+-------+    +-------+-------+
        |                    |
        +---------+----------+
                  |
                  v
        +-------------------+
        |  MFA Orchestrator |  (TOTP, Push, WebAuthn, ...)
        +---------+---------+
                  |
                  v
        +-------------------+
        |    Audit Store    |  (hash-chained, tamper-evident)
        +-------------------+
```

## Quickstart

```bash
git clone https://github.com/Schildkrote/oiaf.git
cd oiaf
make dev
```

Copy [`config.example.yaml`](config.example.yaml) to `config.yaml` to configure
the server. Persistent local state requires `storage.driver: file` with a
writable `storage.path` (or `OIAF_STORAGE_PATH`); without it, state and the
audit hash chain reset at every restart.

## Capability Summary

See [docs/status.md](docs/status.md) for the full matrix and limitations.
Highlights:

- **RBAC:** roles `admin`, `auditor`, `adapter`, and `service`; every route is
  wrapped in an explicit role allow-list and fails closed without a valid
  bearer token. Unknown roles and `service` are denied.
- **Adapter tokens:** admin create/rotate/delete; plaintext returned once,
  bcrypt hash stored, token bound to the adapter ID; list/get never expose raw
  tokens or hashes.
- **Storage:** `memory` (default, ephemeral) or `file` (durable, single-node,
  atomic JSON snapshot with `0700` directories and `0600` files, corrupt or
  unsupported snapshots rejected rather than overwritten). `postgres` and
  `OIAF_DATABASE_URL` are rejected at startup; there is no HA or external DB.
- **Inline policy test:** `POST /v1/policies/test` (admin-only) evaluates a
  supplied policy against a supplied request without reading or persisting
  stored policies. The engine fallback is sensitivity-based; the configured
  `policy.default_effect` is not consumed by the current engine.
- **SDK audit reporting:** `tools/adapter-sdk` provides `EvaluateAccess`,
  `VerifyChallenge`, `ReportEvent`, and `HealthCheck`; it refuses redirects so
  bearer tokens are not leaked, caps/sanitizes error bodies, and reports events
  to `POST /v1/audit/events` (server-derived actor and hash chain).
- **Replay and rate limits:** sensitive verification routes are rate-limited
  in memory (20 req/min, per-process, resets on restart); challenges enforce
  pending status, TTL, and attempt limits; push checks timestamp skew and HMAC;
  WebAuthn ceremony state is single-use. There is no separate single-use TOTP
  or push replay ledger.
- **Readiness and version:** `/healthz` liveness, `/readyz` readiness
  (fails closed while uninitialized, draining, or store-unavailable),
  `/version` build metadata. `ui_enabled` and `metrics_enabled` serve only
  placeholders; there is no admin UI or real metrics endpoint.
- **PAM:** experimental helper/installer with fail-closed defaults. Installation
  guidance lives only in [`adapters/pam/INSTALL.md`](adapters/pam/INSTALL.md)
  and [`docs/adapters/pam.md`](docs/adapters/pam.md); do not improvise PAM
  configuration from this README.

## MVP Scope

- `oiafctl` CLI for administration (`go build -o oiafctl ./cli/oiafctl` — **binaries are not committed**)
- Policy engine (declarative access policies) with an admin-only inline
  policy-test endpoint
- Risk engine (contextual risk scoring)
- TOTP and push MFA
- WebAuthn/passkey ceremonies (registration + assertion), tested against a software
  authenticator; hardware-key validation is still an open gate
- Audit logging with SHA-256 hash chain and `/v1/audit/verify`
- Adapter SDK (`tools/adapter-sdk`) with `EvaluateAccess`, `VerifyChallenge`,
  `ReportEvent`, and `HealthCheck`; reference adapter skeletons for
  **RADIUS/LDAP/Entra/Duo/webhook exit 1**
- Okta adapter — System Log ingestion and credential redaction. Tested offline
  against recorded fixtures; **never against a live Okta tenant**
- **Storage:** `memory` is the default and ephemeral. `file` is a durable
  single-node JSON snapshot. `postgres` and `OIAF_DATABASE_URL` are rejected at
  startup; there is no external database, HA, or multi-node store.
- **Admin UI:** not implemented. When `ui_enabled` is true, `GET /` serves only
  a static “OIAF Admin UI / Coming soon” placeholder.
- **Not present (deferred):** live Okta/AD/Duo/Entra validation, HA/external DB,
  admin UI, Helm, and production readiness.

## DC-Side Monitoring Scope

The repository contains a Windows DC agent with real `EvtSubscribe`/ETW code
and an AD event path, but it is **offline-tested only and has never run on a
real domain controller**. AD response enforcement is unwired/unproven, the AD
inventory LDAP integration harness has not been executed, and multi-DC
deduplication is absent. There is no production DC-monitoring or
inline-enforcement claim today. See [docs/comparison.md](docs/comparison.md) and
[docs/status.md](docs/status.md).

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and the project's
security posture. Treat all identity-enforcement components as high-trust and
review before deployment.

## License

[AGPL-3.0-only](LICENSE)

## Links

- [CONTRIBUTING.md](CONTRIBUTING.md)
- [ROADMAP.md](ROADMAP.md)
- [SECURITY.md](SECURITY.md)
- [docs/status.md](docs/status.md)
- [config.example.yaml](config.example.yaml)
