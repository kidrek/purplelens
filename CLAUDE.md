# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project: Cockpit de Pilotage Purple Team

A multi-tenant cyber operations platform (offensive/defensive "Purple Team" coordination). Manages the full lifecycle: organizations, applications, resources, threat scenarios, audits, Purple exercises, attack chains, defensive observations, vulnerabilities, detection tickets, deliverables — and a **subsystem for end-to-end encrypted evidence**.

Implements normative documents (in `docs/`): cahier des charges v2 (`docs/cahier_des_charges_v2.md`), architecture technique DAT v1.0 (`docs/dat_v1.1.md`), Auth & RBAC spec v2.1 (`docs/Backend_specification_auth_rbac_v2.md`), artistic direction v2.7.

## Quick Commands (all via Makefile, from repo root)

```bash
make bootstrap          # Full first-start: stack + schema + demo accounts (idempotent)
make up                 # Start all services (docker compose up -d)
make down               # Stop all services
make migrate            # Apply Alembic schema (role: app_migrator)
make seed               # Populate reference data (ATT&CK/D3FEND/OWASP/CWE/CAPEC/actors) + demo accounts
make seed-demo          # Rich demo dataset (audits, multi-run Purple exercises, vulns, tickets…) — idempotent
make seed-demo-fresh    # Purge all business data (incl. test pollution; refs/accounts/journal preserved) then re-seed
make init-vault         # Unseal Vault + enable transit engine + create KEK (before evidence storage)
make test               # Full test suite (unit + security) — uses `api-test` compose profile
make test-security      # Blocking security families only (RLS isolation, RBAC matrix, ingest, journal, crypto, network exposure)
make test-e2e           # End-to-end HTTP tests (login, CRUD, RLS, STIX via real API)
make lint               # Backend ruff + Frontend eslint — both containerized (no host Node/ruff needed)
make fmt                # Backend ruff format + Frontend prettier — containerized
make config             # Validate compose config + single-port-exposure rule
make import-maquette FILE=path.json  # Import demo export via API + ingest sandbox
```

To run a single test file:
```bash
make test -- $(COMPOSE) --profile test run --rm api-test pytest -q tests/test_name.py
```

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│  Nginx reverse proxy (frontend service)                        │
│  ONLY service that publishes ports (DAT §4.1bis)               │
│  Routes: /api → api:8000, /storage → minio:9000, /idp → keycloak│
└──────────┬──────────────────────────────────────────────────────┘
           │
     ┌─────┴──────┐     internal Docker network
     │            │
  ┌────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐
  │ API│    │ Worker   │    │ Beat     │    │ PDF      │
  │:8000│    │:ingest,  │    │:scheduler│    │ Renderer │
  └─┬──┘    │ :jobs    │    └──────────┘    └──────────┘
    │       └────┬─────┘
    │            │
    │     ┌──────┴───────┐ ┌────────┐ ┌───────┐ ┌──────┐ ┌───────┐
    │     │ PostgreSQL   │ │ Redis  │ │ MinIO │ │Vault │ │ClamAV │
    │     │ (RLS forced) │ │(Celery)│ │(WORM) │ │(KEK) │ │(AV)   │
    │     └──────────────┘ └────────┘ └───────┘ └──────┘ └───────┘
    │
  ┌────┐
  │Vue │  ← Frontend (Vite dev, Nginx prod)
  │3  │
  └────┘
```

### Four-Layer Defense-in-Depth (server-decided, client-blind)

1. **`can()` engine** — 5-gate evaluator: authentication → MFA/step-up → RBAC matrix → client tenancy (cloisonnement) → TLP/PAP. Checked on every API call, deny by default.
2. **PostgreSQL RLS** — `FORCE ROW LEVEL SECURITY` on all tenant-scoped tables. The app role (`app_api`) is `NOBYPASSRLS`: even queries bypassing layer 1 only see rows within their client scope.
3. **Envelope encryption** — each evidence item encrypted by a per-audit DEK (AES-256-GCM); DEK wrapped by a per-client KEK managed in Vault (transit engine). Destroying KEK/DEK = crypto-shredding.
4. **WORM storage + tamper-evident journal** — encrypted objects stored in MinIO with Object Lock (COMPLIANCE mode); audit journal chained by hash (immutable: no role, not even `admin`, can modify or delete it).

### Key Architectural Decisions (from DAT)

- D1: Python/FastAPI/SQLAlchemy async
- D2: Vue 3 + reuse of artistic direction tokens
- D3: Docker Compose (Kubernetes out of scope)
- D4: Application-managed DB roles (IdP only authenticates)
- D5: Global MFA for operational roles + step-up on high-risk actions
- D6: Manager roles have read-only access to Resources/Applications/Actions
- D7: Embedded Keycloak (OIDC + PKCE)
- D8: Client-side over-encryption deferred

## Backend Structure (`backend/app/`)

| Module | Purpose |
|--------|---------|
| `main.py` | FastAPI entry: middleware (SecurityContextMiddleware), 11 routers, health probes; Swagger/OpenAPI disabled when `ENVIRONMENT=production` |
| `config.py` | Pydantic Settings — all config from env vars, no hardcoded secrets; rejects weak/default secrets in production |
| `api/routes/` | 11 route modules: auth, entities (generic CRUD), evidence, deliverables, admin (users + journal filters/stats/export), analytics, stix, reference (catalogs + threat actors), vulnerabilities, exercises, profile ("Ma fiche" self-service resource card) |
| `api/deps.py` | `SecurityContextMiddleware` — decodes JWT, sets `request.state.security_context` |
| `security/` | RBAC matrix (7 interactive roles incl. `operateur` + 4 service roles), 5-gate `can()` engine (gate 4 fails closed on empty scope), security context, token handling, OIDC (Redis-backed PKCE state), MFA (TOTP anti-replay, secrets encrypted at rest), Redis rate limiting on /login /refresh /step-up |
| `models/` | SQLAlchemy ORM: base, business entities, evidence models, security models |
| `storage/` | Envelope encryption, Vault client (transit engine/KEK), MinIO client (WORM), bootstrap |
| `journal/` | Tamper-evident audit journal (hash-chained) + WORM anchoring of the chain head (`anchor.py`) |
| `workers/` | Celery workers: ingest sandbox (antivirus, MIME detection, encryption, WORM), retention sweep, integrity check, journal verify + WORM anchor/anchor-verify |
| `deliverables/` | HTML→PDF generation via headless Chromium — 4 types: engagement letter, NDA, PTES report, Purple exercise report; FR/EN templates, evidence register with inline previews, secret masking |
| `schemas/` | Pydantic schemas: auth, common, evidence |
| `reference/` | Reference data management: multi-domain ATT&CK (Enterprise+Mobile+ICS merged), D3FEND, OWASP, full CWE/CAPEC dictionaries, ATT&CK groups + MISP Galaxy threat actors |
| `vuln/` | Vulnerability enrichment (CVE/EPSS from CIRCL) |

Key files: `backend/app/main.py` (entry), `backend/app/config.py` (settings), `backend/app/security/context.py` (SecurityContext dataclass), `backend/app/security/matrix.py` (RBAC matrix), `backend/app/security/rbac.py` (gate evaluation).

## Frontend Structure (`frontend/src/`)

- `main.js` — Vue app bootstrap: Pinia, Vue Router, i18n (FR/EN), local font subsets (latin/latin-ext only — offline-first).
- `router/index.js` — Declarative routes; router guard checks only session existence. All fine-grained authorization is server-side.
- `stores/auth.js` — Auth state (token management, `fetchMe()`).
- `stores/ui.js` — UI state: theme, toasts, and the **client scope** (`activeClients`, a list of organisation ids persisted in `localStorage` and pruned at sign-in against the allowed scope).
- `views/` — 18 view components (Cockpit, Audits, Exercises, Vulnerabilities, Evidence, Journal, Admin, etc.).
- `components/` — ~34 reusable components (EntityTable, EntityDrawer, EvidenceCard, AttckTtpMatrix, AuditDrawer, DeliverableDrawer, ClientScopePicker, etc.).
- `composables/` — Vue composables. `useClientScope.js` is the **single source** for the client scope (`ids`, `queryString()`, `appendTo()`, `narrow()`, `matches()`) — read it from there rather than from the store, so every view narrows identically.
- `i18n/` — French/English translations.
- `fields.js` — Form field definitions (large shared schema).
- `icons.js` — Icon registry.
- `nav.js` — Navigation configuration.

Vite dev: `npm run dev` (proxies `/api` → localhost:8000, `/storage` → localhost:9000).
Vite build: `npm run build` (produces `dist/`).

## Infrastructure & Deployment

- `docker-compose.yml` — 13 services: frontend (Nginx, only port publisher), api, worker, beat, pdf-renderer, postgres, redis, minio, vault, keycloak, clamav, plus tooling profiles `api-test` and `frontend-lint`. Two networks: `edge` (frontend) and `internal` (everything else).
- `deploy/nginx/` — Nginx config + TLS certs. Routes `/api`, `/storage`, `/idp`.
- `deploy/keycloak/` — Keycloak realm export (`realm-purple.json`).
- `deploy/vault/` — Vault HCL config (file storage backend).
- `backend/sql/` — PostgreSQL role creation script (`00-roles.sh`) + evidence schema DDL.
- `backend/migrations/` — Alembic migrations (complete initial schema).
- `scripts/` — `check_ports.py` (CI: fails if any service other than frontend publishes ports), `backup.sh`, `restore.sh`.

## Testing

- `backend/tests/` — 36 test files (250 tests) covering: attack matrix, audit links/naming/actions, CIRCL enrichment, client scope filter, cockpit CRUD, code fallback, crypto, e2e features/http, engagement defaults, exercise steps, ingest detection, journal chain/anchor/filters, OIDC state, organisations/ressources analytics, profile resource, RBAC matrix/gates, rate limiting + TOTP replay, network exposure, reference sync/catalogs, RLS isolation, secret box, security hardening, STIX import/export, tokens, vulnerability enrichment, WORM bucket, service coercion.
- RLS isolation tests run against a real migrated PostgreSQL (`TEST_DATABASE_URL`) and prove: connection without context sees no rows, out-of-scope writes rejected by `WITH CHECK` clause.
- Tests run in the `api-test` compose profile (separate Dockerfile target with pytest/ruff installed).
- `backend/tests/conftest.py` — `ctx_factory` fixture for creating `SecurityContext` objects.

## Important Constraints

- **Never expose ports on non-frontend services** — verified by `scripts/check_ports.py` and `make config`.
- **All authorization is server-decided** — the frontend has no authorization logic; the router guard only checks session existence.
- **List filters are a per-entity allowlist accepting repeated values** — only columns declared in `spec.filterable` (`api/registry.py`) can be filtered; a repeated query parameter (`?client_id=a&client_id=b`, the header's client scope) becomes an `IN`, anything else is silently ignored. The scope column varies by entity: `client_id` by default, `organisation_id` for `ressources`, `id` for `organisations`. This filter only ever **narrows inside RLS** — an out-of-scope value returns nothing, it never widens access.
- **Binaries never transit the API — with one documented exception.** Evidence *upload* uses presigned URLs directly to MinIO (the API never sees the plaintext). Evidence *download* of the decrypted file (`GET /api/evidence/{id}/content`) is the deliberate exception: it streams the AES-256-GCM-decrypted bytes through the API, because only the API can unwrap the DEK (D8 defers client-side decryption). Plaintext lives only in memory, access is gated inline on the same request and logged to `evidence_access`, and `contains_secrets` items are never served in clear. The legacy `GET /api/evidence/{id}/url|download` still presigns the *encrypted* object (useless without the DEK).
- **Production uses `runtime` Dockerfile stage** — non-root user, no test tooling. The `test` stage is never delivered.
- **Secrets from env only** — `config.py` reads all values from environment variables via `pydantic-settings`. Set `ENVIRONMENT=production` in production: it enables weak-secret rejection at startup and hides Swagger/OpenAPI.
- **Schema-only tables** — `remediation_ticket` and `sla_rule` exist in the schema but are not exposed by any API/UI (reserved; SLA is currently derived from a fixed CVSS ladder in `api/service.py`).
- **One offensive action discovers N vulnerabilities** — the FK lives on `vulnerability.audit_action_id`, never on the action. Reversing it (a single `audit_action.vulnerabilite_id`, removed in migration 0020) cannot express the cardinality, and left the audit drawer's "Vulnérabilités liées" KPI permanently at 0 because nothing could populate it. Cross-tenant integrity is enforced in `api/service.py::_validate_vuln_audit_link` (422), not by the FK: PostgreSQL evaluates FK constraints **outside RLS**. `_PURGE_ORDER` in `seed_demo.py` depends on this direction — `vulnerability` must be purged before `audit_action`.

## After every change: restart, then look at the page

Code is **baked into the image**, never mounted from the host (cahier §2.5). Rebuilding an image does not touch an already-running container, so a change you just made may not be the code the user is running. Three steps, in order — none is optional:

1. **Restart what carries the changed code.** `backend/app/**` → `docker compose up -d --build api worker beat`. `backend/migrations/**` → `make migrate` (it now recreates those services itself). `frontend/src/**` → `docker compose up -d --build frontend`. `seed*.py` → `make seed` / `make seed-demo`.
2. **Open the affected page and inspect it** (in-app browser, `https://localhost`): `read_network_requests` for any non-2xx `/api/**`; `read_console_messages` for errors; `read_page` **asserting the expected content is present** — not merely that nothing errored. This last point is the one that matters: list loads are wrapped in a catch that returns `[]`, so a broken table renders as an empty panel with a clean console. "No error" proves nothing.
3. **Never conclude from tests alone.** `make test` runs in the `api-test` profile, rebuilt on every run — always against fresh code, never against the stale container the user sees. A green suite has already coexisted with a fully broken audit drawer (migration 0020: dropping a column while `api` still ran the old model broke *every* read of `audit_action`).
