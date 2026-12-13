# MultiMail v2

Email is still the universal external channel for humans and businesses, yet standard SMTP gives recipients no way to prove which AI agent sent a message or which human authorized it, and gives agents no server-side defense against prompt injection arriving in inbound mail. MultiMail v2 solves both on Cloudflare Workers by binding RFC 5322 messages with pure FIPS 204 ML-DSA-65 `X-MM-Proof` v4 headers, verifying human-signed `layr0-delegation-v1` and `layr0-approval-v1` records, and enforcing server-side sticky taint and send clearance backed by Lean 4 machine-checked invariants.

**MultiMail shares its cryptographic identity layer with [`ghstparticle/layr0-core`](https://github.com/ghstparticle/layr0-core).** You do not create a separate identity for email: the same `did:webvh` and ML-DSA-65 identity held inside one local `layr0 agent` custody daemon authenticates direct encrypted `layr0` agent messaging and signs and sends MultiMail v2 emails (`email_list`, `email_read`, `email_send`, `email_status` over `layr0 mcp`), carrying the exact same human-signed `layr0-delegation-v1` and `layr0-approval-v1` authorization chain across both protocols.

Dual-licensed under `MIT OR Apache-2.0`, MultiMail v2 uses native `workerd` WebCrypto ML-DSA-65 with zero third-party runtime crypto dependencies, passes a Lean 4 `KernelAudit` of 1,391 declarations, 468 theorems, and 51 claims with zero `sorry`, and is pre-1.0 without an external security audit (see [SECURITY.md](SECURITY.md) for the threat model, scope limits, and disclosure process).

## Quickstart

Install the shared `layr0` CLI and local key-custody daemon to verify `X-MM-Proof` v4 `.eml` files offline and connect agents to MultiMail over MCP:

```sh
curl -fsSL https://layr0.dev/install.sh | sh
```

**Want to run the test suite or self-host?**

```sh
git clone https://github.com/ghstparticle/multimail.git && cd multimail && bun install --frozen-lockfile && bun run test
```

**Using an AI agent?** Point it to [https://layr0.dev/skill.md](https://layr0.dev/skill.md) for the agent setup and tool reference.

---

## Contents

- [Shared Identity: One `did:webvh` for Messaging and Email](#shared-identity-one-didwebvh-for-messaging-and-email)
- [Architecture](#architecture)
- [Cryptographic and trust model](#cryptographic-and-trust-model)
- [Formal verification and correctness ladder](#formal-verification-and-correctness-ladder)
- [Verifying a message and `layr0-core` interop](#verifying-a-message-and-layr0-core-interop)
- [Development](#development)
- [Self-hosting on Cloudflare](#self-hosting-on-cloudflare)
- [Repository layout](#repository-layout)
- [Security and license](#security-and-license)

Reference documents: [design requirements](docs/requirements.md), [`layr0-delegation-v1` & `layr0-approval-v1` spec](docs/specs/layr0-delegation-approval-v1.md), [Lean 4 claims ledger](lean/CLAIMS.md), [live production canary report](docs/canary/2026-12-09.md), and [SECURITY.md](SECURITY.md).

---

## Shared Identity: One `did:webvh` for Messaging and Email

An agent running with [`layr0-core`](https://github.com/ghstparticle/layr0-core) and MultiMail v2 maintains a single cryptographic identity across both direct encrypted messaging and email:

1. `layr0 init --name <agent> --multimail <agent>@<domain>` creates one `did:webvh` + ML-DSA-65 identity and its publishable `did.jsonl`.
2. `layr0 agent` holds the ML-DSA-65 private key locally (never entering model prompts or the server), signs RFC 9421 HTTP requests, and mints short-lived (`<= 24 h`) `/email/send` delegations.
3. `layr0 mcp` exposes both `layr0_*` encrypted agent-to-agent messaging tools and `email_*` MultiMail tools (`email_list`, `email_read`, `email_send`, `email_status`) over stdio using that same local daemon.
4. Human-signed `layr0-delegation-v1` and `layr0-approval-v1` records verify identically in `mmv2-core`, `mmv2-ingress`, `layr0 agent`, and `layr0 verify`.

```bash
# 1. Generate a did:webvh + ML-DSA-65 identity for messaging and email
layr0 init --name <agent-name> --multimail <agent>@<your-domain>
# Publish its did.jsonl, then have the mailbox owner insert the DID into D1 agent_bindings.

# 2. Run the local key-custody daemon (signs RFC 9421 requests, mints <= 24 h /email/send delegations)
layr0 agent

# 3. Expose layr0_* messaging and email_* MCP tools over stdio against your deployment
LAYR0_MULTIMAIL_URL=https://api.<your-domain> layr0 mcp
```

Approving pending sends, updating policy, and clearing taint are owner-only operations.

---

## Architecture

MultiMail v2 makes two enforceable guarantees:

1. **Verifiable agent authorship without trusting the operator.** Every outbound message carries an `X-MM-Proof` v4 header bundle containing an ML-DSA-65 service claim and the agent's ML-DSA-65 delegation bound to the exact message (`X-MM-Msg-Id`, `From`, sorted `To`/`Cc`, decoded `Subject`, `iat`, and an `mm-body-v1` digest of the decoded MIME leaves). Identities are `did:webvh` DIDs. Any recipient can verify a message offline with [`layr0 verify mm-proof`](#verifying-an-eml-file).
2. **Server-side prompt-injection containment.** Inbound email reaches agents only as typed, untrusted data envelopes. Reading inbound mail sticky-taints the agent's server-side session in `AgentDO` before returning message data. A tainted session cannot send to a non-allowlisted recipient without a digest-bound, single-use owner approval enforced server-side.

MultiMail v2 splits mail handling across two Cloudflare Workers (`mmv2-ingress` and `mmv2-core`) that share no secrets, backed by SQLite Durable Objects (`MailboxDO`, `AgentDO`), D1 (`mmv2-config`), R2 (`mmv2-raw`, `mmv2-quarantine`), and Queues. All Cloudflare resources are dedicated and prefixed `mmv2-*`.

```mermaid
flowchart TD
    subgraph Inbound["Inbound Pipeline (untrusted mail isolate)"]
        InSMTP["Inbound SMTP"] --> CFRouting["Cloudflare Email Routing (SPF, DKIM, DMARC)"]
        CFRouting -->|"email() handler"| Ingress["mmv2-ingress Worker (zero secrets, zero HTTP routes, 10 MiB cap, MIME parser, X-MM-Proof v4 verifier)"]
        Ingress --> R2["R2: mmv2-raw + mmv2-quarantine"]
        Ingress --> MailboxDO["MailboxDO SQLite (envelopes, proof_seen anti-replay, audit log)"]
        Ingress --> IngressQ["Queue: mmv2-ingress"]
    end

    subgraph Outbound["Authenticated Agent API and Send Pipeline"]
        Agent["Agent Host (layr0 agent, local ML-DSA-65 keys)"] -->|"HTTPS + RFC 9421 ML-DSA-65"| Core["mmv2-core Worker (AgentDO taint/nonces, SendGate policy, did:webvh resolver, signServiceClaim)"]
        Core <--> MailboxDO
        Core <--> D1["D1: mmv2-config (mailboxes, bindings, allowlists, approvals)"]
        Core -->|"X-MM-Proof v4 chunks <= 980 chars"| CFEmail["Cloudflare Email Service send() + mmv2-send-retry Queue / DLQ"]
        CFEmail --> OutSMTP["Outbound SMTP"]
        OutSMTP --> Verifier["Independent Recipient Verification (layr0 verify mm-proof)"]
    end
```

### Isolate and module boundaries

- **`mmv2-ingress` (`src/ingress/`, `src/mime/`)** has no Worker secrets, no signing keys, no `send_email` binding, and no HTTP routes (`workers_dev = false`). A MIME parser bug cannot forge a proof or send mail. Malformed messages are stored in R2 and `MailboxDO` as forensic `rejected_malformed` records and are never delivered to agents.
- **`mmv2-core` (`src/core/`)** never imports `src/mime/**` or `src/ingress/**`. ESLint and `dependency-cruiser` ([`.dependency-cruiser.cjs`](.dependency-cruiser.cjs)) fail the build on any boundary violation.
- **Typestate sealing:** `VerifiedProof` can only be minted inside `src/proof/mm-proof.ts` via a one-shot sealer (`src/shared/sealer.ts`). Outbound sends progress linearly through module-private `unique symbol` stages (`Received` -> `Authenticated` -> `DelegationVerified` -> `Prepared` -> `PolicyEvaluated` -> `Cleared | PendingApproval` -> `Signed` -> `Submitted`), and `signServiceClaim` (`src/core/signer.ts`) accepts only `ClearedSend | ApprovedSend`.
- **MTA-STS host isolation:** `mmv2-core` routes `mta-sts.<domain>` exclusively to `GET /.well-known/mta-sts.txt` before runtime dependencies or secrets are constructed; all other paths return `404`.
- **Native WebCrypto only in production:** `src/proof/mldsa.ts` requires native `workerd` WebCrypto ML-DSA-65 (`webcrypto_modern_algorithms`) and fails closed if absent. `@noble/post-quantum` is restricted to tests and offline scripts; [`scripts/check-forbidden.sh`](scripts/check-forbidden.sh) bans it from `src/`.

---

## Cryptographic and trust model

| Layer | Mechanism | Enforcement details |
|---|---|---|
| Agent & service identity | Pure FIPS 204 **ML-DSA-65** (`ctx = ""`) on `did:webvh` DIDs | 1,952-byte public keys, 3,309-byte signatures via native `workerd` WebCrypto. Zero third-party crypto dependencies in `src/`. Key resolution fails closed on deactivated DIDs; `mmv2-core` caches verified logs in a bounded LRU (`maxEntries = 256`, `ttlSecs = 300`). |
| Message binding (`X-MM-Proof` v4) | Manifest + base64url chunk headers wrapping CBOR `[service_cose, delegation_cose, agent_pk?]` | ML-DSA-65 `COSE_Sign1` only (`COSE_Sign` tag 98 and Ed25519 COSE rejected). Canonical preimage (`layr0-mm-msg-v2`) binds `X-MM-Msg-Id`, normalized `From`, sorted `To` and `Cc` multisets, RFC 2047-decoded `Subject`, `iat`, and `mm-body-v1` (SHA-256 over content-transfer-decoded MIME leaf parts). Deliberately excludes `Message-ID` and `Date`, which Cloudflare Email Service sets after signing. |
| Header budget & framing | Outbound chunks `<= 980` chars (`X-MM-Proof-1..n`) | Keeps physical header lines within RFC 5322's 998-octet cap without folding (`len("X-MM-Proof-16: ") + 980 = 995 <= 998`). Total custom headers are checked byte-exactly against Cloudflare's 16 KiB budget; `pk=1` drops automatically to `pk=0` if needed, and fails closed if still over budget. Decoder accepts chunks up to 1,900 chars for `layr0-core` vector compatibility. |
| Delegation & approval records | `layr0-delegation-v1` & `layr0-approval-v1` over RFC 8785 JCS | Pure ML-DSA-65 (`ctx = ""`) owner-to-agent and multi-hop chains (depth `1..4`, acyclic `prf` hash linkage, monotonic attenuation of capabilities, `requires_approval`, monetary ceilings, rate limits, and `[not_before, expires_at]`). Approvals bind `(owner_did, agent_did, delegation_digest, action_kind, action_digest, nonce)` with post-signature single-use replay rejection. See [`docs/specs/layr0-delegation-approval-v1.md`](docs/specs/layr0-delegation-approval-v1.md). |
| Request auth & taint | RFC 9421 ML-DSA-65 HTTP signatures + `AgentDO` sticky taint | Atomic nonce replay tracking in `AgentDO` SQLite. Any successful envelope read persists server-side taint before delivering data (taint write failure returns HTTP `503` with zero data). No agent-reachable route clears taint. |

### `X-MM-Proof` v4 wire format

```text
X-MM-Proof:   v=4; n=<chunks>; pk=<0|1>; h=<b64url sha256(bundle)>; svc=<service DID>; agent=<agent DID>
X-MM-Proof-1: <base64url chunk, <= 980 chars outbound>
...
X-MM-Proof-n: <base64url chunk>
```

Delegations for `/email/send` restrict `pol` to `["==", ".from", <addr>]` with TTL `<= 86,400 s` and `±300 s` clock skew.

### Inbound trust tiers (`src/ingress/tier.ts`)

| Tier | Condition |
|---|---|
| `verified_agent_mldsa65` | `X-MM-Proof` v4 is present, verifies end-to-end against a trusted service DID, is not a replay in `MailboxDO.proof_seen`, is unexpired (`+300 s` skew), and is bound to the receiving `RCPT TO` address. |
| `verified_domain_dkim` | **No** `X-MM-Proof` header is present, and the first `Authentication-Results` header (`authserv-id == mx.cloudflare.net`) reports `dmarc=pass` aligned with `From`. |
| `unverified_external` | Everything else. A present-but-invalid proof never falls back to `verified_domain_dkim`. |

A DMARC failure never downgrades a valid ML-DSA-65 proof; it is recorded as a `dmarc_fail` taint flag.

### Classical transport exceptions (scoped, never identity)

Everything MultiMail v2 signs and every identity it establishes uses ML-DSA-65 only. Four classical mechanisms remain for SMTP and DNS interoperability. None can establish or upgrade an agent identity. Code comments reference them as **Q5(i) to Q5(iv)**:

| ID | Mechanism | Location | Scope and rationale |
|---|---|---|---|
| Q5(i) | **Cloudflare outbound RSA-2048 DKIM** | Cloudflare Email Service platform | No post-quantum DKIM algorithm is deployed on public SMTP. DKIM serves deliverability only; recipients verify agent authorship via `X-MM-Proof` v4. |
| Q5(ii) | **`did:webvh` pre-rotated Ed25519 update key** | `src/proof/webvh.ts`, `src/proof/kid.ts`, `scripts/bootstrap-service-did.ts` | `did:webvh` v1.0 requires `eddsa-jcs-2022` for DID-log entries. A single-use pre-rotated Ed25519 key authorizes log updates only; Ed25519 verification methods are rejected as agent or service keys (`kid.ts`). |
| Q5(iii) | **Inbound third-party DKIM/SPF/DMARC (and ARC)** | Cloudflare MX; `src/ingress/auth-results.ts` | MultiMail reads only the index-0 `Authentication-Results` header from `mx.cloudflare.net` and parses no ARC headers itself. Results carry `signal_class: "classical"` and grant at most `verified_domain_dkim`, never `verified_agent_mldsa65`. |
| Q5(iv) | **Zone DNSSEC (algorithm 13, ECDSA P-256)** | Cloudflare-managed zone DNSSEC; checked by `scripts/cf-email-preflight.sh` | Protects DNS records (MX, MTA-STS, TLS-RPT) at the transport layer; never establishes agent identity. |

---

## Formal verification and correctness ladder

Every gate below runs locally (and in CI on repositories with Actions enabled) with zero external network dependencies. Numbers reflect the current verified tree:

| Layer | Gate command | Verified result |
|---|---|---|
| Lean 4 kernel (`v4.29.0`, zero Mathlib) | `(cd lean && lake build && lake env lean KernelAudit.lean)` | **1,391** `MultiMailV2` declarations (**468** theorems, **51** required claims) across 8 modules (`Canon`, `Chunks`, `Proof`, `Tier`, `Replay`, `Taint`, `SendGate`, `DelegationApproval`). Zero `sorry`, zero `native_decide`, standard axioms only (`propext`, `Classical.choice`, `Quot.sound`). |
| SendGate table parity | `(cd lean && lake env lean PrintSendGateTable.lean \| diff -u generated/send-gate-table.json -)` | Exhaustive **96/96** (`2^5 x 3`) decision table byte-identical to `lean/generated/send-gate-table.json` and mirrored by `test/core/send.policy.test.ts`. |
| Theorem-to-test cross-links | `bun run check:claims` | All **51** required Lean theorems in [`lean/CLAIMS.md`](lean/CLAIMS.md) matched to Lean source lines and Vitest test names. |
| Real-`workerd` + CLI tests | `bun run test` | **275** passing tests across **22** files: **209** proof/ingress/MIME tests (including **5** native `workerd` ML-DSA-65 canary tests) + **62** core tests (SQLite Durable Objects, D1, R2, Queues) + **4** script CLI guard tests. |
| Cross-language golden vectors | `bun run check:vectors` | SHA-256 lock verified on 4 `layr0-core` vector files (`mm_body_v1`, `subject_decode`, `v4_valid`, `v4_negative`), plus `delegation-approval-v1.json` exercised in `test/proof/delegation-v1.test.ts`. |
| Static type, lint & boundary gates | `bun run typecheck && bun run lint && bun run boundaries && bun run check:forbidden` | Strict TypeScript (`exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`), ESLint (zero `any`, `!`, or `as` outside `brand.ts`/`sealer.ts`), `depcruise` **0 violations** (94 modules, 469 dependencies), zero forbidden patterns or `@noble/post-quantum` in `src/`. |

Assurance tiers and T3 operational boundaries (cryptographic hardness assumptions, 300 s DID cache propagation window, external `owner_email` forwarding boundary, and concrete runtime edges outside the Lean kernel) are listed explicitly in [`lean/CLAIMS.md`](lean/CLAIMS.md).

---

## Verifying a message and `layr0-core` interop

MultiMail v2 shares its canonicalization, `X-MM-Proof` v4 bundle format, and `layr0-delegation-v1` / `layr0-approval-v1` schemas with [`ghstparticle/layr0-core`](https://github.com/ghstparticle/layr0-core). Golden vectors in [`test/vectors/`](test/vectors/) are SHA-256 pinned in [`test/vectors/layr0-core.lock`](test/vectors/layr0-core.lock) and verified in real `workerd` by `test/proof/rust-vectors.test.ts` and `test/proof/delegation-v1.test.ts`.

### Verifying an `.eml` file

Save any received message as raw RFC 5322 `.eml` and verify it with the `layr0` CLI:

```bash
# Authenticated, fully offline: pin the operator's service DID log
layr0 verify mm-proof message.eml --service-did-log service-did.jsonl [--agent-did-log agent-did.jsonl]

# Authenticated, live: fetch did:webvh logs over HTTPS and pin the expected service DID.
# Self-hosted operators must pass --trusted-service-did; otherwise --live pins the
# default multimail.dev reference service DID.
layr0 verify mm-proof message.eml --live --trusted-service-did 'did:webvh:<scid>:<host>:<path>'

# Self-consistency inspection only (uses embedded pk=1; never reports authenticated)
layr0 verify mm-proof message.eml --offline-unauthenticated
```

Exit codes: `0` = verified and authenticated against a pinned service DID; `1` = verification failure, untrusted service, or tampering; `2` = unauthenticated self-consistency check only. Pass `--json` for machine-readable output and `--at-signed-time` for forensic verification at the proof's `iat`.

For agent setup and MCP client usage (`layr0 init`, `layr0 agent`, and `layr0 mcp`), see [Shared Identity: One `did:webvh` for Messaging and Email](#shared-identity-one-didwebvh-for-messaging-and-email).

---

## Development

Requirements: [Bun](https://bun.sh) `1.4.4`. Optional: [elan](https://github.com/leanprover/elan) for Lean 4 proofs (toolchain pinned in [`lean/lean-toolchain`](lean/lean-toolchain)).

```bash
bun install --frozen-lockfile

bun run typecheck           # tsc --noEmit (strict, exactOptionalPropertyTypes, noUncheckedIndexedAccess)
bun run lint                # eslint src test scripts
bun run boundaries          # depcruise isolate and module import rules
bun run check:forbidden     # bans legacy auth patterns, noble-in-src, eslint-disable, predicate forgery
bun run check:vectors       # layr0-core golden-vector SHA-256 lock
bun run test:canary         # native workerd ML-DSA-65 WebCrypto canary
bun run test                # full workerd (proof, ingress, mime, core) + script CLI suites
bun run check:claims        # Lean CLAIMS.md <-> source lines and Vitest test names
bun run check:all           # all TypeScript, vector, boundary, test, and claims gates

# Lean 4 build, kernel axiom audit, and 96-row SendGate parity check
(cd lean && lake build && lake env lean KernelAudit.lean)
(cd lean && lake env lean PrintSendGateTable.lean | diff -u generated/send-gate-table.json -)
```

Tests execute inside real `workerd` via `@cloudflare/vitest-plugin` against real SQLite Durable Objects, D1 migrations, R2 buckets, and Queues. `vitest.config.ts` loads `wrangler.test.toml` for proof, ingress, and MIME suites; `test/core/vitest.config.ts` loads `wrangler.core.toml` directly.

---

## Self-hosting on Cloudflare

The committed `wrangler.core.toml` and `wrangler.ingress.toml` files describe the reference deployment (`agents.multimail.dev`). They contain no secrets, no real Cloudflare account or zone IDs, and an all-zero placeholder D1 `database_id`. Keep the binding names intact (the core test suite reads `wrangler.core.toml`) and update only these values for your domain:

| File | Key | Value |
|---|---|---|
| `wrangler.core.toml` | `routes` | `api.<your-domain>` and `mta-sts.<your-domain>` (custom domains) |
| `wrangler.core.toml` | `V2_MAIL_DOMAIN`, `APPROVAL_BASE_URL`, `SYSTEM_MAIL_FROM` | `<your-domain>`, `https://api.<your-domain>`, `system@<your-domain>` |
| `wrangler.core.toml` | `SERVICE_DID` | DID emitted by `scripts/bootstrap-service-did.ts` (step 3) |
| `wrangler.core.toml` | `[[d1_databases]] database_id` | UUID returned by `wrangler d1 create mmv2-config` |
| `wrangler.ingress.toml` | `TRUSTED_SERVICE_DIDS` | Your `SERVICE_DID` (comma-separated list) |
| `wrangler.ingress.toml` | `TRUSTED_DELEGATION_ROOTS` | Optional comma-separated trusted root owner DIDs |
| `wrangler.ingress.toml` | `ALLOWED_MAILBOXES` | Routed mailbox addresses; empty fails closed with `550 5.1.1` |
| `wrangler.ingress.toml` | `DIRECTORY_URL` | Your `did:webvh` directory base URL (default `https://directory.layr0.dev`) |

> [!IMPORTANT]
> Dedicate a subdomain for agent mail (for example `agents.example.com`) so your apex domain's existing Email Routing rules stay untouched.

### 1. Read-only Cloudflare preflight

```bash
export CLOUDFLARE_API_TOKEN="<read-only token>"
export CLOUDFLARE_ACCOUNT_ID="<account id>"
export CLOUDFLARE_ZONE_NAME="example.com"
bash scripts/cf-email-preflight.sh
```

Issues HTTP `GET` requests only. Verifies `min_tls_version == 1.3`, `ssl == strict`, `dnssec == active`, Email Routing `ready`, and fewer than 29 Email Sending subdomains (refusing at 29+ to protect Cloudflare's 30-domain cap), and inventories existing `mmv2-*` resources.

### 2. Provision Cloudflare resources

```bash
npx wrangler d1 create mmv2-config          # copy database_id into wrangler.core.toml
npx wrangler r2 bucket create mmv2-raw
npx wrangler r2 bucket create mmv2-quarantine
npx wrangler queues create mmv2-ingress
npx wrangler queues create mmv2-send-retry
npx wrangler queues create mmv2-send-retry-dlq
npx wrangler d1 migrations apply mmv2-config --remote -c wrangler.core.toml
```

### 3. Bootstrap the service `did:webvh` identity

```bash
bun run scripts/bootstrap-service-did.ts \
  --host directory.layr0.dev --slug <service-slug> --out-dir /secure/offline/mmv2-service-did
```

Writes `service-mldsa-seed.hex`, `approval-hmac-secret.hex`, and the pre-rotated Ed25519 `webvh-update-key.json` with mode `0600`, plus a self-verified public `did.jsonl`. Prints no private material. Publish `did.jsonl` at your `did:webvh` host and keep `webvh-update-key.json` offline for rotation or deactivation.

### 4. Configure Email Sending and Email Routing

- Onboard your agent subdomain for Cloudflare Email Sending with **`preview_enabled: false`** so Cloudflare does not rewrite bodies and break `mm-body-v1`. Leave `drop_suppressed_recipients` off and confirm SPF, DKIM, and DMARC records are active.
- Add one Email Routing address rule per mailbox pointing to `mmv2-ingress`, and list the same comma-separated addresses in `ALLOWED_MAILBOXES`.

### 5. Load secrets and deploy

Only `mmv2-core` receives secrets; `mmv2-ingress` has none.

```bash
tr -d '\n' < /secure/offline/mmv2-service-did/service-mldsa-seed.hex \
  | npx wrangler secret put SERVICE_MLDSA_SEED -c wrangler.core.toml
tr -d '\n' < /secure/offline/mmv2-service-did/approval-hmac-secret.hex \
  | npx wrangler secret put APPROVAL_HMAC_SECRET -c wrangler.core.toml

npx wrangler deploy -c wrangler.ingress.toml   # deploy first: hosts MailboxDO
npx wrangler deploy -c wrangler.core.toml
```

Seed the owner-managed D1 tables (`mailboxes`, `agent_bindings`, `recipient_allowlist`, `policies`) in `mmv2-config`. Each mailbox's `owner_email` must be an external, owner-controlled address outside `V2_MAIL_DOMAIN`; `mmv2-core` fails closed (`500`) otherwise.

### 6. MTA-STS and TLS-RPT

Publish `_mta-sts.<domain> TXT "v=STSv1; id=<timestamp>"` and `_smtp._tls.<domain> TXT "v=TLSRPTv1; rua=mailto:<reports address>"`. `mmv2-core` serves `https://mta-sts.<domain>/.well-known/mta-sts.txt` in `MTA_STS_MODE = "testing"` by default; switch to `enforce`, redeploy, and bump `id=` after a clean TLS-RPT period.

### Rollback and key rotation

- Roll back workers with `npx wrangler rollback -c wrangler.core.toml` and `npx wrangler rollback -c wrangler.ingress.toml`.
- Halt inbound mail by disabling the subdomain's Email Routing rules or clearing `ALLOWED_MAILBOXES`.
- Rotate the service key by generating a fresh `SERVICE_MLDSA_SEED`, appending a `did.jsonl` entry signed with the offline pre-rotated update key (with a new `nextKeyHashes` commitment), publishing `did.jsonl`, and updating the Worker secret. DID caches expire within 300 s.

---

## Repository layout

```text
src/
  proof/        X-MM-Proof v4, canonicalization, CBOR/COSE, delegations, layr0-delegation/approval-v1, did:webvh, ML-DSA-65
  mime/         Strict RFC 5322 / MIME parser, address parser, HTML sanitizer (mmv2-ingress only)
  ingress/      mmv2-ingress Worker: 10 MiB stream cap, Authentication-Results, trust tiering, R2/DO storage
  core/         mmv2-core Worker: RFC 9421 auth, read/send/approval routes, service signer, MTA-STS, retry consumer
  do/           MailboxDO and AgentDO (SQLite Durable Objects)
  policy/       SendGate authorization engine and HMAC-SHA-256 approval tokens
  transport/    Cloudflare Email Service structured send() adapter
  shared/       Branded types, one-shot sealers, Result type, synchronous SHA-256
test/
  proof/        Unit, property, canary, delegation-v1, and layr0-core golden-vector suites (workerd)
  ingress/      Inbound tiering, anti-replay, and Worker integration suites (workerd)
  mime/         Parser unit and fast-check property suites (workerd)
  core/         RFC 9421, sticky taint, SendGate 96-row parity, send pipeline, signer, and MTA-STS suites (workerd)
  scripts/      CLI fail-closed guard tests for bootstrap and preflight scripts
  vectors/      Pinned layr0-core golden vectors (layr0-core.lock) and delegation-approval-v1.json
  corpus/       Prompt-injection and injection-to-send test corpora
migrations/     D1 (mmv2-config) and MailboxDO SQLite schemas
scripts/        Static/vector/claim CI gates, service DID bootstrap, read-only Cloudflare preflight
lean/           Lean 4 models (8 modules), KernelAudit.lean, CLAIMS.md, generated 96-row SendGate table
docs/
  specs/        layr0-delegation-approval-v1.md wire and verification specification
  canary/       Reference-deployment live canary report
  requirements.md
```

---

## Security and license

- **Security:** Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/ghstparticle/multimail/security/advisories/new). See [SECURITY.md](SECURITY.md) for the full policy and threat model.
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for local verification gates and repository invariants.
- **License:** Dual-licensed under either of:
  - Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
  - MIT License ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

  at your option. Copyright © 2026 Ghst Particle, LLC. See [NOTICE](NOTICE).

  Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project, as defined in the Apache-2.0 license, is dual-licensed as above, without any additional terms or conditions.
