# MultiMail v2: Design Requirements

This is the design baseline MultiMail v2 was built against. Source comments and Lean models
cite its requirement IDs (`R-I*`, `R-T*`, `R-O*`, `R-X*`, `R-C*`, `R-E*`). Where the shipped code
differs, the code, the [README](../README.md) and [`lean/CLAIMS.md`](../lean/CLAIMS.md) win. Items
that aren't implemented yet are marked *(not yet implemented)*.

`INV-*` identifiers refer to the invariants in the Layr0 Agent Identity v2 specification in
[layr0-core](https://github.com/ghstparticle/layr0-core).

---

## Product thesis

MultiMail v2 is a **post-quantum-authenticated email bridge for AI agents, with a
recipient-verifiable operator of record**.

1. **Recipient-verifiable identity.** Anyone holding the spec can check a message from a v2 agent
   offline. The proof covers the agent's ML-DSA-65 key, its delegation, the service attestation
   and a hash of the exact message.
2. **Inbound mail is data, never instructions.** Every inbound message reaches an agent as an
   `UntrustedEmailEnvelope`, and reading one taints the session.
3. **Graduated autonomy, enforced server-side.** Gating doesn't depend on the agent behaving.
   Delegation, recipient policy, rate limits and taint-to-approval are enforced on every send.
4. **One identity stack.** Agents use the `layr0` binary (`layr0 agent`, `layr0 mcp`). There's no
   MultiMail SDK, no API key and no bearer token.
5. **Uniform signing.** System mail, such as approval requests and notices, carries `X-MM-Proof`
   just like agent mail.

### Non-goals (MVP)

- No third-party email API in the code path. Transport is an interface, implemented on
  Cloudflare Email Service.
- No npm MCP server or language SDKs. Agents reach v2 through `layr0 mcp` (stdio) or signed HTTP.
- No multi-tenant billing or signup. The MVP is single-owner and self-hostable.
- No releasing attachments to agents without a human action, and no AV scanning. Quarantined
  attachments stay quarantined.
- No HTML rendering for agents. They get decoded text plus an optional sanitized HTML string
  that is still marked untrusted.
- No claim of post-quantum protection on SMTP hops between third-party MTAs.

---

## Actors and trust boundaries

| Actor | Trusted for | Holds |
|---|---|---|
| Owner (human) | approvals, policy, mailbox binding | approval channel (email confirmation link) |
| `layr0 agent` daemon | custody, typed signing operations, client-side taint bookkeeping | the agent's ML-DSA-65 key |
| Agent process / LLM | nothing | an RFC 9421-capable socket to the daemon, no keys |
| `mmv2-ingress` Worker | parsing untrusted bytes, verifying public-key proofs | **no secrets, no `send_email`, no signing key** |
| `mmv2-core` Worker | API auth, policy, approvals, service signing, transport | the service ML-DSA-65 seed (a Worker secret), the `send_email` binding |
| External senders, MTAs, forwarders | nothing | — |
| `did:webvh` directory | serving `did:webvh` logs, which the verifier re-checks; the directory doesn't vouch for keys | — |

Why two Workers: an isolate boundary means a parser exploit in `mmv2-ingress` can't reach the
service key or `send_email`. Module-level import rules can be bypassed by one bad import;
bindings can't.

---

## Requirements

### Inbound (R-I)

- **R-I1. Entry.** Email Routing rules send v2 addresses to the `mmv2-ingress` `email()` handler.
  An unknown RCPT gets `setReject("550 5.1.1 unknown mailbox")`. A `rawSize` above the cap
  (10 MiB, below Cloudflare's 25 MiB) gets `setReject("552 5.3.4 message too large")`. `raw` is read
  once, through a byte-counting reader that aborts at the cap, so a lying `rawSize` can't force an
  unbounded read.
- **R-I2. Strict RFC 5322 header layer.** An in-house, order-preserving, raw-byte parser. The message
  is rejected (stored as `rejected_malformed`, not delivered) on any of:
  - more than one of `From`, `Sender`, `Reply-To`, `To`, `Cc`, `Subject`, `Date`, `Message-ID`,
    `In-Reply-To` or `References`
  - more than one `X-MM-Proof` manifest
  - NUL, bare CR or bare LF in the header block
  - a header line over 998 octets
  - a header block over 128 KiB or 500 fields
  - non-printable bytes in field names
  - 8-bit header bytes that aren't valid UTF-8 (RFC 6532)
- **R-I3. MIME layer.** Depth ≤ 8, at most 128 leaf parts, boundaries ≤ 70 characters and never a prefix
  of another active boundary. CTE must be one of 7bit, 8bit, binary, base64 or quoted-printable. Charsets
  are allowlisted (UTF-8, US-ASCII, ISO-8859-1, Windows-1252); anything else omits the body and adds the
  `unsupported_charset` taint flag. The decoded total is capped at 4× raw. *(A differential fuzz against
  a second MIME decoder is not yet implemented.)*
- **R-I4. Authentication inputs.**
  - Read the **first** `Authentication-Results` field from the ordered header list and parse it per
    RFC 8601. Use it only if `authserv-id == mx.cloudflare.net`; otherwise `auth.cf = unavailable`.
    Never scan later fields.
  - Record SPF, DKIM (per signature, with `d=` and algorithm) and DMARC, with From-domain
    alignment, as data.
  - These are transport signals and carry the label `classical`.
- **R-I5. `X-MM-Proof` verification.** If any `X-MM-Proof*` header is present, verify v4:
  - ML-DSA-65 through native `workerd` WebCrypto only, with `ctx = ""`.
  - Resolve the sender's `did:webvh`, re-verify the log chain (INV-6), and cache by `versionId`
    with a bounded TTL.
  - An embedded public key requires `H(pk) == kid` (INV-5).
  - The delegation must be `COSE_Sign1` with alg `-49`. `COSE_Sign` (including an Ed25519
    co-signature) is rejected.
  - `cmd` must authorize `/email/send`, with TTL ≤ 86,400 s and ±300 s skew.
  - Triple-From equality: `From == claim.from == pol.from`.
  - `dlg_hash` binding.
  - The service DID must be in the configured trusted-service set (`TRUSTED_SERVICE_DIDS`).
- **R-I6. Replay and redelivery.** Per mailbox, record `(proof_id, raw_sha256)`:
  - Same `proof_id` and same `raw_sha256` means SMTP redelivery: drop it idempotently.
  - Same `proof_id` with a different `raw_sha256` means replay or tampering. Store the message,
    ignore the proof, set the tier to `unverified_external`, add the `proof_replay` taint flag, and
    write an audit event.
  - The first-seen check is a single atomic statement inside the mailbox's Durable Object.
- **R-I7. Trust tier (a state machine, modelled in Lean).** Exactly one of:
  - `verified_agent_mldsa65`: the proof is valid (R-I5), it isn't a replay (R-I6), it was received
    at or before `exp + 300`, and the envelope's `RCPT TO` is a bound recipient (`To` or `Cc`).
  - `verified_domain_dkim`: not the above, Cloudflare's first Authentication-Results reports
    `dmarc=pass` aligned to the `From` domain, and no `X-MM-Proof` is present at all.
  - `unverified_external`: everything else, including any **present-but-invalid** proof. An invalid
    proof never falls through to a DKIM tier; it adds the `proof_invalid:<reason>` taint flag.
  - A valid proof whose RCPT is outside the bound set gets `unverified_external` plus
    `proof_valid_not_addressed`. This stops cross-recipient forwarding.
  - An expired but otherwise valid proof gets `unverified_external` plus `proof_expired`.
  - A DMARC failure does **not** downgrade a valid proof. It's recorded as a separate flag.
- **R-I8. `UntrustedEmailEnvelope`** (typed, versioned, schema `multimail.v2.untrusted-email/1`) is
  the only shape in which inbound mail leaves `mmv2-ingress`. `provenance` is
  `verified_agent_mldsa65` only when `trust_tier` is. Every attacker-controlled string lives under
  `headers`, `text_body`, `html_sanitized` or `attachments[].filename`, and is framed as data.
- **R-I9. Storage.** The raw `.eml` goes to R2 at `raw/<mailbox>/<ulid>.eml`. Attachments go to R2
  quarantine keyed by content hash, never by filename. Envelope metadata and the index go to the
  mailbox's Durable Object (SQLite).
- **R-I10. Notification.** The ingress Worker enqueues `{mailbox, envelope_id}` only. Agents pull
  envelopes over signed HTTP (R-O1).

### Taint and capabilities (R-T)

- **R-T1. Taint source.** Fetching any envelope through the API taints the fetching agent's session.
  A session is `(agent DID, session_id)`, where `session_id` is an RFC 9421 covered component
  (`layr0-session`). A request without one falls back to taint keyed on the DID alone.
- **R-T2. Taint is sticky and server-side.** It's kept in `AgentDO` and clears only on an explicit
  owner action or session expiry. The server never relies on the agent to report its own taint.
- **R-T3. Identity never comes from transport.** No tier, DKIM pass or DMARC pass grants a capability.
  `verified_agent_mldsa65` means "this agent sent it", not "this content is an instruction".
- **R-T4. Privileged actions (server-enforced).** Every privileged action passes `authorize(ctx)`. It's
  allowed iff (a) a valid delegation covers the action's `cmd` and `pol.from` is the mailbox, **and**
  (b) one of these holds:
  - (i) the session is untainted;
  - (ii) it's a send whose every recipient is on the owner's allowlist and within rate limits;
  - (iii) an unexpired human approval exists for this exact request digest.
  Policy edits, agent binding and delegation acceptance always need (iii).
- **R-T5. Approval binding.** An approval names the SHA-256 of the canonical prepared message, is
  single-use and expires. Approving one digest can't authorize a different message. Approval links
  carry a MAC and a short TTL, and confirm on POST, never GET.
- **R-T6. Client side (Layr0).** `layr0 agent` refuses out-of-policy delegation issuance, and
  `layr0 mcp` wraps envelopes as untrusted data. MultiMail assumes both may be bypassed and
  enforces R-T4 regardless.

### Outbound (R-O)

- **R-O1. Auth.** Every API call uses RFC 9421 with `sig2` `alg="ml-dsa-65"` and `keyid` set to the
  base58btc multihash `kid`. `Content-Digest` is mandatory and `expires - created ≤ 300`. Covered components
  include `@method @target-uri content-digest layr0-session`, and `@signature-params` is checked
  verbatim (INV-10). The nonce is stored in `AgentDO` under a unique constraint. The `kid` must be an
  `authentication` key in the agent's current DID document.
- **R-O2. Request.** `POST /v2/mailboxes/{addr}/messages` with the message fields and a base64url
  `COSE_Sign1` delegation.
- **R-O3. Server pipeline (typestate).** `Received → Authenticated → DelegationVerified → Prepared →
  PolicyEvaluated → (Cleared | PendingApproval → Approved | Rejected | Expired) → Signed →
  Submitted`. Signing accepts only `Cleared | Approved`, and the transport accepts only `Signed`.
- **R-O4. Message construction.** MultiMail mints `X-MM-Msg-Id` (`<ulid>@<v2-domain>`), computes
  `mm-body-v1`, signs the service claim (`exp ≤ delegation.exp`) and encodes the `X-MM-Proof`
  chunks. It measures total custom-header bytes exactly, drops the embedded public key if the bundle
  would exceed the budget, and never truncates a signature.
- **R-O5. Transport interface.** `OutboundTransport.submit(SignedMessage)` returns
  `{provider_message_id, accepted_at}` or a `TransportError`. It's implemented on Cloudflare Email
  Service structured `send()`. Delivery is at least once: a crash after the provider accepts a message
  but before it's recorded can cause one duplicate retry.
- **R-O6. Rates and limits.** Outbound token buckets live in Durable Objects. Cloudflare's daily-limit
  and rate-limit errors are retried through a Queue with backoff. Suppressed recipients are reported
  to the agent and not retried.
- **R-O7. Account hygiene.** Turn Cloudflare Email preview **off** for the sending domain, and leave
  "drop suppressed recipients" off.

### Cross-agent fast path (R-X)

- **R-X1.** When both ends are Layr0 v2 agents with direct Layr0 transport, `layr0` should use
  end-to-end Layr0 messaging. MultiMail doesn't intercept that path.
- **R-X2.** Email is the bridge for everything else. `X-MM-Proof` survives third-party MTAs because it
  rides in X-headers and binds decoded content, not the transfer encoding.
- **R-X3.** MultiMail v2 doesn't try to make SMTP itself post-quantum.

### Crypto and transport compliance (R-C)

- **R-C1.** Every signature MultiMail v2 creates is pure ML-DSA-65 with `ctx = ""`. HMAC-SHA-256 is
  allowed for symmetric approval-link MACs; it isn't public-key cryptography.
- **R-C2.** HTTPS endpoints are on custom domains with TLS 1.3 and `X25519MLKEM768` offered, and
  `workers_dev = false` on both Workers.
- **R-C3.** Publish MTA-STS (`testing`, then `enforce`) and TLS-RPT for the mail domain.
- **R-C4.** The classical transport exceptions (Q5(i)–(iv) in the
  [README](../README.md#classical-transport-exceptions-scoped-never-identity)) are labelled
  `classical` and never used for identity.

### Engineering bar (R-E)

1. **Shape.** Branded types and typestate for both the send pipeline and the inbound pipeline.
2. **Static.** TypeScript strict mode with `noUncheckedIndexedAccess` and `exactOptionalPropertyTypes`.
   Lint bans `any`, `!` and `as` outside the brand modules, and import-boundary checks enforce the isolates.
3. **Tests.** Golden vectors pinned to layr0-core, real-`workerd` integration with D1, DO, R2 and
   Queues, and property tests on parsing, decoding and chunking. *(A Rust↔workerd differential CI job
   and Stryker mutation testing are not yet implemented.)*
4. **Formal.** Lean 4 models with zero `sorry`, a kernel axiom audit, and `CLAIMS.md` with T1/T2/T3 tiers.
5. **Runtime.** Fail-closed checks at every typestate edge, a deterministic injection corpus in CI,
   and a hash-chained, append-only audit log per mailbox. *(Daily ML-DSA-signed audit checkpoints
   are not yet implemented.)*
6. **CI.** Lockfile and toolchain pinning, a Lean build plus kernel audit, the vector-pin check and
   import-boundary checks.
7. **Review.** An independent code review before every merge.
