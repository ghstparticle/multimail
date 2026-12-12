# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** through GitHub's
[private vulnerability reporting](https://github.com/ghstparticle/multimail/security/advisories/new)
for this repository. Do not open a public issue, pull request or discussion for a
security problem.

Please include the affected component (`mmv2-ingress`, `mmv2-core`, `src/proof`, the Lean
models or scripts), a description, a reproduction (a raw `.eml`, request or test case), and
your assessment of the impact. We aim to acknowledge reports within 3 business days. We'll
coordinate a fix and a disclosure date with you and credit you unless you'd rather we didn't.

## Supported versions

MultiMail v2 is pre-1.0. Only the latest commit on `main` gets security fixes.

## Audit status

MultiMail v2 has **not** been audited by a third party. It has had internal adversarial
review, strict static gates (TypeScript strict mode, ESLint, dependency-cruiser isolation
boundaries, a forbidden-pattern gate), negative, property-based and real-`workerd`
integration tests, cross-implementation golden vectors from
[layr0-core](https://github.com/ghstparticle/layr0-core), and Lean 4 proofs of selected
invariants (see [`lean/CLAIMS.md`](lean/CLAIMS.md), including its listed modelling gaps).
Use it in production at your own risk.

## Threat model (summary)

**In scope, designed to resist:**

- **Sender forgery.** A message is tiered `verified_agent_mldsa65` only if an `X-MM-Proof` v4
  bundle verifies end to end: an ML-DSA-65 service claim from a trusted service DID, plus an
  ML-DSA-65 delegation from the agent's `did:webvh` key, bound to the exact message, unexpired,
  not replayed, and addressed to the receiving mailbox.
- **Prompt injection that leads to a privileged action.** Inbound mail reaches agents only as
  typed, untrusted envelopes. Reading one sticky-taints the session server-side, and a tainted
  session can't send to a non-allowlisted recipient without a digest-bound, single-use owner
  approval.
- **Parser compromise.** The MIME parser runs in `mmv2-ingress`, which has no secrets, no
  signing keys, no send binding and no HTTP routes.
- **Request replay and mailbox confusion.** RFC 9421 nonces are recorded atomically in `AgentDO`,
  and agents can access only mailboxes bound to them.

**Out of scope or not provided:**

- **Confidentiality of mail content.** SMTP transport is protected by TLS and MTA-STS, but message
  bodies are stored in Cloudflare R2 and Durable Objects. MultiMail doesn't end-to-end encrypt mail.
- **Compromise of the agent host** (the `layr0 agent` daemon) or of the operator's Cloudflare account
  or service signing seed.
- **Classical transport signals.** Cloudflare outbound DKIM, inbound DKIM/SPF/DMARC/ARC evaluation,
  `did:webvh` Ed25519 update keys and zone DNSSEC are classical. They're used for transport
  compatibility only and never establish agent identity. See
  [README: Classical transport exceptions](README.md#classical-transport-exceptions-scoped-never-identity).
- **Denial of service and abuse** beyond the built-in caps: a 10 MiB inbound message limit and
  per-agent outbound token buckets in `AgentDO`.

## Handling secrets

Never commit Cloudflare API tokens, account IDs, `SERVICE_MLDSA_SEED`, `APPROVAL_HMAC_SECRET`
or `did:webvh` update keys. Worker secrets belong in `wrangler secret put`, and the committed
`wrangler.*.toml` files contain only placeholders and public, non-secret names.
