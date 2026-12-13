# MultiMail v2 Formal Claims Ledger (`CLAIMS.md`)

Tracks every formally proved theorem in `lean/MultiMailV2/` alongside its assurance tier,
source location, and mirrored TypeScript verification test.

## Assurance Tiers

- **T1 (Pure structural / algebraic):** Proved unconditionally from definitions using only
  Lean's standard axioms (`propext`, `Classical.choice`, `Quot.sound`). Zero cryptographic
  assumptions.
- **T2 (Witness-producing collision reduction):** Proved unconditionally for ANY hash function
  `hash : List Char → Digest` (including finite-output SHA-256) with NO global injectivity
  assumption: either the security property holds, OR we exhibit an explicit `IsCollision`
  witness `(x, y)` with `x ≠ y ∧ hash x = hash y`.
- **T3 (Computational / operational boundary):** Explicit security reductions whose hardness
  assumption (e.g., computational EUF-CMA unforgeability of FIPS 204 ML-DSA-65 over structured
  `VerbatimSigInput`, concrete `workerd` runtime soundness, and owner-approved Q5 transport-only
  classical exceptions) lives outside the Lean kernel.

## Verified PR1 Claims Table

| Theorem | Tier | Lean Source | Mirrored TS Test | Statement |
|---|---|---|---|---|
| `MultiMailV2.canon_fields_injective` | T1 | `lean/MultiMailV2/Canon.lean:464` | `canon_fields_injective: equal canonical preimage implies equal normalized fields` | Equal `layr0-mm-msg-v2` preimage over validated emails implies equality of `(mmMsgId, from, sort(to), sort(cc), subject, iat, bodyHex)`. |
| `MultiMailV2.canon_to_order_invariant` | T1 | `lean/MultiMailV2/Canon.lean:513` | `canon_to_order_invariant & canon_cc_order_invariant: shuffling To and Cc preserves msg hash` | `canonMsg` depends on `To` as a multiset (invariant under arbitrary `List.Perm`). |
| `MultiMailV2.canon_cc_order_invariant` | T1 | `lean/MultiMailV2/Canon.lean:520` | `canon_to_order_invariant & canon_cc_order_invariant: shuffling To and Cc preserves msg hash` | `canonMsg` depends on `Cc` as a multiset (invariant under arbitrary `List.Perm`). |
| `MultiMailV2.msg_binding` | T2 | `lean/MultiMailV2/Canon.lean:540` | `rejects Cc addition or removal (v4 Cc binding)` | For ANY hash function, equal `msg` hashes over validated emails imply either equal canonical field tuples OR an explicit `IsCollision` witness. |
| `MultiMailV2.reassemble_accept_iff_exact` | T1 | `lean/MultiMailV2/Chunks.lean:165` | `reassemble_accept_iff_exact: chunk round-trip succeeds and any single mutation rejects` | `reassemble n hs = some b` iff indices form exact duplicate-free `{1..n}` and `b` is the ordered concatenation. |
| `MultiMailV2.strip_any_chunk_rejects` | T1 | `lean/MultiMailV2/Chunks.lean:199` | `rejects missing chunk (strip X-MM-Proof-3)` | Removing any chunk header from a valid exact set causes `reassemble` to return `none`. |
| `MultiMailV2.dup_chunk_rejects` | T1 | `lean/MultiMailV2/Chunks.lean:227` | `rejects duplicate chunk (X-MM-Proof-3 twice)` | Duplicating any chunk index causes `reassemble` to return `none`. |
| `MultiMailV2.extra_chunk_rejects` | T1 | `lean/MultiMailV2/Chunks.lean:241` | `rejects out-of-range extra chunk (X-MM-Proof-8 when n=7)` | Adding any chunk index `0` or `> n` causes `reassemble` to return `none`. |
| `MultiMailV2.reorder_values_rejects_or_hash_fails` | T2 | `lean/MultiMailV2/Chunks.lean:282` | `rejects reordered chunk values (swap X-MM-Proof-1 and X-MM-Proof-2 values)` | For ANY hash function, equal manifest hashes after swapping equal-length chunk values imply either `a = b` OR an explicit `IsCollision` witness. |
| `MultiMailV2.verify_implies_triple_from` | T1 | `lean/MultiMailV2/Proof.lean:257` | `rejects From != pol.from (including case/whitespace mismatch attempts)` | Accepted proof implies `Header.from = Claim.from = pol.from`. |
| `MultiMailV2.verify_implies_bounded_ttl` | T1 | `lean/MultiMailV2/Proof.lean:270` | `rejects delegation TTL of 86,401 seconds (> 24h cap)` | Accepted proof implies `BoundedDelegationTtl` for BOTH `nbf = some t` (`t ≤ exp ∧ exp - t ≤ 86,400`) and `nbf = none` (`exp - nowSecs ≤ 86,400`). |
| `MultiMailV2.verified_implies_cmd_ttl` | T1 | `lean/MultiMailV2/Proof.lean:280` | `rejects insufficient cmd (/email/read instead of /email/send)` | Accepted proof implies `requiredCmd ⊆ dlg.cmd` and `BoundedDelegationTtl`. |
| `MultiMailV2.verify_implies_dlg_binding` | T1 | `lean/MultiMailV2/Proof.lean:293` | `rejects dlg_hash mismatch` | Accepted proof implies `claim.dlgHash = hash delegation_cose`. |
| `MultiMailV2.verified_implies_kid_binding` | T1 | `lean/MultiMailV2/Proof.lean:303` | `rejects embedded agent_pk where kid != H(pk)` | When embedded pk is present, `kidOf pk = dlg.kid` (INV-5). |
| `MultiMailV2.no_cose_sign_accepted` | T1 | `lean/MultiMailV2/Proof.lean:315` | `rejects COSE alg -8 (deprecated EdDSA) and Ed25519 COSE_Sign (tag 98) strip with pq-companion` | `COSE_Sign` (tag 98 / Ed25519 overlap) is rejected unconditionally by construction. |
| `MultiMailV2.signature_unforgeable_binding` | T3 | `lean/MultiMailV2/Proof.lean:337` | `rejects service claim signed with non-empty ML-DSA-65 context string` | Accepted service claim was either issued by `servicePk` over the structured `(protectedRaw, payloadRaw)` pair OR produces a concrete `IsForgery` witness (computational EUF-CMA of ML-DSA-65 is T3). |
| `MultiMailV2.verify_implies_rcpt_addressed` | T1 | `lean/MultiMailV2/Proof.lean:387` | `verifies a valid v4 bundle with pk=1 (offline pk) and seals VerifiedProof` | `verifiedAgentMlDsa65` tier implies a valid proof exists, not replayed, unexpired within `+300 s`, and `rcptTo ∈ boundTo ++ boundCc`. |
| `MultiMailV2.invalid_proof_never_dkim_tier` | T1 | `lean/MultiMailV2/Proof.lean:418` | `rejects manifest h mismatch BEFORE CBOR decode` | A present-but-invalid `X-MM-Proof` ALWAYS yields `unverifiedExternal` and NEVER falls through to `verifiedDomainDkim` (R-I7). |

## Verified PR2 Claims Table

| Theorem | Tier | Lean Source | Mirrored TS Test | Statement |
|---|---|---|---|---|
| `MultiMailV2.verified_agent_requires_all` | T1 | `lean/MultiMailV2/Tier.lean:95` | `verified_agent_requires_all: grants verified_agent_mldsa65 iff valid, non-replay, addressed, and within +300s skew` | `computeTier i = verifiedAgentMlDsa65` requires proof present, proof valid, ¬replay, `rcpt ∈ bound`, and `now ≤ exp + 300`. |
| `MultiMailV2.invalid_proof_never_upgrades` | T1 | `lean/MultiMailV2/Tier.lean:126` | `invalid_proof_never_upgrades: present-but-invalid proof with CF DMARC pass stays unverified_external` | Any present-but-invalid `X-MM-Proof` ALWAYS returns `unverifiedExternal` and NEVER upgrades to `verifiedDomainDkim`. |
| `MultiMailV2.dkim_tier_requires_first_ar` | T1 | `lean/MultiMailV2/Tier.lean:144` | `dkim_tier_requires_first_ar: grants verified_domain_dkim iff no proof present and CF first-AR DMARC passes aligned` | `computeTier i = verifiedDomainDkim` requires no proof header AND index-0 `Authentication-Results` with `authserv = cf`, `dmarc = pass`, `aligned = true`. |
| `MultiMailV2.later_ar_irrelevant` | T1 | `lean/MultiMailV2/Tier.lean:184` | `later_ar_irrelevant: sender-injected second Authentication-Results header is completely ignored` | `computeTier` is strictly invariant under any change/injection/removal of `Authentication-Results` fields after index 0. |
| `MultiMailV2.dmarc_fail_never_downgrades_valid_proof` | T1 | `lean/MultiMailV2/Tier.lean:203` | `dmarc_fail_never_downgrades_valid_proof: valid proof + DMARC fail stays verified_agent_mldsa65 with dmarc_fail flag` | A valid, fresh, addressed, unexpired proof remains `verifiedAgentMlDsa65` even when DMARC fails (R-I7). |
| `MultiMailV2.no_double_verified` | T1 | `lean/MultiMailV2/Replay.lean:303` | `no_double_verified & redelivery_idempotent & replay_different_raw_never_verified: enforces atomic proof_seen redelivery vs replay in MailboxDO SQLite` | Over any sequence of deliveries to one `MailboxDO`, at most ONE stored message per `proof_id` receives `verifiedAgentMlDsa65`. |
| `MultiMailV2.redelivery_idempotent` | T1 | `lean/MultiMailV2/Replay.lean:313` | `no_double_verified & redelivery_idempotent & replay_different_raw_never_verified: enforces atomic proof_seen redelivery vs replay in MailboxDO SQLite` | Delivering the same `(proof_id, raw)` event twice yields the exact same `MailboxState` as delivering it once. |
| `MultiMailV2.replay_different_raw_never_verified` | T1 | `lean/MultiMailV2/Replay.lean:367` | `no_double_verified & redelivery_idempotent & replay_different_raw_never_verified: enforces atomic proof_seen redelivery vs replay in MailboxDO SQLite` | Once `(pid, raw1)` is in `proof_seen`, delivering `pid` with `raw2 ≠ raw1` yields `replay` and `unverifiedExternal`. |

## Verified PR3a Claims Table (`Taint.lean`)

| Theorem | Tier | Lean Source | Mirrored TS Test | Statement |
|---|---|---|---|---|
| `MultiMailV2.read_taints` | T1 | `lean/MultiMailV2/Taint.lean:147` | `read_taints: successful envelope read persists sticky server-side taint in AgentDO` | After any successful envelope `readSuccess target` step, `isEffectiveTainted s' target` holds (R-T1). |
| `MultiMailV2.scoped_read_taints_coarse` | T1 | `lean/MultiMailV2/Taint.lean:160` | `scoped_read_taints_coarse: read with layr0-session taints both session and coarse DID status` | A scoped read with `layr0-session` (`some sid`) atomically taints coarse DID status (`none`). |
| `MultiMailV2.unscoped_read_taints_any_session` | T1 | `lean/MultiMailV2/Taint.lean:168` | `unscoped_read_taints_any_session: read without layr0-session taints coarse status and every session` | An unscoped read (omitted `layr0-session`, `none`) taints EVERY scoped session `some sid`. |
| `MultiMailV2.taint_monotone` | T1 | `lean/MultiMailV2/Taint.lean:176` | `taint_monotone: taint persists across subsequent reads and agent actions` | For every transition other than `ownerClear` and `expire`, `isEffectiveTainted s target → isEffectiveTainted s' target` (R-T2). |
| `MultiMailV2.only_owner_clears` | T1 | `lean/MultiMailV2/Taint.lean:207` | `only_owner_clears: only ownerClearTaint or session expiry clears taint; agent has no clear route` | Transitioning `target` from tainted to untainted implies `step = ownerClear` or `step = expire`. |
| `MultiMailV2.taint_write_failure_blocks_read` | T1 | `lean/MultiMailV2/Taint.lean:226` | `taint_write_failure_blocks_read: fault-injected AgentDO.markTainted failure returns 503 with zero envelope data` | Failed `AgentDO.markTainted` persistence NEVER yields a delivered envelope (`lastOutcome ≠ some .delivered`, always `some .unavailable` / HTTP 503). |
| `MultiMailV2.delivered_implies_tainted` | T1 | `lean/MultiMailV2/Taint.lean:238` | `delivered_implies_tainted: every delivered envelope response leaves the session tainted` | Any transition producing `lastOutcome = some .delivered` leaves coarse DID status tainted (`isEffectiveTainted s' none`). |
| `MultiMailV2.taint_sticky_across_trace` | T1 | `lean/MultiMailV2/Taint.lean:257` | `taint_monotone: taint persists across subsequent reads and agent actions` | Over any finite trace containing neither `ownerClear` nor `expire`, taint on any target remains sticky across the entire trace. |

## Verified PR3b Claims Table (`SendGate.lean`)

| Theorem | Tier | Lean Source | Mirrored TS Test | Statement |
|---|---|---|---|---|
| `MultiMailV2.submitted_requires_clearance` | T1 | `lean/MultiMailV2/SendGate.lean:408` | `submitted_requires_clearance: tainted agent sending to allowlisted To + Cc succeeds with valid X-MM-Proof v4 verified by verifyMmProof` | Every trace reaching `Submitted` passed through `authorize = allow` with valid delegation, within rate limit, and `(untainted ∨ allowlisted ∨ approved(digest))`. |
| `MultiMailV2.tainted_nonallowlisted_needs_approval` | T1 | `lean/MultiMailV2/SendGate.lean:97` | `tainted_nonallowlisted_needs_approval: tainted non-allowlisted unapproved send is never allowed` | Headline anti-injection theorem: `tainted ∧ ¬allowlisted ∧ ¬approved → authorize ≠ allow`. |
| `MultiMailV2.admin_always_needs_approval` | T1 | `lean/MultiMailV2/SendGate.lean:126` | `admin_always_needs_approval: admin actions require exact-digest approval regardless of taint or allowlist` | Admin actions (`set_policy`, `bind_agent`, delegation accept) are allowed ONLY with a valid exact-digest approval. |
| `MultiMailV2.approval_binds_digest` | T1 | `lean/MultiMailV2/SendGate.lean:247` | `approval_binds_digest & approval_single_use & sign_only_after_clear: GET preview causes zero state change, digest mismatch stays pending/409, double POST confirm sends once and returns 409` | An approval for digest `d` never validates or consumes for a prepared message with digest `d' ≠ d`. |
| `MultiMailV2.approval_single_use` | T1 | `lean/MultiMailV2/SendGate.lean:262` | `approval_binds_digest & approval_single_use & sign_only_after_clear: GET preview causes zero state change, digest mismatch stays pending/409, double POST confirm sends once and returns 409` | After atomic consumption succeeds, the same approval never validates or consumes again. |
| `MultiMailV2.sign_only_after_clear` | T1 | `lean/MultiMailV2/SendGate.lean:355` | `approval_binds_digest & approval_single_use & sign_only_after_clear: GET preview causes zero state change, digest mismatch stays pending/409, double POST confirm sends once and returns 409` | `Signed` is directly reachable ONLY from `Cleared` or `Approved`. |
| `MultiMailV2.no_unauth_send` | T1 | `lean/MultiMailV2/SendGate.lean:489` | `no_unauth_send: rejects unauthenticated send (401), Bcc (400), pol.from mismatch (403), TTL 25h (403), aud mismatch (403), and rate limit exhaustion (429)` | Every trace reaching `Submitted` from `Received` passed through RFC 9421 `Authenticated` earlier in the trace. |

## Verified Unified Delegation & Approval Claims Table (`DelegationApproval.lean`)

| Theorem | Tier | Lean Source | Mirrored TS Test | Statement |
|---|---|---|---|---|
| `MultiMailV2.scope_attenuates_trans` | T1 | `lean/MultiMailV2/DelegationApproval.lean:215` | `scope_attenuates_trans: preorder transitivity holds across capability, approval, monetary, and rate bounds (fast-check)` | `scopeAttenuates a b ∧ scopeAttenuates b c → scopeAttenuates a c` across capability, `requires_approval`, monetary ceiling/currency, and hourly/daily rate limits. |
| `MultiMailV2.chain_scope_attenuation_monotone` | T1 | `lean/MultiMailV2/DelegationApproval.lean:391` | `chain_scope_attenuation_monotone: 3-hop chain enforces transitive scope attenuation and rejects any capability, approval, monetary, or rate widening` | Any valid multi-hop `layr0-delegation-v1` chain implies non-empty `scopesSubset leaf.scopes root.scopes`. |
| `MultiMailV2.chain_window_attenuation_monotone` | T1 | `lean/MultiMailV2/DelegationApproval.lean:424` | `chain_window_attenuation_monotone: 3-hop chain enforces transitive [not_before, expires_at] containment and rejects expiry or not_before widening` | Any valid multi-hop `layr0-delegation-v1` chain implies `root.notBefore ≤ leaf.notBefore ∧ leaf.expiresAt ≤ root.expiresAt`. |
| `MultiMailV2.chain_bounded_depth_and_acyclic` | T1 | `lean/MultiMailV2/DelegationApproval.lean:442` | `chain_bounded_depth_and_acyclic: accepts depth-1..4 chains and rejects depth-5 chains, prf cycles, and duplicate parent proofs` | Any valid delegation chain has `1 ≤ length ≤ 4` and strictly duplicate-free (acyclic) `prf` digests. |
| `MultiMailV2.prf_walk_rejects_cycle_and_overflow` | T1 | `lean/MultiMailV2/DelegationApproval.lean:620` | `prf_walk_rejects_cycle_and_overflow: prf cycle and depth-5 chain always fail closed without hanging` | Executable `walkPrfChain` over multi-root `trustedRoots` and `now ± skew` terminates within 4 steps, rejects cycles and depth > 4, and only accepts valid acyclic chains of length `≤ 4`. |
| `MultiMailV2.approval_digest_binding_sound` | T1 | `lean/MultiMailV2/DelegationApproval.lean:760` | `approval_digest_binding_sound: approval for action_digest_1 never authorizes action_digest_2 or tampered payload` | Over executable `verifyApprovalBool`, an approval accepted for `action_digest_1` is ALWAYS rejected for `action_digest_2 ≠ action_digest_1`. |
| `MultiMailV2.approval_agent_binding_sound` | T1 | `lean/MultiMailV2/DelegationApproval.lean:784` | `approval_agent_binding_sound: approval for agent_1 never authorizes agent_2 or mismatched leaf subject` | Over executable `verifyApprovalBool`, an approval accepted for `agent_1` binds `a.agentDid = leaf.subject` and is ALWAYS rejected for `agent_2 ≠ agent_1`. |
| `MultiMailV2.approval_root_owner_and_no_escalation` | T1 | `lean/MultiMailV2/DelegationApproval.lean:815` | `approval_root_owner_and_no_escalation: approval requires exact root owner DID and never escalates beyond root owner scopes or monetary bounds` | Over executable `verifyApprovalBool` with multi-root `trustedRoots`, every accepted approval binds `a.ownerDid = root.issuer ∈ trustedRoots` (rejecting any other trusted root `owner_2 ≠ root.issuer`), binds `a.actionKind ↔ reqCap`, enforces active delegation window, and NEVER escalates capability or monetary authority beyond `root.scopes`. |
| `MultiMailV2.approval_nonce_replay_rejected` | T1 | `lean/MultiMailV2/DelegationApproval.lean:864` | `approval_nonce_replay_rejected: replaying an already-consumed approval nonce fails closed with REPLAYED_NONCE` | After executable `consumeApprovalNonce` succeeds and transitions `usedNonces → usedNonces'`, both `verifyApprovalBool` and `consumeApprovalNonce` unconditionally reject any replay of the same approval. |
| `MultiMailV2.approval_expired_delegation_rejected` | T1 | `lean/MultiMailV2/DelegationApproval.lean:903` | `P1-2: verifyOwnerApproval rejects expired or not-yet-valid cached VerifiedDelegationChainV1 even when approval is unexpired` | Over executable `verifyApprovalBool`, any delegation whose validity window is inactive at `now ± skew` is unconditionally rejected even when the approval itself is unexpired. |
| `MultiMailV2.four_mldsa65_signatures_exceed_cf_header_budget` | T1 | `lean/MultiMailV2/DelegationApproval.lean:960` | `pre-send header budget: preflightAgentSendHeaders matches signServiceClaim byte-for-byte and rejects every 4-signature header set with 422` | Any custom header set whose separately base64url-encoded bundles hold at least four 3,309 B ML-DSA-65 signatures exceeds Cloudflare's 16,384 B budget (`4 * 4,412 = 17,648 B`), so 1-hop delegation + attached approval and every 2-hop chain can never be sent. |
| `MultiMailV2.preflight_failure_preserves_nonce_and_tokens` | T1 | `lean/MultiMailV2/DelegationApproval.lean:1011` | `pre-send header budget: 422 HEADER_BUDGET_EXCEEDED burns neither the owner approval nonce nor the rate token; retry with the same approval succeeds and a later replay returns 409` | In the executable owner-approved admission model (pre-send check → rate token → nonce → send), a failed pre-send check leaves used nonces, rate tokens, and send count unchanged. |
| `MultiMailV2.preflight_failure_retry_delivers` | T1 | `lean/MultiMailV2/DelegationApproval.lean:1019` | `pre-send transport check: 503 TRANSPORT_UNAVAILABLE burns neither the owner approval nonce nor the rate token; retry once transport is available succeeds` | After a failed pre-send check, retrying the same fresh approval nonce with a passing check and an available token delivers. |
| `MultiMailV2.owner_approved_send_at_most_once` | T1 | `lean/MultiMailV2/DelegationApproval.lean:1032` | `pre-send header budget: 422 HEADER_BUDGET_EXCEEDED burns neither the owner approval nonce nor the rate token; retry with the same approval succeeds and a later replay returns 409` | Once an approval nonce has delivered, no later admission with that nonce delivers again or changes the send count, whatever the pre-send check result. |

## Model Gaps & Operational Boundaries (T3)

1. **Cryptographic hardness (SHA-256 CR & FIPS 204 ML-DSA-65 EUF-CMA):** Lean proves exact
   witness-producing reductions (`IsCollision`, `IsForgery`) over arbitrary finite hash functions
   and signature verifiers without assuming global injectivity or vacuous `True` EUF axioms.
   Concrete runtime conformance is closed by the native `workerd` ML-DSA-65 canary
   (`test/proof/mldsa-canary.test.ts`) cross-checked against `@noble/post-quantum` and (once PR0
   merges) pinned Rust↔`workerd` differential vectors.
2. **Inbound parser & tier integration:** `Tier.lean` and `Replay.lean` formally model the
   PR2 trust-tier state machine, index-0-only `Authentication-Results` isolation, and per-mailbox
   atomic `proof_seen` anti-replay/redelivery state machine; full inbound RFC 5322/MIME parsing
   and `MailboxDO` SQLite + R2 integration are exercised in `workerd` integration & `fast-check`
   property/fuzz tests.
3. **Owner-approved transport-only classical exceptions (Q5):** `did:webvh` v1.0 single-use
   pre-rotated Ed25519 update keys, Cloudflare RSA-2048 outbound DKIM, third-party inbound DKIM/ARC
   verification, and DNSSEC alg 13 are explicitly scoped to transport/log compatibility only and
   never establish agent identity.
4. **`did:webvh` key revocation propagation window (`<= 300 s`):** `mmv2-core` caches verified
   `did:webvh` logs in a bounded LRU cache (`maxEntries = 256`, `ttlSecs = 300`, matching the
   RFC 9421 `±300 s` clock skew bound). A deactivated DID or rotated `authentication` key is
   guaranteed to take effect within `<= 300 s` per isolate without relying on external cache
   invalidation.
5. **Per-agent DO rate buckets (single-agent-per-mailbox MVP, P2-9):** Outbound token buckets
   live in per-agent `AgentDO` SQLite storage (`send:hour:<mailbox>`, `send:day:<mailbox>`).
   This assumes the MVP single-agent-per-mailbox topology; multi-agent shared-mailbox aggregate
   rate ceilings would require a mailbox-scoped coordinator DO in a follow-up.
6. **Daemon-issued agent self-delegation root trust (P2-10):** Per the `layr0 agent` daemon operation (
   `issue_email_delegation`), outbound delegation verification includes the authenticated agent's
   DID alongside the mailbox `owner_did` in `trustedRoots`, gated jointly by the owner-managed
   D1 `agent_bindings` table (`cmd_scope` authorizing `/email/send`) and `pol.from == mailbox`.
7. **`SendGate.lean` abstraction boundary (P2-13):** `SendGate.lean` models `PreparedDigest`
   abstractly (`Nat`) and proves the 96-row `authorize` policy invariants, single-use digest-bound
   approval semantics, and typestate transition ordering. Concrete JSON canonicalization of all
   caller-controlled fields (`mailbox`, `to`, `cc`, `subject`, `text`, `html`, `extraHeaders`),
   D1 conditional `UPDATE ... RETURNING` atomicity, `AgentDO` `reserved`/`submitted`/`queued_for_retry`
   in-flight idempotency, and `SEND_RETRY_QUEUE` `queue()` consumer delivery are verified in
   real-`workerd` integration tests (`test/core/send.*.test.ts`).
8. **Approval preview token minting & link-scanner boundary (P2-3):** `GET /v2/approvals/:id`
   verifies the action-bound `preview` token without mutating server state and mints fresh
   action-bound `confirm`/`reject` tokens for the rendered confirmation form; email link-scanner
   prefetches on `GET` cannot trigger confirmation because `preview` tokens are rejected on
   `POST .../confirm` and `POST .../reject`, and HTML previews enforce
   `Content-Security-Policy: default-src 'none'; form-action 'self'; frame-ancestors 'none'`
   plus `X-Frame-Options: DENY`.
9. **External forwarding boundary on `owner_email` guard (P2-3):** MultiMail v2 fails closed
   (`500`) if a mailbox's configured `owner_email` belongs to `V2_MAIL_DOMAIN` or appears in D1
   `mailboxes` / `agent_bindings`, preventing direct delivery of approval tokens to agent-readable
   mailboxes; it cannot detect an external address outside Cloudflare's control that externally
   forwards mail back into an agent-readable mailbox (operational owner responsibility).
10. **`DelegationApproval.lean` abstraction & cryptographic boundaries (T3):**
    `DelegationApproval.lean` proves all 14 structural, attenuation, cycle/depth termination,
    multi-root binding, window-freshness, single-use nonce, header-budget, and pre-send
    admission-ordering theorems over executable `walkPrfChain`, `verifyApprovalBool`,
    `consumeApprovalNonce`, and `admitOwnerApprovedSend` (T1). The admission model abstracts
    D1 and AgentDO atomicity; the real ordering in `handleSendMessage` is exercised by the
    mirrored `workerd` tests. The following
    concrete cryptographic and wire-layer properties sit at the T3 boundary outside the Lean
    kernel and are closed by `src/proof/delegation-v1.ts`, `src/proof/webvh.ts`,
    `test/vectors/delegation-approval-v1.json`, and real-`workerd` tests (`test/proof/delegation-v1.test.ts`):
    (i) computational EUF-CMA unforgeability of FIPS 204 ML-DSA-65 (`ctx = ""`) and strict
    `sig.alg = "ML-DSA-65"` / constant-time `sig.kid` enforcement;
    (ii) collision resistance of concrete SHA-256 over RFC 8785 JCS canonical bytes (Lean models
    `DigestV1` abstractly as `String` without an explicit `IsCollision` reduction);
    (iii) strict duplicate-key & `"__proto__"`-hardened JSON parsing and JCS serialization; and
    (iv) `did:webvh` log resolution, key rotation, and fail-closed deactivation (`createWebvhKeyResolver`).
