# Contributing to MultiMail v2

Contributions are welcome. Keep changes focused, preserve the isolate and cryptographic boundaries below, and run every local gate before opening a pull request.

## Prerequisites

- [Bun](https://bun.sh) `1.4.4` (`bun install --frozen-lockfile`)
- [elan](https://github.com/leanprover/elan) for changes touching `lean/` or security-critical invariants (toolchain pinned in [`lean/lean-toolchain`](lean/lean-toolchain))

## Required verification gates

Every pull request must pass all TypeScript, vector, boundary, real-`workerd`, and Lean gates with exit code `0`:

```bash
bun run typecheck           # strict tsc --noEmit
bun run lint                # eslint src test scripts
bun run boundaries          # depcruise isolate and module boundary check
bun run check:forbidden     # bans forbidden patterns, noble-in-src, eslint-disable
bun run check:vectors       # layr0-core golden-vector SHA-256 lock
bun run test:canary         # native workerd ML-DSA-65 WebCrypto canary
bun run test                # full workerd + script CLI test suite
bun run check:claims        # Lean CLAIMS.md <-> source lines and Vitest tests

# Required for any change touching lean/, src/proof/, src/ingress/, src/policy/, or src/core/
(cd lean && lake build && lake env lean KernelAudit.lean)
(cd lean && lake env lean PrintSendGateTable.lean | diff -u generated/send-gate-table.json -)
```

`bun run check:all` runs `typecheck`, `lint`, `boundaries`, `check:forbidden`, `check:vectors`, `test`, and `check:claims` in sequence.

## Invariants to preserve

- **Worker isolation:** `mmv2-ingress` must have zero Worker secrets, zero signing keys, zero `send_email` bindings, and zero HTTP routes. `mmv2-core` must never import `src/mime/**` or `src/ingress/**`.
- **Native PQ crypto only in `src/`:** Do not import `@noble/post-quantum` or third-party crypto packages inside `src/`. Keep `@noble/post-quantum` strictly in test oracles and offline scripts.
- **Type safety and sealing:** Do not introduce `any`, non-null assertions (`!`), `as` casts outside `src/shared/brand.ts` and `src/shared/sealer.ts`, or inline `eslint-disable` directives.
- **Formal claims sync:** Any change to a formally modeled invariant must update the corresponding proof in `lean/MultiMailV2/`, [`lean/CLAIMS.md`](lean/CLAIMS.md), and the mirrored Vitest test so `bun run check:claims` and `KernelAudit.lean` stay green.
- **No secrets or real IDs:** Never commit Cloudflare API tokens, account or zone IDs, real D1 `database_id` UUIDs, `SERVICE_MLDSA_SEED`, `APPROVAL_HMAC_SECRET`, or `did:webvh` update keys.

## Security issues

Do not open a public issue or pull request for a security vulnerability. Report it privately following [SECURITY.md](SECURITY.md).

## License

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project, as defined in the Apache-2.0 license, is dual-licensed under `MIT OR Apache-2.0` (see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE)), without any additional terms or conditions.
