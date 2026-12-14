#!/usr/bin/env bash
set -euo pipefail

# Layer 2/6 CI gate: ban Postmark, API keys, Bearer tokens, legacy @multimail/*,
# @noble/post-quantum inside production src/, inline eslint-disable comments, and
# `is VerifiedProof` type-predicate forgery attempts, and ===/!== comparisons on
# secrets, tokens, MACs, signatures, kids, nonces, or digests (must use
# constantTimeEqual / constantTimeStringEqual from src/proof/bytes.ts).

FAIL=0

if grep -RInE 'postmark|api[_-]?key|Bearer |@multimail/' src/ test/ package.json; then
  echo "ERROR: Forbidden legacy Postmark / API-key / Bearer / @multimail reference found!" >&2
  FAIL=1
fi

if grep -RInE '@noble/post-quantum' src/; then
  echo "ERROR: @noble/post-quantum is forbidden in src/ (test-only oracle; native workerd WebCrypto ML-DSA-65 only)!" >&2
  FAIL=1
fi

if grep -RInE --exclude=check-forbidden.sh 'eslint-disable' src/ test/ scripts/; then
  echo "ERROR: Inline eslint-disable comments are forbidden!" >&2
  FAIL=1
fi

if grep -RInE '\bis[[:space:]]+VerifiedProof\b' src/ test/; then
  echo "ERROR: 'is VerifiedProof' type predicates are forbidden (VerifiedProof may only be sealed by verifyMmProof)!" >&2
  FAIL=1
fi

if ! bun scripts/check-ct-compare.ts; then
  FAIL=1
fi

if [ "$FAIL" -ne 0 ]; then
  exit 1
fi

echo "FORBIDDEN PATTERN CHECK PASSED: zero Postmark, API-key, Bearer, @multimail/*, noble-in-src, eslint-disable, 'is VerifiedProof', or non-constant-time secret/digest comparison matches."
