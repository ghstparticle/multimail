-- MultiMail v2 Single-Use Cryptographic Owner Approval Nonces (`layr0-approval-v1`)
-- Records `(owner_did, nonce)` atomically ONLY AFTER full ML-DSA-65 delegation chain
-- and approval signature verification succeeds so forged junk can never poison valid nonces.
-- Atomic consumption executes:
--   INSERT INTO owner_approval_nonces(...) VALUES (...)
--   ON CONFLICT(owner_did, nonce) DO NOTHING RETURNING nonce

CREATE TABLE IF NOT EXISTS owner_approval_nonces (
  owner_did TEXT NOT NULL,
  nonce TEXT NOT NULL,
  approval_id TEXT NOT NULL,
  agent_did TEXT NOT NULL,
  mailbox TEXT NOT NULL,
  action_digest TEXT NOT NULL,
  consumed_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (owner_did, nonce)
);

CREATE INDEX IF NOT EXISTS idx_owner_approval_nonces_expires_at
  ON owner_approval_nonces(expires_at);
