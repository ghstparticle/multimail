-- MultiMail v2 MailboxDO SQLite Schema (per mailbox; single-writer by DO construction)
-- Matches PR2 concurrency topology:
-- - `proof_seen`: atomic conflict-guarded INSERT ... ON CONFLICT(proof_id) DO NOTHING RETURNING proof_id
-- - `messages`: UNIQUE(raw_sha256) for idempotent redelivery + CAS state updates
-- - `audit`: hash-chained append-only audit log computed & inserted inside one transactionSync

CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  received_at INTEGER NOT NULL,
  tier TEXT NOT NULL,
  raw_sha256 BLOB NOT NULL,
  raw_key TEXT NOT NULL,
  envelope_json TEXT NOT NULL,
  state TEXT NOT NULL,
  notified_at INTEGER
);

CREATE TABLE IF NOT EXISTS proof_seen (
  proof_id BLOB PRIMARY KEY,
  raw_sha256 BLOB NOT NULL,
  message_id TEXT NOT NULL,
  first_seen INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS messages_raw ON messages(raw_sha256);

CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  kind TEXT NOT NULL,
  body TEXT NOT NULL,
  prev BLOB NOT NULL,
  hash BLOB NOT NULL
);
