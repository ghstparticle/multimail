-- MultiMail v2 Digest-Bound Single-Use Approvals Schema (PR3b, R-T5)
-- Stores pending owner approvals bound to canonical prepared_digest (SHA-256 Hex32).
-- Atomic single-use consumption uses a single conditional UPDATE ... RETURNING id.

ALTER TABLE mailboxes ADD COLUMN owner_email TEXT;

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  mailbox TEXT NOT NULL REFERENCES mailboxes(mailbox) ON DELETE CASCADE,
  agent_did TEXT NOT NULL,
  session_key TEXT NOT NULL,
  action_class TEXT NOT NULL CHECK (action_class IN ('send', 'admin', 'release_attachment')),
  prepared_digest TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  rejected_at INTEGER,
  actor TEXT,
  provider_message_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_approvals_mailbox ON approvals(mailbox);
CREATE INDEX IF NOT EXISTS idx_approvals_digest ON approvals(prepared_digest);
CREATE INDEX IF NOT EXISTS idx_approvals_expires_at ON approvals(expires_at);
