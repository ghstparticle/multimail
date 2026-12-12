-- MultiMail v2 Core Configuration Schema (D1 / SQLite)
-- Owner-managed control-plane state: no agent HTTP route may write to these tables.

CREATE TABLE IF NOT EXISTS mailboxes (
  mailbox TEXT PRIMARY KEY,
  owner_did TEXT NOT NULL,
  display_name TEXT,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_bindings (
  did TEXT NOT NULL,
  mailbox TEXT NOT NULL REFERENCES mailboxes(mailbox) ON DELETE CASCADE,
  cmd_scope TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  bound_by TEXT NOT NULL,
  PRIMARY KEY (did, mailbox)
);

CREATE INDEX IF NOT EXISTS idx_agent_bindings_mailbox ON agent_bindings(mailbox);
CREATE INDEX IF NOT EXISTS idx_agent_bindings_did ON agent_bindings(did);

CREATE TABLE IF NOT EXISTS trusted_services (
  service_did TEXT PRIMARY KEY,
  description TEXT,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at INTEGER NOT NULL,
  added_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recipient_allowlist (
  mailbox TEXT NOT NULL REFERENCES mailboxes(mailbox) ON DELETE CASCADE,
  pattern TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('address', 'domain')),
  created_at INTEGER NOT NULL,
  added_by TEXT NOT NULL,
  PRIMARY KEY (mailbox, pattern)
);

CREATE TABLE IF NOT EXISTS policies (
  mailbox TEXT PRIMARY KEY REFERENCES mailboxes(mailbox) ON DELETE CASCADE,
  max_sends_per_hour INTEGER NOT NULL DEFAULT 30 CHECK (max_sends_per_hour >= 0),
  max_sends_per_day INTEGER NOT NULL DEFAULT 100 CHECK (max_sends_per_day >= 0),
  taint_ttl_secs INTEGER NOT NULL DEFAULT 86400 CHECK (taint_ttl_secs > 0),
  approval_ttl_secs INTEGER NOT NULL DEFAULT 259200 CHECK (approval_ttl_secs > 0),
  updated_at INTEGER NOT NULL,
  updated_by TEXT NOT NULL
);
