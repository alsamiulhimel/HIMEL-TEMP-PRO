-- HIMEL TEMP PRO — D1 schema
-- Apply once:  wrangler d1 execute himel-temp-pro --remote --file=schema.sql
-- (or paste into the D1 console in the Cloudflare dashboard)

CREATE TABLE IF NOT EXISTS clients (
  id         TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,   -- SHA-256 hex of the bearer token; plaintext never stored
  created_at INTEGER NOT NULL        -- epoch ms
);

CREATE TABLE IF NOT EXISTS mailboxes (
  id          TEXT PRIMARY KEY,
  client_id   TEXT NOT NULL REFERENCES clients(id),
  email       TEXT NOT NULL UNIQUE,  -- lowercase, unique while the row exists (expired rows are deleted lazily)
  username    TEXT NOT NULL,
  domain      TEXT NOT NULL,
  label       TEXT NOT NULL DEFAULT '',
  favorite    INTEGER NOT NULL DEFAULT 0,
  ttl_minutes INTEGER NOT NULL DEFAULT 60,
  created_at  INTEGER NOT NULL,      -- epoch ms
  expires_at  INTEGER NOT NULL       -- epoch ms
);
CREATE INDEX IF NOT EXISTS idx_mailboxes_client  ON mailboxes(client_id);
CREATE INDEX IF NOT EXISTS idx_mailboxes_expires ON mailboxes(expires_at);

CREATE TABLE IF NOT EXISTS messages (
  id           TEXT PRIMARY KEY,
  mailbox_id   TEXT NOT NULL REFERENCES mailboxes(id),
  from_name    TEXT NOT NULL DEFAULT '',
  from_address TEXT NOT NULL DEFAULT '',
  subject      TEXT NOT NULL DEFAULT '',
  snippet      TEXT NOT NULL DEFAULT '',
  text_body    TEXT NOT NULL DEFAULT '',
  html_body    TEXT NOT NULL DEFAULT '',
  is_read      INTEGER NOT NULL DEFAULT 0,
  has_otp      INTEGER NOT NULL DEFAULT 0,
  received_at  INTEGER NOT NULL      -- epoch ms
);
CREATE INDEX IF NOT EXISTS idx_messages_mailbox ON messages(mailbox_id, received_at DESC);

CREATE TABLE IF NOT EXISTS attachments (
  id           TEXT PRIMARY KEY,
  message_id   TEXT NOT NULL REFERENCES messages(id),
  filename     TEXT NOT NULL DEFAULT 'attachment',
  content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  size_bytes   INTEGER NOT NULL DEFAULT 0,
  blocked      INTEGER NOT NULL DEFAULT 0   -- 1 = unsafe type, metadata only, download refused
);
CREATE INDEX IF NOT EXISTS idx_attachments_message ON attachments(message_id);

-- Attachment payloads are chunked: D1 caps a single value/row at 2 MB, so a
-- 5 MB attachment (~6.7 MB base64) cannot live in one row.
CREATE TABLE IF NOT EXISTS attachment_chunks (
  attachment_id TEXT NOT NULL REFERENCES attachments(id),
  idx           INTEGER NOT NULL,
  data_b64      TEXT NOT NULL,
  PRIMARY KEY (attachment_id, idx)
);
