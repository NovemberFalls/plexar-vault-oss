CREATE TABLE accounts (id TEXT PRIMARY KEY, created INTEGER NOT NULL);
CREATE TABLE identities (
  id TEXT PRIMARY KEY, account_id TEXT NOT NULL, provider TEXT NOT NULL, subject TEXT NOT NULL,
  email TEXT, created INTEGER NOT NULL, UNIQUE (provider, subject));
CREATE INDEX identities_account ON identities (account_id);
CREATE TABLE devices (id TEXT PRIMARY KEY, account_id TEXT NOT NULL, name TEXT NOT NULL, created INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE INDEX devices_account ON devices (account_id);
-- Only SHA-256 hashes of tokens, login states, codes and tickets are stored.
CREATE TABLE tokens (hash TEXT PRIMARY KEY, account_id TEXT NOT NULL, device_id TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE INDEX tokens_device ON tokens (device_id);
CREATE TABLE logins (
  hash TEXT PRIMARY KEY, provider TEXT NOT NULL, verifier TEXT NOT NULL, nonce TEXT NOT NULL,
  challenge TEXT NOT NULL, port INTEGER NOT NULL, app_state TEXT NOT NULL, link_account TEXT, expires INTEGER NOT NULL);
-- link_* set: the identity is added to account_id only when the app redeems the code (SPEC 10.7).
CREATE TABLE codes (
  hash TEXT PRIMARY KEY, account_id TEXT NOT NULL, challenge TEXT NOT NULL, expires INTEGER NOT NULL,
  link_provider TEXT, link_subject TEXT, link_email TEXT);
CREATE TABLE tickets (hash TEXT PRIMARY KEY, account_id TEXT NOT NULL, expires INTEGER NOT NULL);
