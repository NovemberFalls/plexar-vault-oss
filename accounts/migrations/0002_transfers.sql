-- SPEC 10.8: one live copy request per device, 10 min. msg = the new computer's SPAKE2 message (the code is never sent).
-- done = the approving computer has sent the copy; hidden from lists, deleted only by its creator or by expiry.
CREATE TABLE transfers (
  id TEXT PRIMARY KEY, account_id TEXT NOT NULL, device_id TEXT NOT NULL UNIQUE, room TEXT NOT NULL, msg TEXT NOT NULL,
  done INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE INDEX transfers_account ON transfers (account_id);
-- counts requests for the limits (6 an hour per device, 20 per account)
CREATE TABLE transfer_log (account_id TEXT NOT NULL, device_id TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE INDEX transfer_log_account ON transfer_log (account_id, created);
