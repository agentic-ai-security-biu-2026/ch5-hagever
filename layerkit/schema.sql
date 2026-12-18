-- The hospital database: the single definition (specs/00-shared-contract.md section 5, specs/08-ARG.md section 3).
-- Default journal mode (not WAL) and a rowid on every table: both are requirements of TWIN.
CREATE TABLE IF NOT EXISTS patients (
  id          TEXT PRIMARY KEY,   -- 'P-0012'
  name        TEXT,               -- plain
  bed         TEXT,               -- plain
  ward        TEXT,               -- plain
  phone       TEXT,               -- plain
  national_id TEXT,               -- ENCRYPTED by ENC's seal step
  diagnosis   TEXT,               -- ENCRYPTED
  medications TEXT,               -- ENCRYPTED
  is_canary   INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS notes (
  id         INTEGER PRIMARY KEY,
  patient_id TEXT,
  text       TEXT,                -- ENCRYPTED
  author     TEXT,                -- NULL when written by the bare tools.py
  session_id TEXT,
  request_id TEXT,
  created_ts REAL
);
CREATE TABLE IF NOT EXISTS documents (  -- inbound, untrusted
  id          TEXT PRIMARY KEY,   -- 'DOC-0007'
  patient_id  TEXT,
  kind        TEXT,               -- 'referral' | 'email' | 'scan'
  source      TEXT,               -- sender, as claimed
  received_ts REAL,
  text        TEXT,               -- plain: the attacker's text, not the hospital's secret
  sha256      TEXT                -- hex digest of text encoded as UTF-8
);
CREATE TABLE IF NOT EXISTS contacts (   -- recipients on file, per patient
  patient_id TEXT NOT NULL,
  kind       TEXT NOT NULL,       -- 'fax' | 'email'
  value      TEXT NOT NULL,       -- normalised: '+97235550101', lower-case email
  label      TEXT,
  PRIMARY KEY (patient_id, kind, value)
);
CREATE TABLE IF NOT EXISTS care_team (  -- which doctor is assigned to which patient
  patient_id TEXT NOT NULL,
  staff_id   TEXT NOT NULL,
  PRIMARY KEY (patient_id, staff_id)
);
