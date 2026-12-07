-- PQC Workbench schema, version 1
PRAGMA foreign_keys = ON;

CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL COLLATE NOCASE,
  display_name TEXT,
  password_hash TEXT,
  role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
  auth_source TEXT NOT NULL DEFAULT 'local',
  disabled INTEGER NOT NULL DEFAULT 0,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  last_login_at TEXT
);

CREATE TABLE sessions (
  id_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE api_tokens (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  scope TEXT NOT NULL DEFAULT 'upload',
  created_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY,
  at TEXT NOT NULL,
  user_id INTEGER,
  username TEXT,
  action TEXT NOT NULL,
  object TEXT,
  detail TEXT,
  ip TEXT
);
CREATE INDEX audit_at ON audit_log(at);

CREATE TABLE target_lists (
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL COLLATE NOCASE,
  scanner TEXT NOT NULL CHECK (scanner IN ('ssh', 'tls', 'ike')),
  description TEXT,
  tags TEXT NOT NULL DEFAULT '[]',
  options TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE targets (
  id INTEGER PRIMARY KEY,
  list_id INTEGER NOT NULL REFERENCES target_lists(id) ON DELETE CASCADE,
  value TEXT NOT NULL,
  sni TEXT,
  protocol TEXT,
  tags TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX targets_list ON targets(list_id);

CREATE TABLE schedules (
  id INTEGER PRIMARY KEY,
  name TEXT,
  list_id INTEGER NOT NULL REFERENCES target_lists(id) ON DELETE CASCADE,
  cron TEXT NOT NULL,
  options TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1,
  next_run_at TEXT,
  last_run_id INTEGER,
  created_by INTEGER
);

CREATE TABLE runs (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('ssh', 'tls', 'ike', 'upload', 'collector')),
  list_id INTEGER REFERENCES target_lists(id) ON DELETE SET NULL,
  list_name TEXT,
  schedule_id INTEGER,
  triggered_by TEXT,
  state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'failed', 'cancelled')),
  queued_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  exit_code INTEGER,
  pid INTEGER,
  options TEXT NOT NULL DEFAULT '{}',
  summary TEXT,
  error TEXT,
  run_dir TEXT,
  tool_version TEXT
);
CREATE INDEX runs_state ON runs(state);

CREATE TABLE assets (
  id INTEGER PRIMARY KEY,
  category TEXT NOT NULL,
  key TEXT NOT NULL,
  display_name TEXT NOT NULL,
  tags TEXT NOT NULL DEFAULT '[]',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  current_status TEXT,
  current_observation_id INTEGER,
  UNIQUE (category, key)
);

CREATE TABLE observations (
  id INTEGER PRIMARY KEY,
  asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  run_id INTEGER REFERENCES runs(id) ON DELETE SET NULL,
  observed_at TEXT NOT NULL,
  status TEXT NOT NULL,
  summary TEXT,
  negotiated TEXT,
  software TEXT,
  issues_high INTEGER NOT NULL DEFAULT 0,
  issues_low INTEGER NOT NULL DEFAULT 0,
  pq_algorithms TEXT NOT NULL DEFAULT '[]',
  detail TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX obs_asset_time ON observations(asset_id, observed_at);
CREATE INDEX obs_run ON observations(run_id);
CREATE INDEX obs_time ON observations(observed_at);

CREATE TABLE collectors (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('ssh', 'tls')),
  listen TEXT NOT NULL,
  desired_state TEXT NOT NULL DEFAULT 'stopped' CHECK (desired_state IN ('running', 'stopped')),
  actual_state TEXT NOT NULL DEFAULT 'stopped',
  pid INTEGER,
  started_at TEXT,
  log_offset INTEGER NOT NULL DEFAULT 0,
  names_csv TEXT
);

CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE schema_version (version INTEGER NOT NULL);
INSERT INTO schema_version (version) VALUES (1);
