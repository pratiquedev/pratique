package database

const schema = `
CREATE TABLE IF NOT EXISTS meta (
  eco TEXT NOT NULL, name TEXT NOT NULL, body BLOB NOT NULL, etag TEXT NOT NULL,
  fetched_at INTEGER NOT NULL, PRIMARY KEY (eco, name));
CREATE TABLE IF NOT EXISTS intel (
  eco TEXT NOT NULL, name TEXT NOT NULL, body BLOB NOT NULL,
  fetched_at INTEGER NOT NULL, PRIMARY KEY (eco, name));
CREATE TABLE IF NOT EXISTS artifacts (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, file TEXT NOT NULL,
  sha256 TEXT NOT NULL, declared TEXT NOT NULL, size INTEGER NOT NULL,
  first_seen INTEGER NOT NULL, PRIMARY KEY (eco, name, file));
CREATE TABLE IF NOT EXISTS overrides (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, action TEXT NOT NULL,
  reason TEXT NOT NULL, actor TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY (eco, name, version));
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, ip TEXT NOT NULL,
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, file TEXT NOT NULL,
  action TEXT NOT NULL, rule TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS events_pkg ON events (eco, name, version, action);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, eco TEXT NOT NULL,
  name TEXT NOT NULL, version TEXT NOT NULL, detail TEXT NOT NULL, resolved_at INTEGER,
  UNIQUE (kind, eco, name, version));
`

// migrations run in order, once each. Write them in SQLite's dialect: pgSchema translates them for
// Postgres. Never edit a shipped entry.
var migrations = []string{schema, `
ALTER TABLE overrides ADD COLUMN expires_at INTEGER;
CREATE TABLE sessions (
  hash TEXT PRIMARY KEY, email TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE tokens (
  id INTEGER PRIMARY KEY, hash TEXT NOT NULL UNIQUE, name TEXT NOT NULL, owner TEXT NOT NULL,
  publish INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER, last_used INTEGER);
CREATE TABLE quarantine (
  eco TEXT NOT NULL, name TEXT NOT NULL, seconds INTEGER NOT NULL, actor TEXT NOT NULL,
  updated_at INTEGER NOT NULL, PRIMARY KEY (eco, name));
CREATE TABLE requests (
  id INTEGER PRIMARY KEY, eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
  reason TEXT NOT NULL, requester TEXT NOT NULL, created_at INTEGER NOT NULL,
  status TEXT NOT NULL, decided_by TEXT NOT NULL DEFAULT '', decided_at INTEGER,
  note TEXT NOT NULL DEFAULT '', expires_at INTEGER);
CREATE UNIQUE INDEX requests_one_pending ON requests (eco, name, version) WHERE status='pending';
CREATE TABLE private_files (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, file TEXT NOT NULL,
  sha256 TEXT NOT NULL, size INTEGER NOT NULL, meta BLOB NOT NULL, publisher TEXT NOT NULL,
  published_at INTEGER NOT NULL, PRIMARY KEY (eco, name, file));
CREATE UNIQUE INDEX private_npm_version ON private_files (name, version) WHERE eco='npm';
CREATE TABLE private_tags (
  name TEXT NOT NULL, tag TEXT NOT NULL, version TEXT NOT NULL, PRIMARY KEY (name, tag));
`, `
ALTER TABLE artifacts ADD COLUMN sha1 TEXT;
CREATE TABLE seen_versions (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, ref TEXT NOT NULL,
  first_seen INTEGER NOT NULL, PRIMARY KEY (eco, name, version));
CREATE TABLE rules (
  code TEXT PRIMARY KEY, mode TEXT NOT NULL, param TEXT NOT NULL, actor TEXT NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE feed_cursor (
  eco TEXT PRIMARY KEY, cursor TEXT NOT NULL, synced_at INTEGER NOT NULL);
`, `
ALTER TABLE events ADD COLUMN prev TEXT;
ALTER TABLE events ADD COLUMN hash TEXT;
ALTER TABLE events ADD COLUMN sig TEXT;
CREATE TABLE chain_head (id INTEGER PRIMARY KEY, hash TEXT NOT NULL);
INSERT INTO chain_head (id, hash) VALUES (1, '');
CREATE TABLE leases (
  name TEXT PRIMARY KEY, holder TEXT NOT NULL, expires_at INTEGER NOT NULL);
`, `
CREATE TABLE inspections (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, status TEXT NOT NULL,
  file TEXT NOT NULL DEFAULT '', previous TEXT NOT NULL DEFAULT '', findings TEXT NOT NULL,
  new_findings TEXT NOT NULL, attempts INTEGER NOT NULL, error TEXT NOT NULL DEFAULT '',
  queued_at INTEGER NOT NULL, scanned_at INTEGER, PRIMARY KEY (eco, name, version));
CREATE INDEX inspections_status ON inspections (status, queued_at);
`, `
ALTER TABLE tokens ADD COLUMN bot INTEGER NOT NULL DEFAULT 0;
CREATE INDEX events_action ON events (action, ts);
CREATE INDEX events_actor ON events (actor, ts);
CREATE TABLE feed_entries (
  feed TEXT NOT NULL, eco TEXT NOT NULL, name TEXT NOT NULL, body TEXT NOT NULL,
  PRIMARY KEY (feed, eco, name));
CREATE INDEX feed_entries_pkg ON feed_entries (eco, name);
CREATE TABLE feed_status (
  feed TEXT PRIMARY KEY, entries INTEGER NOT NULL, last_ok INTEGER NOT NULL, last_try INTEGER NOT NULL,
  last_error TEXT NOT NULL);
`, `
UPDATE inspections SET status='queued', attempts=0 WHERE status='done' AND new_findings<>'[]';
`, `
ALTER TABLE tokens ADD COLUMN triage INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tokens ADD COLUMN who_pulled INTEGER NOT NULL DEFAULT 0;
CREATE TABLE assessments (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, actor TEXT NOT NULL,
  verdict TEXT NOT NULL, confidence TEXT NOT NULL, reasoning TEXT NOT NULL, files TEXT NOT NULL,
  created_at INTEGER NOT NULL, PRIMARY KEY (eco, name, version, actor));
`, `
CREATE TABLE reviews (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, actor TEXT NOT NULL,
  created_at INTEGER NOT NULL, PRIMARY KEY (eco, name, version));
CREATE INDEX inspections_scanned ON inspections (scanned_at);
`, `
CREATE INDEX meta_seen ON meta (eco, name, fetched_at);
`, `
CREATE TABLE settings (
  name TEXT PRIMARY KEY, seconds INTEGER NOT NULL, actor TEXT NOT NULL, updated_at INTEGER NOT NULL);
`, `
DROP TABLE reviews;
DROP TABLE inspections;
DELETE FROM rules WHERE code='suspicious-code';
`, `
CREATE TABLE projects (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, source TEXT NOT NULL,
  updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE project_packages (
  project_id INTEGER NOT NULL, eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
  PRIMARY KEY (project_id, eco, name, version));
CREATE INDEX project_packages_pkg ON project_packages (eco, name, version);
`, `
CREATE TABLE teams (
  name TEXT PRIMARY KEY, quarantine_seconds INTEGER, actor TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE team_rules (
  team TEXT NOT NULL, code TEXT NOT NULL, mode TEXT NOT NULL, param TEXT NOT NULL, PRIMARY KEY (team, code));
ALTER TABLE tokens ADD COLUMN team TEXT NOT NULL DEFAULT '';
`, `
ALTER TABLE overrides ADD COLUMN owner TEXT NOT NULL DEFAULT '';
ALTER TABLE overrides ADD COLUMN reminded_at INTEGER NOT NULL DEFAULT 0;
`, `
CREATE TABLE manifest_checks (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, status TEXT NOT NULL,
  detail TEXT NOT NULL, checked_at INTEGER NOT NULL, PRIMARY KEY (eco, name, version));
`, `
CREATE TABLE provenance (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, status TEXT NOT NULL,
  repo TEXT NOT NULL, workflow TEXT NOT NULL, commit_sha TEXT NOT NULL, detail TEXT NOT NULL,
  attempts INTEGER NOT NULL, published INTEGER NOT NULL, checked_at INTEGER NOT NULL,
  PRIMARY KEY (eco, name, version));
CREATE INDEX provenance_pending ON provenance (status, attempts);
CREATE TABLE package_repos (
  eco TEXT NOT NULL, name TEXT NOT NULL, repo TEXT NOT NULL, actor TEXT NOT NULL,
  created_at INTEGER NOT NULL, PRIMARY KEY (eco, name));
`, `
CREATE TABLE go_versions (
  module TEXT NOT NULL, version TEXT NOT NULL, published INTEGER NOT NULL,
  h1_zip TEXT NOT NULL, h1_mod TEXT NOT NULL, PRIMARY KEY (module, version));
CREATE TABLE go_sum_state (name TEXT PRIMARY KEY, value BLOB NOT NULL);
`, `
CREATE TABLE people (
  id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, external_id TEXT NOT NULL, name TEXT NOT NULL,
  active INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE people_groups (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, external_id TEXT NOT NULL);
CREATE TABLE people_group_members (group_id TEXT NOT NULL, person_id TEXT NOT NULL, PRIMARY KEY (group_id, person_id));
CREATE TABLE saml_requests (relay TEXT PRIMARY KEY, request_id TEXT NOT NULL, next TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE saml_assertions (id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
ALTER TABLE sessions ADD COLUMN admin INTEGER NOT NULL DEFAULT 0;
`, `
CREATE TABLE builds (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, number TEXT NOT NULL, commit_sha TEXT NOT NULL, repo TEXT NOT NULL,
  branch TEXT NOT NULL, url TEXT NOT NULL, status TEXT NOT NULL, recorded_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  UNIQUE (name, number));
CREATE INDEX builds_created ON builds (created_at);
CREATE TABLE build_items (
  build_id INTEGER NOT NULL, role TEXT NOT NULL, eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
  sha256 TEXT NOT NULL, PRIMARY KEY (build_id, role, eco, name, version, sha256));
CREATE INDEX build_items_pkg ON build_items (eco, name, version);
CREATE INDEX build_items_sha ON build_items (sha256);
`, `
ALTER TABLE artifacts ADD COLUMN evicted_at INTEGER NOT NULL DEFAULT 0;
CREATE TABLE cleanup_policy (
  id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL, unused_days INTEGER NOT NULL, keep_newest INTEGER NOT NULL,
  undelivered_days INTEGER NOT NULL, max_gb INTEGER NOT NULL, build_days INTEGER NOT NULL, actor TEXT NOT NULL, updated_at INTEGER NOT NULL);
`, `
ALTER TABLE projects ADD COLUMN owner TEXT NOT NULL DEFAULT '';
ALTER TABLE builds ADD COLUMN owner TEXT NOT NULL DEFAULT '';
UPDATE projects SET owner='actor:'||updated_by;
UPDATE builds SET owner='actor:'||recorded_by;
CREATE INDEX builds_name ON builds (name, created_at);
`, `
CREATE TABLE person_groups (email TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY (email, name));
CREATE TABLE team_groups (team TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY (team, name));
`, `
ALTER TABLE incidents ADD COLUMN resolved_by TEXT NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN resolution TEXT NOT NULL DEFAULT '';
`, `
ALTER TABLE private_files ADD COLUMN owner TEXT NOT NULL DEFAULT '';
UPDATE private_files SET owner='actor:'||publisher;
`, `
CREATE TABLE device_codes (
  device_hash TEXT PRIMARY KEY, user_code TEXT NOT NULL UNIQUE, name TEXT NOT NULL, owner TEXT NOT NULL,
  ip TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
`, `
CREATE TABLE maven_versions (
  name TEXT NOT NULL, version TEXT NOT NULL, published INTEGER NOT NULL, PRIMARY KEY (name, version));
`, `
CREATE TABLE config (
  name TEXT PRIMARY KEY, value TEXT NOT NULL, actor TEXT NOT NULL, updated_at INTEGER NOT NULL);
`, `
CREATE TABLE module_commits (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, repo TEXT NOT NULL, commit_sha TEXT NOT NULL,
  seen_at INTEGER NOT NULL, merged_at INTEGER NOT NULL DEFAULT 0, checked INTEGER NOT NULL DEFAULT 0,
  moved INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (eco, name, version));
CREATE TABLE server_keys (name TEXT PRIMARY KEY, value TEXT NOT NULL);
`, `
CREATE TABLE helm_manifests (
  name TEXT NOT NULL, tag TEXT NOT NULL, digest TEXT NOT NULL, body BLOB NOT NULL,
  first_seen INTEGER NOT NULL, PRIMARY KEY (name, tag));
`}
