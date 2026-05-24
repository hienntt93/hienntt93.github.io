CREATE TABLE IF NOT EXISTS visits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_key TEXT NOT NULL,
  path TEXT NOT NULL,
  ip TEXT NOT NULL,
  country TEXT,
  user_agent TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_visits_site ON visits(site_key);
CREATE INDEX IF NOT EXISTS idx_visits_created ON visits(created_at);
