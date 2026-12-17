import sqlite3, os
DB_PATH = os.environ.get("THREATVIEW_DB", "threatview.db")
SCHEMA = """
CREATE TABLE IF NOT EXISTS indicator(id INTEGER PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL, UNIQUE(type,value));
CREATE TABLE IF NOT EXISTS observation(
 id INTEGER PRIMARY KEY, source TEXT NOT NULL, source_record_id TEXT NOT NULL,
 indicator_id INTEGER NOT NULL REFERENCES indicator(id), seen_at TEXT NOT NULL,
 ingested_at TEXT NOT NULL, confidence INTEGER, industry TEXT, category TEXT, country TEXT,
 UNIQUE(source, source_record_id));
CREATE INDEX IF NOT EXISTS ix_obs_seen ON observation(seen_at);
CREATE INDEX IF NOT EXISTS ix_obs_ind ON observation(indicator_id);
CREATE TABLE IF NOT EXISTS user(id TEXT PRIMARY KEY, industry TEXT, tier TEXT NOT NULL, email TEXT, domain TEXT, api_key TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS alert(id INTEGER PRIMARY KEY, user_id TEXT, observation_id INTEGER, created_at TEXT, reason TEXT, UNIQUE(user_id, observation_id));
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS watch(user_id TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL, added_at TEXT, last_check TEXT, UNIQUE(user_id,type,value));
"""
def connect(path=None):
    c = sqlite3.connect(path or DB_PATH, check_same_thread=False, timeout=15)
    c.row_factory = sqlite3.Row
    try: c.execute("PRAGMA journal_mode=WAL")
    except Exception: pass
    c.executescript(SCHEMA)
    return c
def set_meta(conn, k, v):
    conn.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v)); conn.commit()
def get_meta(conn, k, default=None):
    r = conn.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return r[0] if r else default
