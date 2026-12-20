import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export function initDatabase(dbPath) {
  const dir = path.dirname(dbPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA synchronous = NORMAL;');
  db.exec('PRAGMA temp_store = MEMORY;');
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS devices (
      device_id TEXT PRIMARY KEY,
      hostname TEXT NOT NULL,
      username TEXT DEFAULT '',
      ip_address TEXT DEFAULT '',
      mac_address TEXT DEFAULT '',
      os_version TEXT DEFAULT '',
      agent_version TEXT DEFAULT '',
      department TEXT DEFAULT '',
      first_seen TEXT NOT NULL,
      last_seen TEXT NOT NULL,
      risk_score INTEGER DEFAULT 0,
      risk_level TEXT DEFAULT 'low'
    );

    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      event_id TEXT UNIQUE,
      device_id TEXT NOT NULL,
      hostname TEXT NOT NULL,
      username TEXT DEFAULT '',
      event_type TEXT NOT NULL,
      category TEXT NOT NULL,
      event_time TEXT NOT NULL,
      received_at TEXT NOT NULL,
      target TEXT DEFAULT '',
      action TEXT DEFAULT '',
      details_json TEXT DEFAULT '{}',
      risk_flag INTEGER DEFAULT 0
    );

    CREATE INDEX IF NOT EXISTS idx_events_device_time ON events(device_id, event_time DESC);
    CREATE INDEX IF NOT EXISTS idx_events_category_time ON events(category, event_time DESC);
    CREATE INDEX IF NOT EXISTS idx_events_type_time ON events(event_type, event_time DESC);
    CREATE INDEX IF NOT EXISTS idx_events_time ON events(event_time DESC);

    CREATE TABLE IF NOT EXISTS alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      device_id TEXT NOT NULL,
      hostname TEXT NOT NULL,
      username TEXT DEFAULT '',
      rule_name TEXT NOT NULL,
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      event_time TEXT NOT NULL,
      created_at TEXT NOT NULL,
      status TEXT DEFAULT 'open'
    );

    CREATE INDEX IF NOT EXISTS idx_alerts_status_time ON alerts(status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_alerts_device ON alerts(device_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS ai_reports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      device_id TEXT NOT NULL,
      hostname TEXT NOT NULL,
      time_range_hours INTEGER NOT NULL,
      risk_score INTEGER NOT NULL,
      risk_level TEXT NOT NULL,
      analyzer_mode TEXT NOT NULL,
      summary TEXT NOT NULL,
      findings_json TEXT NOT NULL,
      stats_json TEXT NOT NULL,
      recommendations_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_ai_reports_device_time ON ai_reports(device_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);

  return db;
}

export function getSetting(db, key, fallback = null) {
  const row = db.prepare('SELECT value_json FROM settings WHERE key = ?').get(key);
  if (!row) return fallback;
  try {
    return JSON.parse(row.value_json);
  } catch {
    return fallback;
  }
}

export function setSetting(db, key, value) {
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO settings (key, value_json, updated_at)
    VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
  `).run(key, JSON.stringify(value), now);
}

export function cleanupOldEvents(db, retentionDays) {
  const days = Math.max(7, Number(retentionDays) || 90);
  const cutoff = new Date(Date.now() - days * 86400 * 1000).toISOString();
  const res = db.prepare('DELETE FROM events WHERE event_time < ?').run(cutoff);
  return res.changes || 0;
}
