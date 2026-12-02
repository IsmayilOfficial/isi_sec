use rusqlite::{params, Connection, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: String,
    pub vault_file: String,
    pub sha256: String,
    pub threat_name: String,
    pub detection_layer: String,
    pub size_bytes: i64,
    pub quarantined_at: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledScanRecord {
    pub id: String,
    pub enabled: bool,
    pub frequency: String,
    pub time_hhmm: String,
    pub weekdays_json: String,
    pub scan_mode: String,
    pub custom_path: String,
    pub defer_during_dnd: bool,
    pub only_on_ac_power: bool,
    pub cpu_cap_percent: i32,
    pub last_run_at: Option<String>,
}

pub struct SecurityDatabase {
    conn: Connection,
}

impl SecurityDatabase {
    pub fn open(db_path: &Path) -> Result<Self> {
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS scan_history (
                id TEXT PRIMARY KEY,
                scan_type TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                files_scanned INTEGER NOT NULL,
                threats_found INTEGER NOT NULL,
                status TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS quarantine_items (
                id TEXT PRIMARY KEY,
                original_path TEXT NOT NULL,
                vault_file TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                threat_name TEXT NOT NULL,
                detection_layer TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                quarantined_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'isolated'
            );

            CREATE TABLE IF NOT EXISTS action_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                category TEXT NOT NULL,
                actor TEXT NOT NULL,
                message TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS exclusions (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL, -- path | hash | extension
                value TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS protected_folders (
                id TEXT PRIMARY KEY,
                folder_path TEXT NOT NULL UNIQUE,
                enabled INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS trusted_apps (
                id TEXT PRIMARY KEY,
                exe_path TEXT NOT NULL UNIQUE,
                sha256 TEXT NOT NULL,
                added_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scan_schedules (
                id TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL,
                frequency TEXT NOT NULL,
                time_hhmm TEXT NOT NULL,
                weekdays_json TEXT NOT NULL,
                scan_mode TEXT NOT NULL,
                custom_path TEXT NOT NULL,
                defer_during_dnd INTEGER NOT NULL,
                only_on_ac_power INTEGER NOT NULL,
                cpu_cap_percent INTEGER NOT NULL,
                last_run_at TEXT
            );
            ",
        )?;
        Ok(Self { conn })
    }

    pub fn save_schedule(&self, schedule: &ScheduledScanRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO scan_schedules
            (id, enabled, frequency, time_hhmm, weekdays_json, scan_mode, custom_path, defer_during_dnd, only_on_ac_power, cpu_cap_percent, last_run_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(id) DO UPDATE SET
              enabled = excluded.enabled,
              frequency = excluded.frequency,
              time_hhmm = excluded.time_hhmm,
              weekdays_json = excluded.weekdays_json,
              scan_mode = excluded.scan_mode,
              custom_path = excluded.custom_path,
              defer_during_dnd = excluded.defer_during_dnd,
              only_on_ac_power = excluded.only_on_ac_power,
              cpu_cap_percent = excluded.cpu_cap_percent,
              last_run_at = excluded.last_run_at",
            params![
                schedule.id,
                schedule.enabled as i32,
                schedule.frequency,
                schedule.time_hhmm,
                schedule.weekdays_json,
                schedule.scan_mode,
                schedule.custom_path,
                schedule.defer_during_dnd as i32,
                schedule.only_on_ac_power as i32,
                schedule.cpu_cap_percent,
                schedule.last_run_at,
            ],
        )?;
        Ok(())
    }

    pub fn load_schedule(&self, id: &str) -> Result<Option<ScheduledScanRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, enabled, frequency, time_hhmm, weekdays_json, scan_mode, custom_path, defer_during_dnd, only_on_ac_power, cpu_cap_percent, last_run_at
             FROM scan_schedules WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(ScheduledScanRecord {
                id: row.get(0)?,
                enabled: row.get::<_, i32>(1)? != 0,
                frequency: row.get(2)?,
                time_hhmm: row.get(3)?,
                weekdays_json: row.get(4)?,
                scan_mode: row.get(5)?,
                custom_path: row.get(6)?,
                defer_during_dnd: row.get::<_, i32>(7)? != 0,
                only_on_ac_power: row.get::<_, i32>(8)? != 0,
                cpu_cap_percent: row.get(9)?,
                last_run_at: row.get(10)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn insert_quarantine(&self, item: &QuarantineRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO quarantine_items
            (id, original_path, vault_file, sha256, threat_name, detection_layer, size_bytes, quarantined_at, status)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                item.id,
                item.original_path,
                item.vault_file,
                item.sha256,
                item.threat_name,
                item.detection_layer,
                item.size_bytes,
                item.quarantined_at,
                item.status,
            ],
        )?;
        Ok(())
    }

    pub fn log_action(&self, timestamp: &str, category: &str, actor: &str, message: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO action_logs (timestamp, category, actor, message) VALUES (?1, ?2, ?3, ?4)",
            params![timestamp, category, actor, message],
        )?;
        Ok(())
    }
}
