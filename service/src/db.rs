use rusqlite::{params, Connection, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SchemaMigrationRecord {
    pub version: i64,
    pub name: String,
    pub applied_at: String,
}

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExclusionRecord {
    pub id: String,
    pub kind: String,
    pub value: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRuleRecord {
    pub id: String,
    pub name: String,
    pub direction: String,
    pub protocol: String,
    pub remote_host: String,
    pub port: u16,
    pub action: String,
    pub enabled: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedCertificateRecord {
    pub thumbprint_sha256: String,
    pub subject_cn: String,
    pub enabled: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanHistoryRecord {
    pub id: String,
    pub scan_type: String,
    pub started_at: String,
    pub finished_at: String,
    pub files_scanned: i64,
    pub threats_found: i64,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct TamperRecord {
    pub install_salt: Vec<u8>,
    pub pin_hash: Option<Vec<u8>>,
    pub enabled: bool,
    pub failed_attempts: u32,
    pub locked_until_unix: i64,
    pub last_failed_at_unix: i64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEventRecord {
    pub id: String,
    pub timestamp: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub target: String,
    pub process_name: String,
    pub outcome: String,
    pub target_section: String,
    pub created_unix: i64,
}

const MIGRATIONS: &[(i64, &str, &str)] = &[
    (
        1,
        "initial_core_schema",
        "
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
            kind TEXT NOT NULL,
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
    ),
    (
        2,
        "firewall_and_trusted_certificates",
        "
        CREATE TABLE IF NOT EXISTS firewall_rules (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            direction TEXT NOT NULL,
            protocol TEXT NOT NULL,
            remote_host TEXT NOT NULL,
            port INTEGER NOT NULL,
            action TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS trusted_certificates (
            thumbprint_sha256 TEXT PRIMARY KEY,
            subject_cn TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            updated_at TEXT NOT NULL
        );
        ",
    ),
    (
        3,
        "tamper_protection_and_event_audit",
        "
        CREATE TABLE IF NOT EXISTS tamper_protection (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            install_salt BLOB NOT NULL,
            pin_hash BLOB,
            enabled INTEGER NOT NULL DEFAULT 0,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until_unix INTEGER NOT NULL DEFAULT 0,
            last_failed_at_unix INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS security_events (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            target TEXT NOT NULL,
            process_name TEXT NOT NULL,
            outcome TEXT NOT NULL,
            target_section TEXT NOT NULL,
            created_unix INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_security_events_created_unix
            ON security_events (created_unix DESC);
        ",
    ),
];

fn now_unix_string() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{}", secs)
}

pub struct SecurityDatabase {
    conn: Connection,
}

impl SecurityDatabase {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut conn = Connection::open(db_path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            );
            ",
        )?;

        Self::run_migrations(&mut conn)?;
        Ok(Self { conn })
    }

    fn run_migrations(conn: &mut Connection) -> Result<()> {
        for &(version, name, sql) in MIGRATIONS {
            let already_applied: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
                params![version],
                |row| row.get::<_, i64>(0).map(|v| v != 0),
            )?;
            if !already_applied {
                let tx = conn.transaction()?;
                tx.execute_batch(sql)?;
                tx.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                    params![version, name, now_unix_string()],
                )?;
                tx.commit()?;
            }
        }
        Ok(())
    }

    pub fn journal_mode(&self) -> Result<String> {
        self.conn
            .query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
    }

    pub fn applied_migrations(&self) -> Result<Vec<SchemaMigrationRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(SchemaMigrationRecord {
                version: row.get(0)?,
                name: row.get(1)?,
                applied_at: row.get(2)?,
            });
        }
        Ok(out)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM settings WHERE key = ?1")?;
        let mut rows = stmt.query(params![key])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    pub fn get_all_settings(&self) -> Result<HashMap<String, String>> {
        let mut stmt = self.conn.prepare("SELECT key, value FROM settings")?;
        let mut rows = stmt.query([])?;
        let mut map = HashMap::new();
        while let Some(row) = rows.next()? {
            map.insert(row.get::<_, String>(0)?, row.get::<_, String>(1)?);
        }
        Ok(map)
    }

    pub fn insert_scan_history(&self, item: &ScanHistoryRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO scan_history
             (id, scan_type, started_at, finished_at, files_scanned, threats_found, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                item.id,
                item.scan_type,
                item.started_at,
                item.finished_at,
                item.files_scanned,
                item.threats_found,
                item.status,
            ],
        )?;
        Ok(())
    }

    pub fn count_scan_history(&self) -> Result<i64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM scan_history", [], |r| r.get(0))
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

    pub fn get_quarantine_item(&self, id: &str) -> Result<Option<QuarantineRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, original_path, vault_file, sha256, threat_name, detection_layer, size_bytes, quarantined_at, status
             FROM quarantine_items WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(QuarantineRecord {
                id: row.get(0)?,
                original_path: row.get(1)?,
                vault_file: row.get(2)?,
                sha256: row.get(3)?,
                threat_name: row.get(4)?,
                detection_layer: row.get(5)?,
                size_bytes: row.get(6)?,
                quarantined_at: row.get(7)?,
                status: row.get(8)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn update_quarantine_status(&self, id: &str, status: &str) -> Result<usize> {
        self.conn.execute(
            "UPDATE quarantine_items SET status = ?2 WHERE id = ?1",
            params![id, status],
        )
    }

    pub fn mark_quarantine_purged_by_vault_name(&self, filename: &str) -> Result<usize> {
        let pattern = format!("%{}", filename);
        self.conn.execute(
            "UPDATE quarantine_items SET status = 'purged' WHERE vault_file LIKE ?1 AND status = 'isolated'",
            params![pattern],
        )
    }

    pub fn count_active_quarantine(&self) -> Result<i64> {
        self.conn.query_row(
            "SELECT COUNT(*) FROM quarantine_items WHERE status = 'isolated'",
            [],
            |r| r.get(0),
        )
    }

    pub fn list_quarantine_items(&self) -> Result<Vec<QuarantineRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, original_path, vault_file, sha256, threat_name, detection_layer, size_bytes, quarantined_at, status
             FROM quarantine_items
             WHERE status = 'isolated'
             ORDER BY rowid DESC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(QuarantineRecord {
                id: row.get(0)?,
                original_path: row.get(1)?,
                vault_file: row.get(2)?,
                sha256: row.get(3)?,
                threat_name: row.get(4)?,
                detection_layer: row.get(5)?,
                size_bytes: row.get(6)?,
                quarantined_at: row.get(7)?,
                status: row.get(8)?,
            });
        }
        Ok(out)
    }

    pub fn add_exclusion(&self, id: &str, kind: &str, value: &str, created_at: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO exclusions (id, kind, value, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(value) DO UPDATE SET kind = excluded.kind, created_at = excluded.created_at",
            params![id, kind, value, created_at],
        )?;
        Ok(())
    }

    pub fn remove_exclusion(&self, value: &str) -> Result<usize> {
        self.conn
            .execute("DELETE FROM exclusions WHERE value = ?1", params![value])
    }

    pub fn list_exclusions(&self) -> Result<Vec<ExclusionRecord>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, kind, value, created_at FROM exclusions ORDER BY created_at ASC")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(ExclusionRecord {
                id: row.get(0)?,
                kind: row.get(1)?,
                value: row.get(2)?,
                created_at: row.get(3)?,
            });
        }
        Ok(out)
    }

    pub fn upsert_firewall_rule(&self, rule: &FirewallRuleRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO firewall_rules (id, name, direction, protocol, remote_host, port, action, enabled, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               direction = excluded.direction,
               protocol = excluded.protocol,
               remote_host = excluded.remote_host,
               port = excluded.port,
               action = excluded.action,
               enabled = excluded.enabled,
               updated_at = excluded.updated_at",
            params![
                rule.id,
                rule.name,
                rule.direction,
                rule.protocol,
                rule.remote_host,
                i64::from(rule.port),
                rule.action,
                rule.enabled as i32,
                rule.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn toggle_firewall_rule(&self, id: &str, enabled: bool, updated_at: &str) -> Result<usize> {
        self.conn.execute(
            "UPDATE firewall_rules SET enabled = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, enabled as i32, updated_at],
        )
    }

    pub fn remove_firewall_rule(&self, id: &str) -> Result<usize> {
        self.conn
            .execute("DELETE FROM firewall_rules WHERE id = ?1", params![id])
    }

    pub fn list_firewall_rules(&self) -> Result<Vec<FirewallRuleRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, direction, protocol, remote_host, port, action, enabled, updated_at
             FROM firewall_rules ORDER BY updated_at DESC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(FirewallRuleRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                direction: row.get(2)?,
                protocol: row.get(3)?,
                remote_host: row.get(4)?,
                port: (row.get::<_, i64>(5)?).clamp(0, 65535) as u16,
                action: row.get(6)?,
                enabled: row.get::<_, i32>(7)? != 0,
                updated_at: row.get(8)?,
            });
        }
        Ok(out)
    }

    pub fn count_active_blocking_rules(&self) -> Result<i64> {
        self.conn.query_row(
            "SELECT COUNT(*) FROM firewall_rules WHERE enabled = 1 AND action = 'block'",
            [],
            |r| r.get(0),
        )
    }

    pub fn upsert_trusted_certificate(
        &self,
        thumbprint_sha256: &str,
        subject_cn: &str,
        enabled: bool,
        updated_at: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO trusted_certificates (thumbprint_sha256, subject_cn, enabled, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(thumbprint_sha256) DO UPDATE SET
               subject_cn = excluded.subject_cn,
               enabled = excluded.enabled,
               updated_at = excluded.updated_at",
            params![thumbprint_sha256, subject_cn, enabled as i32, updated_at],
        )?;
        Ok(())
    }

    pub fn toggle_trusted_certificate(
        &self,
        thumbprint_sha256: &str,
        enabled: bool,
        updated_at: &str,
    ) -> Result<usize> {
        self.conn.execute(
            "UPDATE trusted_certificates SET enabled = ?2, updated_at = ?3 WHERE thumbprint_sha256 = ?1",
            params![thumbprint_sha256, enabled as i32, updated_at],
        )
    }

    pub fn remove_trusted_certificate(&self, thumbprint_sha256: &str) -> Result<usize> {
        self.conn.execute(
            "DELETE FROM trusted_certificates WHERE thumbprint_sha256 = ?1",
            params![thumbprint_sha256],
        )
    }

    pub fn list_trusted_certificates(&self) -> Result<Vec<TrustedCertificateRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT thumbprint_sha256, subject_cn, enabled, updated_at
             FROM trusted_certificates ORDER BY updated_at DESC",
        )?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(TrustedCertificateRecord {
                thumbprint_sha256: row.get(0)?,
                subject_cn: row.get(1)?,
                enabled: row.get::<_, i32>(2)? != 0,
                updated_at: row.get(3)?,
            });
        }
        Ok(out)
    }

    pub fn log_action(
        &self,
        timestamp: &str,
        category: &str,
        actor: &str,
        message: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO action_logs (timestamp, category, actor, message) VALUES (?1, ?2, ?3, ?4)",
            params![timestamp, category, actor, message],
        )?;
        Ok(())
    }

    pub fn count_action_logs(&self) -> Result<i64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM action_logs", [], |r| r.get(0))
    }

    pub fn ensure_tamper_record<F, const N: usize>(&self, generate_salt: F) -> Result<TamperRecord>
    where
        F: FnOnce() -> [u8; N],
    {
        if let Some(existing) = self.get_tamper_record()? {
            return Ok(existing);
        }
        let salt = generate_salt();
        let now = now_unix_string();
        self.conn.execute(
            "INSERT OR IGNORE INTO tamper_protection
             (id, install_salt, pin_hash, enabled, failed_attempts, locked_until_unix, last_failed_at_unix, updated_at)
             VALUES (1, ?1, NULL, 0, 0, 0, 0, ?2)",
            params![salt.as_slice(), now],
        )?;
        Ok(self
            .get_tamper_record()?
            .unwrap_or(TamperRecord {
                install_salt: salt.to_vec(),
                pin_hash: None,
                enabled: false,
                failed_attempts: 0,
                locked_until_unix: 0,
                last_failed_at_unix: 0,
                updated_at: now,
            }))
    }

    pub fn get_tamper_record(&self) -> Result<Option<TamperRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT install_salt, pin_hash, enabled, failed_attempts, locked_until_unix, last_failed_at_unix, updated_at
             FROM tamper_protection WHERE id = 1",
        )?;
        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            Ok(Some(TamperRecord {
                install_salt: row.get(0)?,
                pin_hash: row.get(1)?,
                enabled: row.get::<_, i32>(2)? != 0,
                failed_attempts: (row.get::<_, i64>(3)?).max(0) as u32,
                locked_until_unix: row.get(4)?,
                last_failed_at_unix: row.get(5)?,
                updated_at: row.get(6)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn save_tamper_pin(&self, pin_hash: &[u8], enabled: bool, updated_at: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE tamper_protection
             SET pin_hash = ?1,
                 enabled = ?2,
                 failed_attempts = 0,
                 locked_until_unix = 0,
                 last_failed_at_unix = 0,
                 updated_at = ?3
             WHERE id = 1",
            params![pin_hash, enabled as i32, updated_at],
        )?;
        Ok(())
    }

    pub fn set_tamper_enabled(&self, enabled: bool, updated_at: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE tamper_protection
             SET enabled = ?1,
                 failed_attempts = 0,
                 locked_until_unix = 0,
                 updated_at = ?2
             WHERE id = 1",
            params![enabled as i32, updated_at],
        )?;
        Ok(())
    }

    pub fn record_tamper_failure(
        &self,
        failed_attempts: u32,
        locked_until_unix: i64,
        last_failed_at_unix: i64,
        updated_at: &str,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE tamper_protection
             SET failed_attempts = ?1,
                 locked_until_unix = ?2,
                 last_failed_at_unix = ?3,
                 updated_at = ?4
             WHERE id = 1",
            params![
                i64::from(failed_attempts),
                locked_until_unix,
                last_failed_at_unix,
                updated_at
            ],
        )?;
        Ok(())
    }

    pub fn reset_tamper_failures(&self, updated_at: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE tamper_protection
             SET failed_attempts = 0,
                 locked_until_unix = 0,
                 updated_at = ?1
             WHERE id = 1",
            params![updated_at],
        )?;
        Ok(())
    }

    pub fn insert_security_event(&self, event: &SecurityEventRecord) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO security_events
             (id, timestamp, category, severity, title, target, process_name, outcome, target_section, created_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                event.id,
                event.timestamp,
                event.category,
                event.severity,
                event.title,
                event.target,
                event.process_name,
                event.outcome,
                event.target_section,
                event.created_unix,
            ],
        )?;
        Ok(())
    }

    pub fn list_security_events(&self, limit: usize) -> Result<Vec<SecurityEventRecord>> {
        let clamped = limit.clamp(1, 200) as i64;
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, category, severity, title, target, process_name, outcome, target_section, created_unix
             FROM security_events
             ORDER BY created_unix DESC, rowid DESC
             LIMIT ?1",
        )?;
        let mut rows = stmt.query(params![clamped])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(SecurityEventRecord {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                category: row.get(2)?,
                severity: row.get(3)?,
                title: row.get(4)?,
                target: row.get(5)?,
                process_name: row.get(6)?,
                outcome: row.get(7)?,
                target_section: row.get(8)?,
                created_unix: row.get(9)?,
            });
        }
        Ok(out)
    }

    pub fn list_quarantine_events(&self, limit: usize) -> Result<Vec<SecurityEventRecord>> {
        let clamped = limit.clamp(1, 200) as i64;
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, category, severity, title, target, process_name, outcome, target_section, created_unix
             FROM security_events
             WHERE target_section = 'quarantine'
             ORDER BY created_unix DESC, rowid DESC
             LIMIT ?1",
        )?;
        let mut rows = stmt.query(params![clamped])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(SecurityEventRecord {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                category: row.get(2)?,
                severity: row.get(3)?,
                title: row.get(4)?,
                target: row.get(5)?,
                process_name: row.get(6)?,
                outcome: row.get(7)?,
                target_section: row.get(8)?,
                created_unix: row.get(9)?,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_list_quarantine_items_and_events_filters_status() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("isisec_db_qtest_{}", unique));
        let db = SecurityDatabase::open(&dir.join("isisec.db")).unwrap();

        db.insert_quarantine(&QuarantineRecord {
            id: "q-isolated-1".into(),
            original_path: r"C:\Users\alice\Downloads\eicar.txt".into(),
            vault_file: r"C:\ProgramData\isiSec\Quarantine\q-isolated-1.isq".into(),
            sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
            threat_name: "EICAR-Test-File".into(),
            detection_layer: "SHA-256".into(),
            size_bytes: 68,
            quarantined_at: "unix:1796000100".into(),
            status: "isolated".into(),
        })
        .unwrap();

        db.insert_quarantine(&QuarantineRecord {
            id: "q-restored-2".into(),
            original_path: r"C:\Users\alice\Downloads\benign.exe".into(),
            vault_file: r"C:\ProgramData\isiSec\Quarantine\q-restored-2.isq".into(),
            sha256: "a".repeat(64),
            threat_name: "Heuristic.Test".into(),
            detection_layer: "Эвристика".into(),
            size_bytes: 120,
            quarantined_at: "unix:1796000200".into(),
            status: "restored".into(),
        })
        .unwrap();

        db.insert_security_event(&SecurityEventRecord {
            id: "ev-q".into(),
            timestamp: "unix:1796000100".into(),
            category: "file-access".into(),
            severity: "critical".into(),
            title: "Изоляция объекта".into(),
            target: r"C:\Users\alice\Downloads\eicar.txt".into(),
            process_name: "isiSecService.exe".into(),
            outcome: "Изолировано".into(),
            target_section: "quarantine".into(),
            created_unix: 1796000100,
        })
        .unwrap();

        db.insert_security_event(&SecurityEventRecord {
            id: "ev-fw".into(),
            timestamp: "unix:1796000101".into(),
            category: "service".into(),
            severity: "info".into(),
            title: "Правило МСЭ".into(),
            target: "fw-1".into(),
            process_name: "isiSecService.exe".into(),
            outcome: "Изменено".into(),
            target_section: "settings".into(),
            created_unix: 1796000101,
        })
        .unwrap();

        let isolated = db.list_quarantine_items().unwrap();
        assert_eq!(isolated.len(), 1);
        assert_eq!(isolated[0].id, "q-isolated-1");

        let q_events = db.list_quarantine_events(20).unwrap();
        assert_eq!(q_events.len(), 1);
        assert_eq!(q_events[0].id, "ev-q");

        db.update_quarantine_status("q-isolated-1", "deleted").unwrap();
        assert!(db.list_quarantine_items().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
