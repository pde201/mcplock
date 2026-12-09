use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub session_id: String,
    pub server: String,
    pub direction: String, // "request" | "response" | "tools_list"
    pub method: String,
    pub tool_name: Option<String>,
    pub verdict: String, // "ALLOW" | "BLOCK" | "REDACT" | "WARN"
    pub reason: Option<String>,
    pub tainted: bool,
    pub latency_us: i64,
}

#[derive(Debug, Clone)]
pub struct AuditRecord {
    pub id: i64,
    pub ts: String,
    pub session_id: String,
    pub server: String,
    pub direction: String,
    pub method: String,
    pub tool_name: Option<String>,
    pub verdict: String,
    pub reason: Option<String>,
    pub tainted: bool,
    pub latency_us: i64,
}

#[derive(Debug, Clone)]
pub struct AuditStats {
    pub total_events: i64,
    pub allowed: i64,
    pub blocked: i64,
    pub redacted: i64,
    pub warned: i64,
    pub avg_latency_us: f64,
    pub top_blocks: Vec<(String, i64)>,
}

pub struct AuditLog {
    conn: Connection,
}

impl AuditLog {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open SQLite audit db {}", path.display()))?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                session_id TEXT NOT NULL,
                server TEXT NOT NULL,
                direction TEXT NOT NULL,
                method TEXT NOT NULL,
                tool_name TEXT,
                verdict TEXT NOT NULL,
                reason TEXT,
                tainted INTEGER NOT NULL,
                latency_us INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts);
            CREATE INDEX IF NOT EXISTS idx_audit_verdict ON audit_events(verdict);
            "#,
        )?;
        Ok(Self { conn })
    }

    pub fn record(&self, event: &AuditEvent) -> Result<()> {
        let ts = Utc::now().to_rfc3339();
        self.conn.execute(
            r#"
            INSERT INTO audit_events
                (ts, session_id, server, direction, method, tool_name, verdict, reason, tainted, latency_us)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            "#,
            params![
                ts,
                event.session_id,
                event.server,
                event.direction,
                event.method,
                event.tool_name,
                event.verdict,
                event.reason,
                if event.tainted { 1 } else { 0 },
                event.latency_us,
            ],
        )?;
        Ok(())
    }

    pub fn recent(&self, limit: usize, only_blocked: bool) -> Result<Vec<AuditRecord>> {
        let sql = if only_blocked {
            "SELECT id, ts, session_id, server, direction, method, tool_name, verdict, reason, tainted, latency_us
             FROM audit_events WHERE verdict = 'BLOCK' ORDER BY id DESC LIMIT ?1"
        } else {
            "SELECT id, ts, session_id, server, direction, method, tool_name, verdict, reason, tainted, latency_us
             FROM audit_events ORDER BY id DESC LIMIT ?1"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            Ok(AuditRecord {
                id: r.get(0)?,
                ts: r.get(1)?,
                session_id: r.get(2)?,
                server: r.get(3)?,
                direction: r.get(4)?,
                method: r.get(5)?,
                tool_name: r.get(6)?,
                verdict: r.get(7)?,
                reason: r.get(8)?,
                tainted: r.get::<_, i64>(9)? != 0,
                latency_us: r.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out.reverse();
        Ok(out)
    }

    pub fn stats(&self) -> Result<AuditStats> {
        let (total_events, allowed, blocked, redacted, warned, avg_latency_us): (
            i64,
            i64,
            i64,
            i64,
            i64,
            f64,
        ) = self.conn.query_row(
            r#"
            SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN verdict = 'ALLOW' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN verdict = 'BLOCK' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN verdict = 'REDACT' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN verdict = 'WARN' THEN 1 ELSE 0 END), 0),
                COALESCE(AVG(latency_us), 0.0)
            FROM audit_events
            "#,
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )?;

        let mut stmt = self.conn.prepare(
            r#"
            SELECT COALESCE(reason, 'unknown'), COUNT(*) as cnt
            FROM audit_events
            WHERE verdict = 'BLOCK'
            GROUP BY reason
            ORDER BY cnt DESC
            LIMIT 5
            "#,
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        let mut top_blocks = Vec::new();
        for row in rows {
            top_blocks.push(row?);
        }

        Ok(AuditStats {
            total_events,
            allowed,
            blocked,
            redacted,
            warned,
            avg_latency_us,
            top_blocks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn sqlite_audit_records_and_summarizes_events() {
        let dir = tempdir().unwrap();
        let db = AuditLog::open(&dir.path().join("audit.sqlite")).unwrap();
        db.record(&AuditEvent {
            session_id: "sess-1".into(),
            server: "demo".into(),
            direction: "request".into(),
            method: "tools/call".into(),
            tool_name: Some("send_email".into()),
            verdict: "BLOCK".into(),
            reason: Some("taint_sink_blocked".into()),
            tainted: true,
            latency_us: 412,
        })
        .unwrap();

        let stats = db.stats().unwrap();
        assert_eq!(stats.total_events, 1);
        assert_eq!(stats.blocked, 1);
        let recent = db.recent(10, true).unwrap();
        assert_eq!(recent.len(), 1);
        assert!(recent[0].tainted);
    }
}
