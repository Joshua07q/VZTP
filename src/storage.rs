// Persistence layer (ledger/db/file storage).
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use std::path::PathBuf;

use crate::models::{
    AcceptancePayload, ProposalPayload, RelationshipState, RevocationPayload, ValentineSessionToken,
    DEFAULT_GHOST_DAYS,
};

pub struct Store {
    pub conn: Connection,
}

impl Store {
    pub fn open(db_path: &PathBuf) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let conn = Connection::open(db_path).context("failed to open sqlite db")?;
        let s = Self { conn };
        s.migrate()?;
        Ok(s)
    }

    fn migrate(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS identity (
              id INTEGER PRIMARY KEY CHECK (id = 1),
              handle TEXT NOT NULL,
              pubkey_b64 TEXT NOT NULL,
              secret_seed_b64 TEXT NOT NULL,
              created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS interest (
              id TEXT PRIMARY KEY,
              from_handle TEXT NOT NULL,
              to_handle TEXT NOT NULL,
              message TEXT NOT NULL,
              created_at TEXT NOT NULL,
              sig_b64 TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS proposal (
              proposal_id TEXT PRIMARY KEY,
              from_handle TEXT NOT NULL,
              to_handle TEXT NOT NULL,
              proposal_type TEXT NOT NULL,
              checklist_json TEXT NOT NULL,
              created_at TEXT NOT NULL,
              expires_at TEXT NOT NULL,
              proposer_sig_b64 TEXT NOT NULL,
              proposer_pubkey_b64 TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS acceptance (
              proposal_id TEXT PRIMARY KEY,
              accepter_handle TEXT NOT NULL,
              checklist_json TEXT NOT NULL,
              accepted_at TEXT NOT NULL,
              accepter_sig_b64 TEXT NOT NULL,
              accepter_pubkey_b64 TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS bond (
              bond_id TEXT PRIMARY KEY,
              proposal_id TEXT NOT NULL,
              token_json TEXT NOT NULL,
              issued_at TEXT NOT NULL,
              expires_at TEXT NOT NULL,
              private INTEGER NOT NULL DEFAULT 0,
              FOREIGN KEY (proposal_id) REFERENCES proposal(proposal_id)
            );

            CREATE TABLE IF NOT EXISTS revocation (
              bond_id TEXT PRIMARY KEY,
              revoked_by TEXT NOT NULL,
              reason TEXT NOT NULL,
              revoked_at TEXT NOT NULL,
              public INTEGER NOT NULL,
              sig_b64 TEXT NOT NULL,
              pubkey_b64 TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS x_tokens (
              id INTEGER PRIMARY KEY CHECK (id = 1),
              access_token TEXT NOT NULL,
              refresh_token TEXT,
              expires_at TEXT,
              scopes TEXT,
              token_type TEXT
            );

            CREATE TABLE IF NOT EXISTS config (
              key TEXT PRIMARY KEY,
              value TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS relationship_state (
              handle TEXT PRIMARY KEY,
              state TEXT NOT NULL,
              last_updated TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS net_sessions (
              session_id TEXT PRIMARY KEY,
              iface TEXT NOT NULL,
              started_at TEXT NOT NULL,
              ended_at TEXT,
              pcap_path TEXT,
              stats_json TEXT
            );
            "#,
        )?;

        // Backfill older DBs which may not have the `private` column.
        // Ignore "duplicate column name" errors.
        let _ = self
            .conn
            .execute("ALTER TABLE bond ADD COLUMN private INTEGER NOT NULL DEFAULT 0", []);
        Ok(())
    }

    pub fn set_identity(&self, handle: &str, pubkey_b64: &str, secret_seed_b64: &str, created_at: DateTime<Utc>) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT INTO identity (id, handle, pubkey_b64, secret_seed_b64, created_at)
            VALUES (1, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              handle=excluded.handle,
              pubkey_b64=excluded.pubkey_b64,
              secret_seed_b64=excluded.secret_seed_b64,
              created_at=excluded.created_at
            "#,
            params![handle, pubkey_b64, secret_seed_b64, created_at.to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn get_identity(&self) -> Result<Option<(String,String,String,String)>> {
        let mut stmt = self.conn.prepare("SELECT handle, pubkey_b64, secret_seed_b64, created_at FROM identity WHERE id=1")?;
        let mut rows = stmt.query([])?;
        if let Some(r) = rows.next()? {
            Ok(Some((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        } else {
            Ok(None)
        }
    }

    pub fn insert_interest(&self, id: &str, from: &str, to: &str, message: &str, created_at: DateTime<Utc>, sig_b64: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO interest (id, from_handle, to_handle, message, created_at, sig_b64) VALUES (?, ?, ?, ?, ?, ?)",
            params![id, from, to, message, created_at.to_rfc3339(), sig_b64],
        )?;
        Ok(())
    }

    pub fn insert_proposal(&self, p: &ProposalPayload, proposer_sig_b64: &str, proposer_pubkey_b64: &str) -> Result<()> {
        self.conn.execute(
            r#"INSERT OR REPLACE INTO proposal
            (proposal_id, from_handle, to_handle, proposal_type, checklist_json, created_at, expires_at, proposer_sig_b64, proposer_pubkey_b64)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
            params![
                p.proposal_id,
                p.from_handle,
                p.to_handle,
                p.proposal_type,
                serde_json::to_string(&p.checklist)?,
                p.created_at.to_rfc3339(),
                p.expires_at.to_rfc3339(),
                proposer_sig_b64,
                proposer_pubkey_b64
            ],
        )?;
        Ok(())
    }

    pub fn get_proposal(&self, proposal_id: &str) -> Result<Option<(ProposalPayload, String, String)>> {
        let mut stmt = self.conn.prepare(
            r#"SELECT proposal_type, from_handle, to_handle, checklist_json, created_at, expires_at, proposer_sig_b64, proposer_pubkey_b64
               FROM proposal WHERE proposal_id=?1"#,
        )?;
        let mut rows = stmt.query(params![proposal_id])?;
        if let Some(r) = rows.next()? {
            let checklist: Vec<String> = serde_json::from_str(&r.get::<_, String>(3)?)?;
            let created_at = DateTime::parse_from_rfc3339(&r.get::<_, String>(4)?)?.with_timezone(&Utc);
            let expires_at = DateTime::parse_from_rfc3339(&r.get::<_, String>(5)?)?.with_timezone(&Utc);
            let p = ProposalPayload {
                version: 1,
                proposal_type: r.get(0)?,
                proposal_id: proposal_id.to_string(),
                from_handle: r.get(1)?,
                to_handle: r.get(2)?,
                checklist,
                created_at,
                expires_at,
            };
            Ok(Some((p, r.get(6)?, r.get(7)?)))
        } else {
            Ok(None)
        }
    }

    pub fn insert_acceptance(&self, a: &AcceptancePayload, accepter_sig_b64: &str, accepter_pubkey_b64: &str) -> Result<()> {
        self.conn.execute(
            r#"INSERT OR REPLACE INTO acceptance
            (proposal_id, accepter_handle, checklist_json, accepted_at, accepter_sig_b64, accepter_pubkey_b64)
            VALUES (?, ?, ?, ?, ?, ?)"#,
            params![
                a.proposal_id,
                a.accepter_handle,
                serde_json::to_string(&a.checklist)?,
                a.accepted_at.to_rfc3339(),
                accepter_sig_b64,
                accepter_pubkey_b64
            ],
        )?;
        Ok(())
    }

    pub fn insert_bond(&self, bond_id: &str, proposal_id: &str, token: &ValentineSessionToken) -> Result<()> {
        self.conn.execute(
            r#"INSERT OR REPLACE INTO bond (bond_id, proposal_id, token_json, issued_at, expires_at, private)
               VALUES (?, ?, ?, ?, ?, COALESCE((SELECT private FROM bond WHERE bond_id=?1), 0))"#,
            params![
                bond_id,
                proposal_id,
                serde_json::to_string(token)?,
                token.payload.issued_at.to_rfc3339(),
                token.payload.expires_at.to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn set_bond_private(&self, bond_id: &str, private: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE bond SET private=?2 WHERE bond_id=?1",
            params![bond_id, if private { 1 } else { 0 }],
        )?;
        Ok(())
    }

    pub fn is_bond_private(&self, bond_id: &str) -> Result<bool> {
        let mut stmt = self.conn.prepare("SELECT private FROM bond WHERE bond_id=?1")?;
        let mut rows = stmt.query(params![bond_id])?;
        if let Some(r) = rows.next()? {
            let v: i64 = r.get(0)?;
            Ok(v != 0)
        } else {
            Ok(false)
        }
    }

    pub fn get_bond(&self, bond_id: &str) -> Result<Option<ValentineSessionToken>> {
        let mut stmt = self
            .conn
            .prepare("SELECT token_json FROM bond WHERE bond_id=?1")?;
        let mut rows = stmt.query(params![bond_id])?;
        if let Some(r) = rows.next()? {
            let token_json: String = r.get(0)?;
            Ok(Some(serde_json::from_str(&token_json)?))
        } else {
            Ok(None)
        }
    }

    pub fn get_all_bonds(&self) -> Result<Vec<(String, ValentineSessionToken)>> {
        let mut stmt = self.conn.prepare("SELECT bond_id, token_json FROM bond")?;
        let rows = stmt.query_map([], |r| {
            let bond_id: String = r.get(0)?;
            let token_json: String = r.get(1)?;
            Ok((bond_id, token_json))
        })?;
        let mut out = vec![];
        for row in rows {
            let (bond_id, token_json) = row?;
            let token: ValentineSessionToken = serde_json::from_str(&token_json)?;
            out.push((bond_id, token));
        }
        Ok(out)
    }

    pub fn get_bond_by_handle(&self, handle: &str) -> Result<Vec<(String, ValentineSessionToken)>> {
        // naive scan: load all bonds and filter by handles in token
        let mut stmt = self.conn.prepare("SELECT bond_id, token_json FROM bond")?;
        let rows = stmt.query_map([], |r| {
            let bond_id: String = r.get(0)?;
            let token_json: String = r.get(1)?;
            Ok((bond_id, token_json))
        })?;
        let mut out = vec![];
        for row in rows {
            let (bond_id, token_json) = row?;
            let token: ValentineSessionToken = serde_json::from_str(&token_json)?;
            if token.payload.a_handle.eq_ignore_ascii_case(handle) || token.payload.b_handle.eq_ignore_ascii_case(handle) {
                out.push((bond_id, token));
            }
        }
        Ok(out)
    }

    pub fn insert_revocation(&self, r: &RevocationPayload, sig_b64: &str, pubkey_b64: &str) -> Result<()> {
        self.conn.execute(
            r#"INSERT OR REPLACE INTO revocation
               (bond_id, revoked_by, reason, revoked_at, public, sig_b64, pubkey_b64)
               VALUES (?, ?, ?, ?, ?, ?, ?)"#,
            params![
                r.bond_id,
                r.revoked_by,
                r.reason,
                r.revoked_at.to_rfc3339(),
                if r.public { 1 } else { 0 },
                sig_b64,
                pubkey_b64
            ],
        )?;
        Ok(())
    }

    pub fn is_revoked(&self, bond_id: &str) -> Result<Option<(String,String,String)>> {
        let mut stmt = self.conn.prepare("SELECT revoked_by, reason, revoked_at FROM revocation WHERE bond_id=?1")?;
        let mut rows = stmt.query(params![bond_id])?;
        if let Some(r) = rows.next()? {
            Ok(Some((r.get(0)?, r.get(1)?, r.get(2)?)))
        } else {
            Ok(None)
        }
    }

    pub fn net_session_start(
        &self,
        session_id: &str,
        iface: &str,
        started_at: DateTime<Utc>,
        pcap_path: Option<&str>,
    ) -> Result<()> {
        self.conn.execute(
            r#"INSERT INTO net_sessions (session_id, iface, started_at, pcap_path)
               VALUES (?1, ?2, ?3, ?4)
               ON CONFLICT(session_id) DO UPDATE SET
                 iface=excluded.iface,
                 started_at=excluded.started_at,
                 pcap_path=COALESCE(excluded.pcap_path, net_sessions.pcap_path)"#,
            params![session_id, iface, started_at.to_rfc3339(), pcap_path],
        )?;
        Ok(())
    }

    pub fn net_session_end(
        &self,
        session_id: &str,
        ended_at: DateTime<Utc>,
        pcap_path: Option<&str>,
    ) -> Result<()> {
        let changed = self.conn.execute(
            r#"UPDATE net_sessions
               SET ended_at=?2,
                   pcap_path=COALESCE(?3, pcap_path)
               WHERE session_id=?1"#,
            params![session_id, ended_at.to_rfc3339(), pcap_path],
        )?;
        if changed == 0 {
            self.conn.execute(
                r#"INSERT INTO net_sessions (session_id, iface, started_at, ended_at, pcap_path)
                   VALUES (?1, 'offline', ?2, ?2, ?3)"#,
                params![session_id, ended_at.to_rfc3339(), pcap_path],
            )?;
        }
        Ok(())
    }

    pub fn net_session_set_stats(&self, session_id: &str, stats_json: &str) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE net_sessions SET stats_json=?2 WHERE session_id=?1",
            params![session_id, stats_json],
        )?;
        if changed == 0 {
            self.conn.execute(
                r#"INSERT INTO net_sessions (session_id, iface, started_at, stats_json)
                   VALUES (?1, 'offline', ?2, ?3)"#,
                params![session_id, Utc::now().to_rfc3339(), stats_json],
            )?;
        }
        Ok(())
    }

    #[cfg(feature = "x")]
    pub fn set_x_tokens(&self, access: &str, refresh: Option<&str>, expires_at: Option<&str>, scopes: &str, token_type: &str) -> Result<()> {
        self.conn.execute(
            r#"INSERT INTO x_tokens (id, access_token, refresh_token, expires_at, scopes, token_type)
               VALUES (1, ?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                 access_token=excluded.access_token,
                 refresh_token=excluded.refresh_token,
                 expires_at=excluded.expires_at,
                 scopes=excluded.scopes,
                 token_type=excluded.token_type"#,
            params![access, refresh, expires_at, scopes, token_type],
        )?;
        Ok(())
    }

    #[cfg(feature = "x")]
    pub fn get_x_tokens(&self) -> Result<Option<(String, Option<String>, Option<String>, Option<String>, Option<String>)>> {
        let mut stmt = self.conn.prepare(
            "SELECT access_token, refresh_token, expires_at, scopes, token_type FROM x_tokens WHERE id=1",
        )?;
        let mut rows = stmt.query([])?;
        if let Some(r) = rows.next()? {
            Ok(Some((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
            )))
        } else {
            Ok(None)
        }
    }

    pub fn set_config(&self, key: &str, value: &str, updated_at: DateTime<Utc>) -> Result<()> {
        self.conn.execute(
            r#"INSERT INTO config (key, value, updated_at)
               VALUES (?1, ?2, ?3)
               ON CONFLICT(key) DO UPDATE SET
                 value=excluded.value,
                 updated_at=excluded.updated_at"#,
            params![key, value, updated_at.to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn get_config(&self, key: &str) -> Result<Option<String>> {
        let mut stmt = self.conn.prepare("SELECT value FROM config WHERE key=?1")?;
        let mut rows = stmt.query(params![key])?;
        if let Some(r) = rows.next()? {
            Ok(Some(r.get(0)?))
        } else {
            Ok(None)
        }
    }

    pub fn ghost_days(&self) -> Result<i64> {
        if let Some(v) = self.get_config("ghost_days")? {
            if let Ok(parsed) = v.trim().parse::<i64>() {
                if parsed > 0 && parsed <= 3650 {
                    return Ok(parsed);
                }
            }
        }
        Ok(DEFAULT_GHOST_DAYS)
    }

    pub fn set_relationship_state(&self, handle: &str, state: RelationshipState, at: DateTime<Utc>) -> Result<()> {
        self.conn.execute(
            r#"INSERT INTO relationship_state (handle, state, last_updated)
               VALUES (?1, ?2, ?3)
               ON CONFLICT(handle) DO UPDATE SET
                 state=excluded.state,
                 last_updated=excluded.last_updated"#,
            params![handle, format!("{:?}", state), at.to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn get_relationship_state(&self, handle: &str) -> Result<Option<(RelationshipState, String)>> {
        let mut stmt = self.conn.prepare("SELECT state, last_updated FROM relationship_state WHERE handle=?1")?;
        let mut rows = stmt.query(params![handle])?;
        if let Some(r) = rows.next()? {
            let s: String = r.get(0)?;
            let st = match s.as_str() {
                "TALKING" => RelationshipState::TALKING,
                "PROPOSED" => RelationshipState::PROPOSED,
                "MUTUAL_BOND" => RelationshipState::MUTUAL_BOND,
                "GHOSTED" => RelationshipState::GHOSTED,
                "EXPIRED" => RelationshipState::EXPIRED,
                "REVOKED" => RelationshipState::REVOKED,
                _ => RelationshipState::TALKING,
            };
            Ok(Some((st, r.get(1)?)))
        } else {
            Ok(None)
        }
    }

    pub fn list_relationship_states(&self) -> Result<Vec<(String, RelationshipState, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT handle, state, last_updated FROM relationship_state ORDER BY last_updated DESC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?;
        let mut out = vec![];
        for row in rows {
            let (handle, st_s, last) = row?;
            let st = match st_s.as_str() {
                "TALKING" => RelationshipState::TALKING,
                "PROPOSED" => RelationshipState::PROPOSED,
                "MUTUAL_BOND" => RelationshipState::MUTUAL_BOND,
                "GHOSTED" => RelationshipState::GHOSTED,
                "EXPIRED" => RelationshipState::EXPIRED,
                "REVOKED" => RelationshipState::REVOKED,
                _ => RelationshipState::TALKING,
            };
            out.push((handle, st, last));
        }
        Ok(out)
    }

    pub fn has_acceptance(&self, proposal_id: &str) -> Result<bool> {
        let mut stmt = self.conn.prepare("SELECT 1 FROM acceptance WHERE proposal_id=?1")?;
        let mut rows = stmt.query(params![proposal_id])?;
        Ok(rows.next()?.is_some())
    }

    pub fn latest_outgoing_proposal(&self, from: &str, to: &str) -> Result<Option<ProposalPayload>> {
        let mut stmt = self.conn.prepare(
            r#"SELECT proposal_id FROM proposal
               WHERE from_handle=?1 AND to_handle=?2
               ORDER BY created_at DESC
               LIMIT 1"#,
        )?;
        let mut rows = stmt.query(params![from, to])?;
        if let Some(r) = rows.next()? {
            let pid: String = r.get(0)?;
            Ok(self.get_proposal(&pid)?.map(|t| t.0))
        } else {
            Ok(None)
        }
    }

    pub fn list_outgoing_proposals(&self, from: &str) -> Result<Vec<ProposalPayload>> {
        let mut stmt = self.conn.prepare("SELECT proposal_id FROM proposal WHERE from_handle=?1 ORDER BY created_at DESC")?;
        let rows = stmt.query_map(params![from], |r| Ok(r.get::<_, String>(0)?))?;
        let mut out = vec![];
        for row in rows {
            let pid = row?;
            if let Some((p, _, _)) = self.get_proposal(&pid)? {
                out.push(p);
            }
        }
        Ok(out)
    }
}
