// Ledger read/write and append-only guarantees.
use anyhow::{Context, Result};
use chrono::Utc;
use std::{fs, path::PathBuf};

use crate::{crypto, models::LedgerEvent, models::LedgerEventKind};

pub fn ledger_path(data_dir: &PathBuf) -> PathBuf {
    data_dir.join("ledger.jsonl")
}

pub fn append_event(data_dir: &PathBuf, kind: LedgerEventKind, body: serde_json::Value) -> Result<String> {
    fs::create_dir_all(data_dir).context("failed to create data dir")?;
    let evt = LedgerEvent {
        id: crypto::hash_json(&body)?,
        kind,
        created_at: Utc::now(),
        body,
    };
    let line = serde_json::to_string(&evt)? + "\n";
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(ledger_path(data_dir))?
        .write_all(line.as_bytes())
        .context("failed to append ledger event")?;
    Ok(evt.id)
}

use std::io::Write;

pub fn read_events(data_dir: &PathBuf) -> Result<Vec<LedgerEvent>> {
    let p = ledger_path(data_dir);
    if !p.exists() {
        return Ok(vec![]);
    }
    let content = fs::read_to_string(p)?;
    let mut out = Vec::new();
    for line in content.lines() {
        if line.trim().is_empty() { continue; }
        out.push(serde_json::from_str(line)?);
    }
    Ok(out)
}
