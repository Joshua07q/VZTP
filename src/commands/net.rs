// `net` command group: NetLove metadata tooling (opt-in, local-only).
use anyhow::{anyhow, Result};
use chrono::Utc;
use std::path::PathBuf;

use crate::{ledger, models::LedgerEventKind, storage::Store, ui};

pub fn devices() -> Result<()> {
    crate::netlove::devices()
}

pub fn capture(
    store: &Store,
    data_dir: &PathBuf,
    iface: String,
    seconds: u64,
    filter: Option<String>,
    out: Option<PathBuf>,
    i_know: bool,
) -> Result<()> {
    store
        .get_identity()?
        .ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    if !i_know {
        return Err(anyhow!(
            "refusing to capture without explicit consent. Re-run with `--i-know-what-im-doing`."
        ));
    }

    let started_at = Utc::now();
    let session_id = crate::crypto::hash_str(&format!(
        "{}|{}|{}|{}",
        iface,
        seconds,
        filter.clone().unwrap_or_default(),
        started_at.to_rfc3339()
    ));

    let out_s = out.as_ref().map(|p| p.display().to_string());
    store.net_session_start(&session_id, &iface, started_at, out_s.as_deref())?;

    ledger::append_event(
        data_dir,
        LedgerEventKind::NetCaptureStarted,
        serde_json::json!({ "session_id": session_id, "iface": iface, "started_at": started_at.to_rfc3339(), "seconds": seconds, "filter": filter, "out": out.as_ref().map(|p| p.display().to_string()) }),
    )?;

    crate::netlove::capture(iface.clone(), seconds, filter.clone(), out.clone(), i_know)?;

    let ended_at = Utc::now();
    store.net_session_end(&session_id, ended_at, out_s.as_deref())?;
    ledger::append_event(
        data_dir,
        LedgerEventKind::NetCaptureEnded,
        serde_json::json!({ "session_id": session_id, "ended_at": ended_at.to_rfc3339() }),
    )?;

    ui::ok("NetLove capture complete.");
    Ok(())
}

pub fn analyze(store: &Store, data_dir: &PathBuf, pcap: PathBuf) -> Result<()> {
    store
        .get_identity()?
        .ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    let stats = crate::netlove::analyze(pcap.clone())?;
    let session_id =
        crate::crypto::hash_str(&format!("analyze|{}|{}", pcap.display(), Utc::now().to_rfc3339()));
    let pcap_s = pcap.display().to_string();
    let now = Utc::now();
    store.net_session_start(&session_id, "offline", now, Some(&pcap_s))?;
    store.net_session_set_stats(&session_id, &stats.to_string())?;
    store.net_session_end(&session_id, now, Some(&pcap_s))?;
    ledger::append_event(
        data_dir,
        LedgerEventKind::NetAnalysisComputed,
        serde_json::json!({ "session_id": session_id, "pcap": pcap.display().to_string(), "stats": stats }),
    )?;
    Ok(())
}

pub fn guard(mode: String, rule: String, yes: bool) -> Result<()> {
    crate::netlove::guard(mode, rule, yes)
}
