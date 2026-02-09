// `export-proof` command implementation.
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use std::path::PathBuf;

use crate::{crypto, ledger, models::LedgerEventKind, storage::Store, ui};

pub fn run(store: &Store, data_dir: &PathBuf, bond_id: Option<String>, latest: bool, out: PathBuf) -> Result<()> {
    let (me, _pk, _sk, _created) =
        store.get_identity()?.ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    let (chosen_id, token) = if latest {
        latest_bond(store, &me)?
    } else if let Some(id) = bond_id {
        let token = store
            .get_bond(&id)?
            .ok_or_else(|| anyhow!("bond not found: {}", id))?;
        (id, token)
    } else {
        return Err(anyhow!("provide <bond-id> or use --latest"));
    };

    let json = serde_json::to_string_pretty(&token)?;
    std::fs::write(&out, &json).with_context(|| format!("failed to write {}", out.display()))?;

    let proof_hash = crypto::hash_str(&json);
    ledger::append_event(
        data_dir,
        LedgerEventKind::ProofExported,
        serde_json::json!({
            "bond_id": chosen_id,
            "out": out.display().to_string(),
            "proof_hash": proof_hash,
        }),
    )?;

    ui::ok("Proof exported.");
    ui::info(&format!("Out: {}", out.display()));
    ui::info(&format!("Proof hash: {}", proof_hash));
    Ok(())
}

fn latest_bond(store: &Store, handle: &str) -> Result<(String, crate::models::ValentineSessionToken)> {
    let bonds = store.get_bond_by_handle(handle)?;
    let mut best: Option<(String, DateTime<Utc>, crate::models::ValentineSessionToken)> = None;
    for (bond_id, token) in bonds {
        let t = token.payload.issued_at;
        if best.as_ref().map(|b| t > b.1).unwrap_or(true) {
            best = Some((bond_id, t, token));
        }
    }
    best.map(|(id, _t, tok)| (id, tok))
        .ok_or_else(|| anyhow!("no bonds found"))
}

