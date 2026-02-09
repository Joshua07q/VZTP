// `talk` command implementation: explicitly mark a relationship as "talking stage".
use anyhow::{anyhow, Result};
use chrono::Utc;

use crate::{
    ledger,
    models::{LedgerEventKind, RelationshipState},
    storage::Store,
    ui,
};

pub fn run(store: &Store, data_dir: &std::path::PathBuf, with_handle: String) -> Result<()> {
    store
        .get_identity()?
        .ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    let prev = store.get_relationship_state(&with_handle)?.map(|t| format!("{:?}", t.0));
    store.set_relationship_state(&with_handle, RelationshipState::TALKING, Utc::now())?;
    ledger::append_event(
        data_dir,
        LedgerEventKind::TalkStateChanged,
        serde_json::json!({
            "handle": with_handle,
            "from": prev,
            "to": "TALKING",
            "reason": "talk",
        }),
    )?;

    ui::ok("Talking stage armed (metadata only).");
    ui::info("Reminder: vibes are not mutual signatures.");
    Ok(())
}

