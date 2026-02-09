// `flirt` command implementation.
use anyhow::{anyhow, Result};
use chrono::Utc;

use crate::{
    crypto, ledger,
    models::{InterestStatement, LedgerEventKind, RelationshipState},
    storage::Store,
    ui,
};

pub fn run(store: &Store, data_dir: &std::path::PathBuf, with_handle: String, message: String) -> Result<()> {
    let (me, _pk, sk_b64, _created) =
        store.get_identity()?.ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;
    let sk = crypto::signing_key_from_b64(&sk_b64)?;

    let stmt = InterestStatement {
        id: "temp".to_string(),
        from_handle: me.clone(),
        to_handle: with_handle.clone(),
        message: message.clone(),
        created_at: Utc::now(),
    };
    let id = crypto::hash_json(&stmt)?;
    let mut stmt2 = stmt;
    stmt2.id = id.clone();

    let sig = crypto::sign_json(&sk, &stmt2)?;

    store.insert_interest(&id, &stmt2.from_handle, &stmt2.to_handle, &stmt2.message, stmt2.created_at, &sig)?;

    ledger::append_event(data_dir, LedgerEventKind::Flirt, serde_json::to_value(&stmt2)?)?;

    let prev = store.get_relationship_state(&with_handle)?.map(|t| format!("{:?}", t.0));
    store.set_relationship_state(&with_handle, RelationshipState::TALKING, Utc::now())?;
    ledger::append_event(
        data_dir,
        LedgerEventKind::TalkStateChanged,
        serde_json::json!({
            "handle": with_handle,
            "from": prev,
            "to": "TALKING",
            "interest_id": id,
        }),
    )?;

    ui::ok(&format!("Flirt dispatched to {}", with_handle));
    ui::info("Status: TALKING STAGE (unilateral). No Valentine privileges.");
    Ok(())
}
