// `init` command implementation.
use anyhow::Result;
use chrono::Utc;

use crate::{crypto, ledger, models::LedgerEventKind, storage::Store, ui};

pub fn run(store: &Store, data_dir: &std::path::PathBuf, handle: String) -> Result<()> {
    let (sk, vk) = crypto::generate_keypair();
    let pk_b64 = crypto::pubkey_b64(&vk);
    let seed_b64 = crypto::secret_seed_b64(&sk);

    store.set_identity(&handle, &pk_b64, &seed_b64, Utc::now())?;

    ledger::append_event(
        data_dir,
        LedgerEventKind::Init,
        serde_json::json!({ "handle": handle, "pubkey_b64": pk_b64 }),
    )?;

    ui::ok("Identity forged. Heart secured.");
    ui::info("Reminder: no mutual signature, no Valentine.");
    Ok(())
}
