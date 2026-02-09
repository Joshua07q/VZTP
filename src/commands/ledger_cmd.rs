// `ledger` command implementation.
use anyhow::Result;

use crate::{ledger, ui};

pub fn run(data_dir: &std::path::PathBuf, all: bool) -> Result<()> {
    let events = ledger::read_events(data_dir)?;
    if events.is_empty() {
        ui::warn("Ledger empty. No receipts yet.");
        return Ok(());
    }

    ui::divider();
    for e in events {
        if !all {
            // default: show only key events
            let k = format!("{:?}", e.kind);
            if !matches!(k.as_str(), "Init" | "Propose" | "Accept" | "BondIssued" | "Revoke" | "XPost") {
                continue;
            }
        }
        println!("{} {:?} {}", e.created_at, e.kind, e.id);
    }
    ui::divider();
    Ok(())
}
