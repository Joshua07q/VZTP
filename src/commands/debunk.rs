// `debunk` command implementation.
use anyhow::{anyhow, Result};

use crate::{storage::Store, ui};

pub fn run(store: &Store, claimer: String) -> Result<()> {
    store
        .get_identity()?
        .ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    let bonds = store.get_bond_by_handle(&claimer)?;
    if bonds.is_empty() {
        ui::savage(&format!("Debunk complete: {} has ZERO mutual receipts. One-sided claim destroyed.", claimer));
        ui::info("Verdict: TALKING STAGE or DELUSION. No Valentine privileges.");
        return Ok(());
    }

    ui::warn("Found bonds on record. Debunk aborted (for fairness).");
    ui::info("If they still lie, that's social engineering -- not love.");
    Ok(())
}
