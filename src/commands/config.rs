// `config` command implementation.
use anyhow::{anyhow, Result};
use chrono::Utc;

use crate::{storage::Store, ui};

pub fn show(store: &Store) -> Result<()> {
    store
        .get_identity()?
        .ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    ui::divider();
    ui::info("Local config (SQLite):");

    let ghost_days = store.ghost_days()?;
    println!("ghost_days = {}", ghost_days);
    ui::divider();
    Ok(())
}

pub fn set(store: &Store, key: String, value: String) -> Result<()> {
    store
        .get_identity()?
        .ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    // Only allow known keys for now.
    match key.as_str() {
        "ghost_days" => {
            let parsed: i64 = value
                .trim()
                .parse()
                .map_err(|_| anyhow!("ghost_days must be an integer"))?;
            if parsed <= 0 || parsed > 3650 {
                return Err(anyhow!("ghost_days out of range (1..=3650)"));
            }
            store.set_config("ghost_days", &parsed.to_string(), Utc::now())?;
            ui::ok(&format!("Set ghost_days = {}", parsed));
            Ok(())
        }
        _ => Err(anyhow!("unknown config key: {}", key)),
    }
}

