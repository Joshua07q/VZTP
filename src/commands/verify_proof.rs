// `verify-proof` command implementation (offline verification).
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use std::path::PathBuf;

use crate::{crypto, models::ValentineSessionToken, storage::Store, ui};

pub fn run(store: &Store, file: PathBuf) -> Result<()> {
    store
        .get_identity()?
        .ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    let token_json =
        std::fs::read_to_string(&file).with_context(|| format!("failed to read {}", file.display()))?;
    let token: ValentineSessionToken =
        serde_json::from_str(&token_json).context("invalid token JSON")?;

    let payload = &token.payload;
    let a_pk = crypto::verifying_key_from_b64(&payload.a_pubkey_b64)?;
    let b_pk = crypto::verifying_key_from_b64(&payload.b_pubkey_b64)?;
    crypto::verify_json(&a_pk, &token.proposer_sig_b64, payload)
        .context("proposer signature invalid")?;
    crypto::verify_json(&b_pk, &token.accepter_sig_b64, payload)
        .context("accepter signature invalid")?;

    let expired = Utc::now() > payload.expires_at;
    let revoked = store.is_revoked(&payload.bond_id)?.is_some();

    ui::divider();
    if revoked {
        ui::fail("INVALID: bond revoked.");
    } else if expired {
        ui::warn("EXPIRED: signatures valid but token expired.");
    } else {
        ui::heart("VALID: mutual bond confirmed. <3");
    }
    ui::info(&format!("Bond: {}", payload.bond_id));
    ui::info(&format!("A: {} | B: {}", payload.a_handle, payload.b_handle));
    ui::info(&format!("Issued: {}", payload.issued_at));
    ui::info(&format!("Expires: {}", payload.expires_at));
    ui::divider();
    Ok(())
}
