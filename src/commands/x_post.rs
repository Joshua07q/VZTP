// `x-post` command implementation.
use anyhow::{anyhow, Context, Result};
use chrono::Utc;

use crate::{crypto, ledger, models::LedgerEventKind, storage::Store, ui, x_integration};

pub async fn run(store: &Store, data_dir: &std::path::PathBuf, bond_id: String, revoke: bool) -> Result<()> {
    let (me, _pk, _sk, _created) =
        store.get_identity()?.ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    let access = x_integration::ensure_user_token(store).await?;

    if revoke {
        let rev = store
            .is_revoked(&bond_id)?
            .ok_or_else(|| anyhow!("bond is not revoked (no revocation record found)"))?;
        let (revoked_by, reason, revoked_at) = rev;
        let text = format!(
            "VZTP bond REVOKED\nBond: {bond}\nBy: {by}\nAt: {at}\nReason: {reason}\n#VZTP #NoMutualSigNoVal",
            bond = bond_id,
            by = revoked_by,
            at = revoked_at,
            reason = reason
        );

        let tweet_id = x_integration::post_tweet(&access, &text)
            .await
            .context("X post failed")?;
        ledger::append_event(
            data_dir,
            LedgerEventKind::XPost,
            serde_json::json!({ "tweet_id": tweet_id, "bond_id": bond_id, "kind": "revoke" }),
        )?;
        ui::ok("Posted revocation to X.");
        return Ok(());
    }

    let token = store
        .get_bond(&bond_id)?
        .ok_or_else(|| anyhow!("bond not found: {}", bond_id))?;
    let other = if token.payload.a_handle.eq_ignore_ascii_case(&me) {
        token.payload.b_handle.clone()
    } else {
        token.payload.a_handle.clone()
    };

    let proof_json = serde_json::to_string_pretty(&token)?;
    let proof_hash = crypto::hash_str(&proof_json);
    let prefix = &proof_hash[..std::cmp::min(16, proof_hash.len())];

    let mut text = format!(
        "VZTP S-tier bond ACTIVE with {other}\nProof: {prefix}\nBond: {bond}\n#VZTP #NoMutualSigNoVal",
        other = other,
        prefix = prefix,
        bond = bond_id
    );

    if let Ok(base) = std::env::var("VZTP_VERIFIER_URL") {
        let base = base.trim().trim_end_matches('/');
        if !base.is_empty() {
            text.push_str(&format!("\nVerify: {}/gift/{}", base, proof_hash));
        }
    }

    let tweet_id = x_integration::post_tweet(&access, &text)
        .await
        .context("X post failed")?;
    ledger::append_event(
        data_dir,
        LedgerEventKind::XPost,
        serde_json::json!({ "tweet_id": tweet_id, "bond_id": bond_id, "proof_hash": proof_hash, "kind": "bond", "at": Utc::now().to_rfc3339() }),
    )?;
    ui::ok("Posted bond receipt to X.");
    Ok(())
}
