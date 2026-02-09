// `share` command implementation.
use anyhow::{anyhow, Result};
use chrono::Utc;
use qrcode::render::unicode;
use qrcode::QrCode;
use std::fs;
use std::path::PathBuf;

use crate::{crypto, ledger, models::LedgerEventKind, storage::Store, ui, x_integration};

fn proofs_dir(data_dir: &PathBuf) -> PathBuf {
    data_dir.join("proofs")
}

pub async fn run(store: &Store, data_dir: &PathBuf, tweet: bool) -> Result<()> {
    let (me, _pk, _sk, _created) =
        store.get_identity()?.ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    let bonds = store.get_bond_by_handle(&me)?;
    let (bond_id, token) = bonds
        .into_iter()
        .find(|(id, tok)| {
            let expired = Utc::now() > tok.payload.expires_at;
            !expired && store.is_revoked(id).ok().flatten().is_none()
        })
        .ok_or_else(|| anyhow!("No active S-tier bond found. F-tier cannot share Valentine proofs."))?;

    let proof_json = serde_json::to_string_pretty(&token)?;
    let proof_hash = crypto::hash_str(&proof_json);

    fs::create_dir_all(proofs_dir(data_dir))?;
    let proof_file = proofs_dir(data_dir).join(format!("{proof_hash}.json"));
    fs::write(&proof_file, &proof_json)?;

    let base = std::env::var("VZTP_VERIFIER_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".to_string());
    let base = base.trim().trim_end_matches('/').to_string();
    let gift_url = format!("{}/gift/{}", base, proof_hash);

    ui::heart("Proof generated. Receipts ready.");
    ui::info(&format!("Bond ID: {}", bond_id));
    ui::info(&format!("Proof hash: {}", proof_hash));
    ui::info(&format!("Saved token: {}", proof_file.display()));
    ui::info(&format!("Gift link (run `vztp verifier`): {}", gift_url));

    ui::info("QR (proof hash):");
    println!(
        "{}",
        QrCode::new(proof_hash.as_bytes())?
            .render::<unicode::Dense1x2>()
            .build()
    );
    ui::info("QR (gift link):");
    println!(
        "{}",
        QrCode::new(gift_url.as_bytes())?
            .render::<unicode::Dense1x2>()
            .build()
    );

    if tweet {
        // If X env vars aren't configured, don't fail the whole share flow.
        let access = match x_integration::ensure_user_token(store).await {
            Ok(t) => t,
            Err(e) => {
                ui::warn(&format!("X/Twitter not configured (skipping tweet): {}", e));
                return Ok(());
            }
        };

        let other = if token.payload.a_handle.eq_ignore_ascii_case(&me) {
            token.payload.b_handle.clone()
        } else {
            token.payload.a_handle.clone()
        };

        let prefix = &proof_hash[..std::cmp::min(16, proof_hash.len())];
        let mut tweet_text =
            format!("VZTP S-tier bond ACTIVE with {other}\nProof: {prefix}\nBond: {bond_id}\n<3");
        if let Ok(base) = std::env::var("VZTP_VERIFIER_URL") {
            let base = base.trim().trim_end_matches('/');
            if !base.is_empty() {
                tweet_text.push_str(&format!("\nVerify: {}/gift/{}", base, proof_hash));
            }
        }
        tweet_text.push_str("\n#VZTP #NoMutualSigNoVal");

        match x_integration::post_tweet(&access, &tweet_text).await {
            Ok(tweet_id) => {
                ledger::append_event(
                    data_dir,
                    LedgerEventKind::XPost,
                    serde_json::json!({
                        "tweet_id": tweet_id,
                        "bond_id": bond_id,
                        "proof_hash": proof_hash,
                        "proof_prefix": prefix,
                    }),
                )?;
                ui::ok(&format!("Posted to X. Tweet ID: {}", tweet_id));
            }
            Err(e) => {
                ui::warn(&format!("X post failed (keeping local proof): {}", e));
            }
        }
    }

    Ok(())
}
