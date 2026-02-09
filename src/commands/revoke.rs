// `revoke` command implementation.
use anyhow::{anyhow, Result};
use chrono::Utc;
use qrcode::render::unicode;
use qrcode::QrCode;
use std::fs;

use crate::{
    crypto, ledger,
    models::{LedgerEventKind, RelationshipState, RevocationPayload},
    storage::Store,
    ui,
};

pub fn run(store: &Store, data_dir: &std::path::PathBuf, bond_id: String, reason: String, public: bool) -> Result<()> {
    let (me, pk_b64, sk_b64, _created) =
        store.get_identity()?.ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;
    let sk = crypto::signing_key_from_b64(&sk_b64)?;

    let payload = RevocationPayload {
        version: 1,
        bond_id: bond_id.clone(),
        revoked_by: me.clone(),
        reason: reason.clone(),
        revoked_at: Utc::now(),
        public,
    };
    let sig = crypto::sign_json(&sk, &payload)?;
    store.insert_revocation(&payload, &sig, &pk_b64)?;

    ledger::append_event(data_dir, LedgerEventKind::Revoke, serde_json::to_value(&payload)?)?;

    // Export a revocation proof JSON for linkable verification.
    let dir = data_dir.join("revocations");
    fs::create_dir_all(&dir).ok();
    let proof_path = dir.join(format!("{}.json", &bond_id));
    let proof_json = serde_json::to_string_pretty(&serde_json::json!({
        "payload": payload,
        "sig_b64": sig,
        "pubkey_b64": pk_b64,
    }))?;
    let _ = fs::write(&proof_path, &proof_json);
    let base =
        std::env::var("VZTP_VERIFIER_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".to_string());
    let base = base.trim().trim_end_matches('/');
    let revoke_url = format!("{}/revoke/{}", base, &bond_id);

    if let Some(tok) = store.get_bond(&bond_id)? {
        let other = if tok.payload.a_handle.eq_ignore_ascii_case(&me) {
            tok.payload.b_handle.clone()
        } else {
            tok.payload.a_handle.clone()
        };
        let prev = store.get_relationship_state(&other)?.map(|t| format!("{:?}", t.0));
        store.set_relationship_state(&other, RelationshipState::REVOKED, Utc::now())?;
        ledger::append_event(
            data_dir,
            LedgerEventKind::TalkStateChanged,
            serde_json::json!({
                "handle": other,
                "from": prev,
                "to": "REVOKED",
                "bond_id": bond_id,
                "public": public,
            }),
        )?;
    }

    ui::savage("Valentine privileges revoked.");
    ui::info(&format!("Reason: {}", reason));
    ui::info(&format!("Revocation link (run `vztp verifier`): {}", revoke_url));
    ui::info(&format!("Saved revocation: {}", proof_path.display()));
    ui::info("QR (revocation link):");
    println!(
        "{}",
        QrCode::new(revoke_url.as_bytes())?
            .render::<unicode::Dense1x2>()
            .build()
    );
    Ok(())
}
