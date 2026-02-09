// `propose` command implementation.
use anyhow::{anyhow, Result};
use chrono::{DateTime, Duration, Utc};

use crate::{
    crypto, ledger,
    models::{LedgerEventKind, ProposalPayload, RelationshipState},
    storage::Store,
    ui,
};

pub fn run(
    store: &Store,
    data_dir: &std::path::PathBuf,
    to_handle: String,
    proposal_type: String,
    expiry: Option<String>,
    checklist: Vec<String>,
) -> Result<()> {
    let (me, pk_b64, sk_b64, _created) =
        store.get_identity()?.ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;
    let sk = crypto::signing_key_from_b64(&sk_b64)?;

    let created_at = Utc::now();
    let expires_at = if let Some(e) = expiry {
        DateTime::parse_from_rfc3339(&(e + "T00:00:00Z"))?.with_timezone(&Utc)
    } else {
        created_at + Duration::days(store.ghost_days()?)
    };

    validate_checklist(&checklist)?;

    let base = ProposalPayload {
        version: 1,
        proposal_type,
        proposal_id: "temp".to_string(),
        from_handle: me.clone(),
        to_handle: to_handle.clone(),
        // Strict by default: preserve order, casing, and whitespace exactly as provided.
        checklist,
        created_at,
        expires_at,
    };
    let proposal_id = crypto::hash_json(&base)?;
    let mut p = base;
    p.proposal_id = proposal_id.clone();

    let sig = crypto::sign_json(&sk, &p)?;

    store.insert_proposal(&p, &sig, &pk_b64)?;
    ledger::append_event(data_dir, LedgerEventKind::Propose, serde_json::to_value(&p)?)?;

    let prev = store.get_relationship_state(&to_handle)?.map(|t| format!("{:?}", t.0));
    store.set_relationship_state(&to_handle, RelationshipState::PROPOSED, Utc::now())?;
    ledger::append_event(
        data_dir,
        LedgerEventKind::TalkStateChanged,
        serde_json::json!({
            "handle": to_handle,
            "from": prev,
            "to": "PROPOSED",
            "proposal_id": proposal_id,
        }),
    )?;

    ui::heart("Proposal minted.");
    ui::info(&format!("Proposal ID: {}", proposal_id));
    ui::info("If they dont countersign, its not love  its fanfiction.");
    Ok(())
}

fn validate_checklist(v: &[String]) -> Result<()> {
    if v.is_empty() {
        return Err(anyhow!("checklist cannot be empty"));
    }
    for (i, s) in v.iter().enumerate() {
        if s.trim().is_empty() {
            return Err(anyhow!("checklist item {} is empty/whitespace", i + 1));
        }
    }
    Ok(())
}
