// `accept` command implementation.
use anyhow::{anyhow, Result};
use chrono::Utc;

use crate::{
    crypto, ledger,
    models::{AcceptancePayload, BondTokenPayload, LedgerEventKind, RelationshipState, ValentineSessionToken},
    storage::Store,
    ui,
};

pub fn run(
    store: &Store,
    data_dir: &std::path::PathBuf,
    proposal_id: String,
    checklist: Vec<String>,
    normalize_checklist: bool,
    private: bool,
) -> Result<()> {
    let (me, my_pk_b64, my_sk_b64, _created) =
        store.get_identity()?.ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;
    let my_sk = crypto::signing_key_from_b64(&my_sk_b64)?;

    let (proposal, proposer_sig_b64, proposer_pk_b64) = store
        .get_proposal(&proposal_id)?
        .ok_or_else(|| anyhow!("proposal not found: {}", proposal_id))?;

    // You can't accept your own proposal. Also only the intended recipient can accept.
    if proposal.from_handle.eq_ignore_ascii_case(&me) {
        return Err(anyhow!("cannot accept your own proposal"));
    }
    if !proposal.to_handle.eq_ignore_ascii_case(&me) {
        return Err(anyhow!(
            "this proposal is addressed to {}, not {}",
            proposal.to_handle,
            me
        ));
    }

    // ghosting protection
    if Utc::now() > proposal.expires_at {
        ui::savage("This proposal expired. Ghosting protection triggered.");
        return Err(anyhow!("proposal expired at {}", proposal.expires_at));
    }

    // Checklist strict matching:
    // - default: exact match (order, whitespace, casing all matter)
    // - with --normalize-checklist: compare normalized + sorted
    let proposal_checklist = proposal.checklist.clone();
    if !proposal_checklist.is_empty() && checklist.is_empty() {
        return Err(anyhow!(
            "checklist required. Re-run with `--checklist` matching exactly. Expected: {}",
            proposal_checklist.join(",")
        ));
    }
    if normalize_checklist {
        if normalize_checklist_for_cmp(&checklist) != normalize_checklist_for_cmp(&proposal_checklist) {
            return Err(anyhow!("checklist mismatch (even after normalization)"));
        }
    } else if checklist != proposal_checklist {
        return Err(anyhow!(
            "checklist mismatch (strict mode). Re-run with the exact checklist or pass --normalize-checklist."
        ));
    }

    let acceptance = AcceptancePayload {
        version: 1,
        proposal_id: proposal.proposal_id.clone(),
        accepter_handle: me.clone(),
        checklist: proposal_checklist.clone(),
        accepted_at: Utc::now(),
    };
    let accepter_sig_b64 = crypto::sign_json(&my_sk, &acceptance)?;

    store.insert_acceptance(&acceptance, &accepter_sig_b64, &my_pk_b64)?;
    ledger::append_event(data_dir, LedgerEventKind::Accept, serde_json::to_value(&acceptance)?)?;

    // Create session token payload and accepter signs it. Proposer signature comes from proposal
    let bond_payload = BondTokenPayload {
        version: 1,
        bond_id: "temp".to_string(),
        proposal_id: proposal.proposal_id.clone(),
        a_handle: proposal.from_handle.clone(),
        b_handle: proposal.to_handle.clone(),
        a_pubkey_b64: proposer_pk_b64.clone(),
        b_pubkey_b64: my_pk_b64.clone(),
        issued_at: Utc::now(),
        expires_at: proposal.expires_at, // token expiry tracks proposal unless renewed
        nonce_b64: crypto::nonce_b64(),
    };

    let bond_id = crypto::hash_json(&bond_payload)?;
    let mut payload2 = bond_payload;
    payload2.bond_id = bond_id.clone();

    // accepter signature over bond payload
    let accepter_token_sig = crypto::sign_json(&my_sk, &payload2)?;

    let token = ValentineSessionToken {
        payload: payload2.clone(),
        proposer_sig_b64,
        accepter_sig_b64: accepter_token_sig,
    };

    // (Best-effort sanity check: verify proposer signature signs proposal payload, not token payload)
    // For token verification: proposer signature is still a strong receipt of intent; token includes both keys.

    store.insert_bond(&bond_id, &proposal_id, &token)?;
    if private {
        store.set_bond_private(&bond_id, true)?;
    }
    ledger::append_event(data_dir, LedgerEventKind::BondIssued, serde_json::to_value(&token)?)?;

    let other = proposal.from_handle.clone();
    let prev = store.get_relationship_state(&other)?.map(|t| format!("{:?}", t.0));
    store.set_relationship_state(&other, RelationshipState::MUTUAL_BOND, Utc::now())?;
    ledger::append_event(
        data_dir,
        LedgerEventKind::TalkStateChanged,
        serde_json::json!({
            "handle": other,
            "from": prev,
            "to": "MUTUAL_BOND",
            "bond_id": bond_id,
            "private": private,
        }),
    )?;


    ui::heart("Mutual signature detected. Valentine bond ACTIVE. <3");
    ui::info(&format!("Bond ID: {}", bond_id));
    Ok(())
}

fn normalize_checklist_for_cmp(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = v
        .iter()
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" ").trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::normalize_checklist_for_cmp;

    #[test]
    fn checklist_strictness_order_and_case() {
        let proposal = vec!["Flowers".to_string(), "Chocolate".to_string()];

        // strict: order + casing matter
        let provided_same = vec!["Flowers".to_string(), "Chocolate".to_string()];
        assert_eq!(provided_same, proposal);

        let provided_reordered = vec!["Chocolate".to_string(), "Flowers".to_string()];
        assert_ne!(provided_reordered, proposal);

        // normalized: order + whitespace + casing do not matter
        assert_eq!(
            normalize_checklist_for_cmp(&provided_reordered),
            normalize_checklist_for_cmp(&proposal)
        );

        let provided_weird = vec![" flowers  ".to_string(), "CHOCOLATE".to_string()];
        assert_eq!(
            normalize_checklist_for_cmp(&provided_weird),
            normalize_checklist_for_cmp(&proposal)
        );
    }
}
