// `access` command implementation: Valentine access tier list.
use anyhow::{anyhow, Result};
use chrono::{Duration, Utc};
use std::collections::BTreeSet;

use crate::{
    models::RelationshipState,
    storage::Store,
    ui,
};

pub fn run(store: &Store) -> Result<()> {
    let (me, _pk, _sk, _created) =
        store.get_identity()?.ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    let now = Utc::now();
    let bonds_me = store.get_bond_by_handle(&me)?;
    let rels = store.list_relationship_states()?;
    let outgoing = store.list_outgoing_proposals(&me)?;

    let mut handles = BTreeSet::<String>::new();
    for (h, _st, _at) in &rels {
        handles.insert(h.clone());
    }
    for p in &outgoing {
        handles.insert(p.to_handle.clone());
    }
    for (_bond_id, tok) in &bonds_me {
        let other = if tok.payload.a_handle.eq_ignore_ascii_case(&me) {
            tok.payload.b_handle.clone()
        } else {
            tok.payload.a_handle.clone()
        };
        handles.insert(other);
    }

    ui::divider();
    ui::info("Valentine Access Tier List (deterministic, auditable, a little cruel):");

    if handles.is_empty() {
        ui::savage("F-TIER: no relationships on record. Copium-free, but lonely.");
        ui::divider();
        return Ok(());
    }

    // Print per-handle tier.
    for h in handles {
        let tier = tier_for_handle(store, &me, &h, now, &bonds_me, &rels, &outgoing)?;
        match tier.as_str() {
            "S" => ui::heart(&format!("S-TIER with {h}: valid, unrevoked, unexpired mutual bond.")),
            "A" => ui::warn(&format!("A-TIER with {h}: bond is valid but expires within 24h (renewal window).")),
            "B" => ui::info(&format!("B-TIER with {h}: mutual bond is marked private/hidden locally.")),
            _ => ui::savage(&format!("F-TIER with {h}: no active mutual bond (talking/ghosted/expired/revoked).")),
        }
    }

    ui::divider();
    Ok(())
}

fn tier_for_handle(
    store: &Store,
    me: &str,
    other: &str,
    now: chrono::DateTime<Utc>,
    bonds_me: &[(String, crate::models::ValentineSessionToken)],
    rels: &[(String, RelationshipState, String)],
    outgoing: &[crate::models::ProposalPayload],
) -> Result<String> {
    // Mutual bond wins.
    for (bond_id, tok) in bonds_me {
        let is_pair =
            (tok.payload.a_handle.eq_ignore_ascii_case(me) && tok.payload.b_handle.eq_ignore_ascii_case(other)) ||
            (tok.payload.b_handle.eq_ignore_ascii_case(me) && tok.payload.a_handle.eq_ignore_ascii_case(other));
        if !is_pair {
            continue;
        }
        if store.is_revoked(bond_id)?.is_some() {
            return Ok("F".to_string());
        }
        if now > tok.payload.expires_at {
            return Ok("F".to_string());
        }
        if store.is_bond_private(bond_id)? {
            return Ok("B".to_string());
        }
        if tok.payload.expires_at - now <= Duration::hours(24) {
            return Ok("A".to_string());
        }
        return Ok("S".to_string());
    }

    // Outgoing proposal state.
    if let Some(p) = outgoing.iter().find(|p| p.to_handle.eq_ignore_ascii_case(other)) {
        if !store.has_acceptance(&p.proposal_id)? {
            if now > p.expires_at {
                return Ok("F".to_string());
            }
            return Ok("F".to_string());
        }
    }

    // Relationship table hints.
    if let Some((_h, st, _at)) = rels.iter().find(|(h, _st, _at)| h.eq_ignore_ascii_case(other)) {
        match st {
            RelationshipState::MUTUAL_BOND => return Ok("S".to_string()),
            RelationshipState::PROPOSED => return Ok("F".to_string()),
            RelationshipState::TALKING => return Ok("F".to_string()),
            RelationshipState::GHOSTED => return Ok("F".to_string()),
            RelationshipState::EXPIRED => return Ok("F".to_string()),
            RelationshipState::REVOKED => return Ok("F".to_string()),
        }
    }

    Ok("F".to_string())
}

