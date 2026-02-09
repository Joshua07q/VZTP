// `valentines` command implementation: compute overall Valentine status.
use anyhow::{anyhow, Result};
use chrono::{Duration, Utc};
use std::path::PathBuf;

use crate::{
    ledger,
    models::{LedgerEventKind, RelationshipState},
    storage::Store,
    ui,
};

pub fn run(store: &Store, data_dir: &PathBuf) -> Result<()> {
    let (me, _pk, _sk, _created) =
        store.get_identity()?.ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    let now = Utc::now();
    let bonds = store.get_bond_by_handle(&me)?;
    let outgoing = store.list_outgoing_proposals(&me)?;

    let mut s_active = 0;
    let mut a_expiring = 0;
    let mut b_private = 0;
    let mut expired = 0;
    let mut revoked = 0;
    let mut ghosted = 0;

    for (bond_id, token) in &bonds {
        if store.is_revoked(bond_id)?.is_some() {
            revoked += 1;
            continue;
        }
        if now > token.payload.expires_at {
            expired += 1;
            continue;
        }
        if store.is_bond_private(bond_id)? {
            b_private += 1;
            continue;
        }
        if token.payload.expires_at - now <= Duration::hours(24) {
            a_expiring += 1;
            continue;
        }
        s_active += 1;
    }

    for p in outgoing {
        if store.has_acceptance(&p.proposal_id)? {
            continue;
        }
        if now > p.expires_at {
            ghosted += 1;
            // Mark relationship state + log a ledger marker.
            let other = p.to_handle.clone();
            let prev_state = store.get_relationship_state(&other)?;
            if prev_state.as_ref().map(|t| t.0) != Some(RelationshipState::GHOSTED) {
                let prev = prev_state.map(|t| format!("{:?}", t.0));
                store.set_relationship_state(&other, RelationshipState::GHOSTED, now)?;
                ledger::append_event(
                    data_dir,
                    LedgerEventKind::ProposalExpired,
                    serde_json::json!({ "proposal_id": p.proposal_id, "handle": other, "expires_at": p.expires_at.to_rfc3339() }),
                )?;
                ledger::append_event(
                    data_dir,
                    LedgerEventKind::TalkStateChanged,
                    serde_json::json!({ "handle": p.to_handle, "from": prev, "to": "GHOSTED", "proposal_id": p.proposal_id }),
                )?;
            }
        }
    }

    ui::divider();
    ui::info("Valentine status scan (local-only):");

    if s_active > 0 {
        ui::heart(&format!("S-TIER ACTIVE  ({} active bond(s))", s_active));
        ui::info("Verdict: mutual signatures present. Not vibes-only.");
    } else if a_expiring > 0 {
        ui::warn(&format!("A-TIER WARNING  ({} bond(s) expiring within 24h)", a_expiring));
        ui::info("Verdict: renew the token or accept the timeout.");
    } else if b_private > 0 {
        ui::info(&format!("B-TIER PRIVATE  ({} private mutual bond(s))", b_private));
        ui::info("Verdict: valid love, low broadcast.");
    } else {
        ui::savage("F-TIER  (no active mutual bond)");
        if ghosted > 0 {
            ui::savage(&format!("Ghosted: {}", ghosted));
        }
        if revoked > 0 {
            ui::savage(&format!("Revoked: {}", revoked));
        }
        if expired > 0 {
            ui::savage(&format!("Expired: {}", expired));
        }
        ui::info("Verdict: talking stage / ghosted / expired / revoked. Not Valentine-compliant.");
    }

    ui::divider();
    Ok(())
}
