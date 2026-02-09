// `status` command implementation.
use anyhow::{anyhow, Result};
use chrono::{Duration, Utc};
use std::path::PathBuf;

use crate::{
    ledger,
    models::{LedgerEventKind, RelationshipState},
    storage::Store,
    ui,
};

pub fn run(store: &Store, data_dir: &PathBuf, handle: Option<String>) -> Result<()> {
    let (me, _pk, _sk, _created) =
        store.get_identity()?.ok_or_else(|| anyhow!("run `vztp init <HANDLE>` first"))?;

    if let Some(h) = handle {
        status_for_handle(store, data_dir, &me, &h)?;
        return Ok(());
    }

    // Summary mode: list known relationship states.
    let rels = store.list_relationship_states()?;
    if rels.is_empty() {
        ui::savage("No relationship state recorded. Try `vztp flirt`, `vztp talk`, or `vztp propose`.");
        return Ok(());
    }

    ui::divider();
    ui::info("Relationship states (local, opt-in):");
    for (h, st, at) in rels {
        println!("{:<18} {:<12} {}", h, format!("{:?}", st), at);
    }
    ui::divider();
    Ok(())
}

fn status_for_handle(store: &Store, data_dir: &PathBuf, me: &str, other: &str) -> Result<()> {
    let now = Utc::now();

    // Mutual bond check.
    let bonds = store.get_bond_by_handle(me)?;
    for (bond_id, tok) in &bonds {
        let is_pair =
            (tok.payload.a_handle.eq_ignore_ascii_case(me) && tok.payload.b_handle.eq_ignore_ascii_case(other)) ||
            (tok.payload.b_handle.eq_ignore_ascii_case(me) && tok.payload.a_handle.eq_ignore_ascii_case(other));
        if !is_pair {
            continue;
        }

        let revoked = store.is_revoked(bond_id)?.is_some();
        let expired = now > tok.payload.expires_at;
        let new_state = if revoked {
            RelationshipState::REVOKED
        } else if expired {
            RelationshipState::EXPIRED
        } else {
            RelationshipState::MUTUAL_BOND
        };
        store.set_relationship_state(other, new_state, now)?;

        ui::divider();
        match new_state {
            RelationshipState::MUTUAL_BOND => {
                if tok.payload.expires_at - now <= Duration::hours(24) {
                    ui::warn(&format!("A-TIER ACTIVE with {other}: bond expires within 24h."));
                } else if store.is_bond_private(bond_id)? {
                    ui::info(&format!("B-TIER ACTIVE with {other}: bond is private locally."));
                } else {
                    ui::heart(&format!("S-TIER ACTIVE with {other}: mutual bond verified."));
                }
            }
            RelationshipState::REVOKED => ui::fail(&format!("REVOKED with {other}: bond {bond_id}.")),
            RelationshipState::EXPIRED => ui::warn(&format!("EXPIRED with {other}: bond {bond_id}.")),
            _ => {}
        }
        ui::info(&format!("Bond ID: {}", bond_id));
        ui::info(&format!("Expires: {}", tok.payload.expires_at));
        ui::divider();
        return Ok(());
    }

    // Outgoing proposal check.
    if let Some(p) = store.latest_outgoing_proposal(me, other)? {
        if !store.has_acceptance(&p.proposal_id)? {
            if now > p.expires_at {
                // Ghosted: proposal expired and no acceptance.
                ghost_proposal(store, data_dir, &p.proposal_id, other, p.expires_at)?;
                ui::savage(&format!(
                    "GHOSTED by {other}: proposal {} expired at {}.",
                    p.proposal_id, p.expires_at
                ));
                return Ok(());
            }

            store.set_relationship_state(other, RelationshipState::PROPOSED, now)?;
            ui::warn(&format!(
                "PROPOSED to {other}: awaiting countersign (expires {}).",
                p.expires_at
            ));
            return Ok(());
        }
    }

    // Fall back to stored relationship_state.
    if let Some((st, at)) = store.get_relationship_state(other)? {
        ui::divider();
        match st {
            RelationshipState::TALKING => ui::ok(&format!("TALKING with {other} (since {at}).")),
            RelationshipState::PROPOSED => ui::warn(&format!("PROPOSED to {other} (since {at}).")),
            RelationshipState::GHOSTED => ui::savage(&format!("GHOSTED by {other} (since {at}).")),
            RelationshipState::EXPIRED => ui::warn(&format!("EXPIRED with {other} (since {at}).")),
            RelationshipState::REVOKED => ui::fail(&format!("REVOKED with {other} (since {at}).")),
            RelationshipState::MUTUAL_BOND => ui::heart(&format!("MUTUAL_BOND with {other} (since {at}).")),
        }
        ui::divider();
        return Ok(());
    }

    ui::savage("No relationship state found. This is vibes-only territory.");
    Ok(())
}

fn ghost_proposal(
    store: &Store,
    data_dir: &PathBuf,
    proposal_id: &str,
    other: &str,
    expires_at: chrono::DateTime<Utc>,
) -> Result<()> {
    let now = Utc::now();
    let prev_state = store.get_relationship_state(other)?;
    if prev_state.as_ref().map(|t| t.0) == Some(RelationshipState::GHOSTED) {
        return Ok(());
    }
    let prev = prev_state.map(|t| format!("{:?}", t.0));
    store.set_relationship_state(other, RelationshipState::GHOSTED, now)?;

    ledger::append_event(
        data_dir,
        LedgerEventKind::ProposalExpired,
        serde_json::json!({ "proposal_id": proposal_id, "handle": other, "expires_at": expires_at.to_rfc3339() }),
    )?;
    ledger::append_event(
        data_dir,
        LedgerEventKind::TalkStateChanged,
        serde_json::json!({ "handle": other, "from": prev, "to": "GHOSTED", "proposal_id": proposal_id }),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::run;
    use crate::{crypto, models::{ProposalPayload, RelationshipState}, storage::Store};
    use chrono::{Duration, Utc};
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn uniq(s: &str) -> String {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("{}_{}_{}", s, std::process::id(), n)
    }

    #[test]
    fn expired_outgoing_proposal_becomes_ghosted() {
        let dd = std::env::temp_dir().join(uniq("vztp_dd"));
        std::fs::create_dir_all(&dd).unwrap();

        let db = dd.join("vztp_test.sqlite");
        let store = Store::open(&db).unwrap();

        let (sk, vk) = crypto::generate_keypair();
        let pk_b64 = crypto::pubkey_b64(&vk);
        let seed_b64 = crypto::secret_seed_b64(&sk);

        let me = "@me".to_string();
        let other = "@them".to_string();
        store.set_identity(&me, &pk_b64, &seed_b64, Utc::now()).unwrap();

        let created_at = Utc::now() - Duration::days(15);
        let expires_at = Utc::now() - Duration::days(1);
        let p = ProposalPayload {
            version: 1,
            proposal_type: "valentine".to_string(),
            proposal_id: "temp".to_string(),
            from_handle: me.clone(),
            to_handle: other.clone(),
            checklist: vec![],
            created_at,
            expires_at,
        };
        let pid = crypto::hash_json(&p).unwrap();
        let mut p2 = p;
        p2.proposal_id = pid.clone();
        let sig = crypto::sign_json(&sk, &p2).unwrap();
        store.insert_proposal(&p2, &sig, &pk_b64).unwrap();

        run(&store, &dd, Some(other.clone())).unwrap();

        let st = store.get_relationship_state(&other).unwrap().unwrap().0;
        assert_eq!(st, RelationshipState::GHOSTED);

        // best-effort cleanup
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(PathBuf::from(format!("{}-wal", db.display())));
        let _ = std::fs::remove_file(PathBuf::from(format!("{}-shm", db.display())));
        let _ = std::fs::remove_dir_all(&dd);
    }
}
