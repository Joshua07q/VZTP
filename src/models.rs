// Domain models for VZTP entities.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const APP_NAME: &str = "vztp";
pub const DEFAULT_GHOST_DAYS: i64 = 14;

#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RelationshipState {
    TALKING,
    PROPOSED,
    MUTUAL_BOND,
    GHOSTED,
    EXPIRED,
    REVOKED,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)] // Reserved for future storage/API shaping.
pub struct Identity {
    pub handle: String, // @you
    pub pubkey_b64: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)] // Reserved for future signed payload transport.
pub struct SignedBlob {
    pub payload_json: String,
    pub sig_b64: String,
    pub pubkey_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterestStatement {
    pub id: String, // hash
    pub from_handle: String,
    pub to_handle: String,
    pub message: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalPayload {
    pub version: u32,
    pub proposal_type: String, // valentine
    pub proposal_id: String,   // hash
    pub from_handle: String,
    pub to_handle: String,
    pub checklist: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptancePayload {
    pub version: u32,
    pub proposal_id: String,
    pub accepter_handle: String,
    pub checklist: Vec<String>,
    pub accepted_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BondTokenPayload {
    pub version: u32,
    pub bond_id: String, // hash
    pub proposal_id: String,
    pub a_handle: String,
    pub b_handle: String,
    pub a_pubkey_b64: String,
    pub b_pubkey_b64: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub nonce_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValentineSessionToken {
    pub payload: BondTokenPayload,
    pub proposer_sig_b64: String,
    pub accepter_sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationPayload {
    pub version: u32,
    pub bond_id: String,
    pub revoked_by: String,
    pub reason: String,
    pub revoked_at: DateTime<Utc>,
    pub public: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LedgerEventKind {
    Init,
    Flirt,
    TalkStateChanged,
    Propose,
    ProposalExpired,
    Accept,
    BondIssued,
    Revoke,
    ProofExported,
    XPost,
    NetCaptureStarted,
    NetCaptureEnded,
    NetAnalysisComputed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEvent {
    pub id: String,
    pub kind: LedgerEventKind,
    pub created_at: DateTime<Utc>,
    pub body: serde_json::Value,
}
