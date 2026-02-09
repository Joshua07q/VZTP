mod crypto;
mod ledger;
mod models;
mod storage;
mod ui;

#[cfg(feature = "x")]
mod x_integration;
#[cfg(not(feature = "x"))]
mod x_integration {
    use anyhow::{anyhow, Result};

    use crate::storage::Store;

    pub async fn ensure_user_token(_store: &Store) -> Result<String> {
        Err(anyhow!("X integration disabled. Rebuild with `--features x`."))
    }

    pub async fn post_tweet(_access_token: &str, _text: &str) -> Result<String> {
        Err(anyhow!("X integration disabled. Rebuild with `--features x`."))
    }

    pub async fn fetch_tweet_text(_access_token: &str, _tweet_id: &str) -> Result<String> {
        Err(anyhow!("X integration disabled. Rebuild with `--features x`."))
    }
}

mod verifier_web;
mod commands;

#[cfg(feature = "netlove")]
mod netlove;
#[cfg(not(feature = "netlove"))]
mod netlove {
    use anyhow::{anyhow, Result};
    use std::path::PathBuf;
    use serde_json::Value;

    pub fn devices() -> Result<()> {
        Err(anyhow!("NetLove disabled. Rebuild with `--features netlove`."))
    }

    pub fn capture(
        _iface: String,
        _seconds: u64,
        _filter: Option<String>,
        _out: Option<PathBuf>,
        _i_know: bool,
    ) -> Result<()> {
        Err(anyhow!("NetLove disabled. Rebuild with `--features netlove`."))
    }

    pub fn analyze(_pcap: PathBuf) -> Result<Value> {
        Err(anyhow!("NetLove disabled. Rebuild with `--features netlove`."))
    }

    pub fn guard(_mode: String, _rule: String, _yes: bool) -> Result<()> {
        Err(anyhow!("NetLove disabled. Rebuild with `--features netlove` (and `netfilter` on Linux for block mode)."))
    }
}

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name="vztp", version, about="Valentine Zero-Trust Protocol: no mutual signature, no Valentine.")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// No-op helper so `cargo run build` doesn't error (Cargo builds before running anyway)
    Build,

    /// Generate Ed25519 keypair and store locally
    Init {
        /// Your handle, like @mrab
        handle: String,
    },

    /// Signed interest statement (unilateral)
    Flirt {
        /// Who you're flirting with
        with_handle: String,
        message: String,
    },

    /// Explicitly mark someone as "talking stage"
    Talk {
        with_handle: String,
    },

    /// Create a proposal with optional checklist
    Propose {
        /// Who you're proposing to
        to_handle: String,
        #[arg(long = "type", default_value = "valentine")]
        proposal_type: String,
        /// Expiry date (YYYY-MM-DD). If omitted, ghosting timeout default applies.
        #[arg(long)]
        expiry: Option<String>,
        /// Comma-separated checklist string OR use multiple --checklist flags
        #[arg(long, value_delimiter=',')]
        checklist: Vec<String>,
    },

    /// Countersign proposal (must match checklist exactly)
    Accept {
        proposal_id: String,
        /// Checklist items (must match proposal exactly). Required if the proposal includes a checklist.
        #[arg(long, value_delimiter=',')]
        checklist: Vec<String>,
        /// Allow whitespace/casing/order differences by normalizing before compare.
        #[arg(long, default_value_t=false)]
        normalize_checklist: bool,
        /// Mark this bond as private locally (B-tier).
        #[arg(long, default_value_t=false)]
        private: bool,
    },

    /// Revoke a bond
    Revoke {
        bond_id: String,
        reason: String,
        #[arg(long, default_value_t=false)]
        public: bool,
    },

    /// Check bond status for yourself or someone else
    Status {
        handle: Option<String>,
    },

    /// Valentine access tier list
    #[command(name = "access", alias = "valentines-access")]
    ValentinesAccess,

    /// Destroy one-sided claims
    Debunk {
        claimer: String,
    },

    /// Alias for `debunk` with extra comedy
    Roast {
        claimer: String,
    },

    /// Show append-only relationship ledger
    Ledger {
        #[arg(long, default_value_t=false)]
        all: bool,
    },

    /// Generate proof and optionally tweet it
    Share {
        #[arg(long, default_value_t=false)]
        tweet: bool,
    },

    /// Export a bond proof JSON for sharing/verifying
    #[command(name = "export-proof")]
    ExportProof {
        bond_id: Option<String>,
        #[arg(long, default_value_t=false)]
        latest: bool,
        #[arg(long)]
        out: PathBuf,
    },

    /// Verify a previously exported proof JSON offline
    #[command(name = "verify-proof")]
    VerifyProof {
        #[arg(long = "file")]
        file: PathBuf,
    },

    /// Scan known bonds and compute Valentine status
    #[command(name = "valentines", alias = "valentines-status")]
    ValentinesStatus,

    /// Verify proof markers from a tweet
    #[command(name = "xverify", alias = "x-verify")]
    XVerify {
        tweet_id_or_url: String,
    },

    /// Post a specific bond event to X
    #[command(name = "x-post")]
    XPost {
        bond_id: String,
        #[arg(long, default_value_t=false)]
        revoke: bool,
    },

    /// Show/set local configuration
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },

    /// NetLove: opt-in local-only traffic tooling (metadata-focused)
    Net {
        #[command(subcommand)]
        cmd: NetCmd,
    },

    /// Security posture checklist (no scanning)
    Sec {
        #[command(subcommand)]
        cmd: SecCmd,
    },

    /// Run web verifier server
    Verifier {
        #[arg(long, default_value_t=8080)]
        port: u16,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    Show,
    Set {
        key: String,
        value: String,
    },
}

#[derive(Subcommand)]
enum NetCmd {
    Devices,
    Capture {
        #[arg(long)]
        iface: String,
        #[arg(long, default_value_t = 30)]
        seconds: u64,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long = "i-know-what-im-doing", default_value_t = false)]
        i_know_what_im_doing: bool,
    },
    Analyze {
        #[arg(long = "pcap")]
        pcap: PathBuf,
    },
    Guard {
        #[arg(long, default_value = "observe")]
        mode: String,
        #[arg(long)]
        rule: String,
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum SecCmd {
    Check,
}

fn data_dir() -> std::path::PathBuf {
    let base = std::env::var("VZTP_HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            dirs::data_dir()
                .unwrap_or_else(|| std::path::PathBuf::from("."))
                .join(models::APP_NAME)
        });
    base
}

fn db_path(dd: &std::path::PathBuf) -> std::path::PathBuf {
    dd.join("vztp.sqlite")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let dd = data_dir();
    let store = storage::Store::open(&db_path(&dd))?;

    match cli.cmd {
        Cmd::Build => {
            println!("This is a CLI subcommand, not `cargo build`.");
            println!("To compile: `cargo build` (or `cargo build --release`).");
            println!("To run a command: `cargo run -- <COMMAND>` (try `--help`).");
        }
        Cmd::Init { handle } => commands::init::run(&store, &dd, handle)?,
        Cmd::Flirt { with_handle, message } => commands::flirt::run(&store, &dd, with_handle, message)?,
        Cmd::Talk { with_handle } => commands::talk::run(&store, &dd, with_handle)?,
        Cmd::Propose { to_handle, proposal_type, expiry, checklist } => {
            commands::propose::run(&store, &dd, to_handle, proposal_type, expiry, checklist)?
        }
        Cmd::Accept { proposal_id, checklist, normalize_checklist, private } => {
            commands::accept::run(&store, &dd, proposal_id, checklist, normalize_checklist, private)?
        }
        Cmd::Revoke { bond_id, reason, public } => commands::revoke::run(&store, &dd, bond_id, reason, public)?,
        Cmd::Status { handle } => commands::status::run(&store, &dd, handle)?,
        Cmd::ValentinesAccess => commands::access::run(&store)?,
        Cmd::Debunk { claimer } => commands::debunk::run(&store, claimer)?,
        Cmd::Roast { claimer } => {
            ui::savage("ROAST mode enabled. Truth packets incoming.");
            commands::debunk::run(&store, claimer)?
        }
        Cmd::Ledger { all } => commands::ledger_cmd::run(&dd, all)?,
        Cmd::Share { tweet } => commands::share::run(&store, &dd, tweet).await?,
        Cmd::ExportProof { bond_id, latest, out } => commands::export_proof::run(&store, &dd, bond_id, latest, out)?,
        Cmd::VerifyProof { file } => commands::verify_proof::run(&store, file)?,
        Cmd::ValentinesStatus => commands::valentines_status::run(&store, &dd)?,
        Cmd::XVerify { tweet_id_or_url } => commands::x_verify::run(&store, tweet_id_or_url).await?,
        Cmd::XPost { bond_id, revoke } => {
            // implemented in a later step behind feature "x"
            commands::x_post::run(&store, &dd, bond_id, revoke).await?
        }
        Cmd::Config { cmd } => match cmd {
            ConfigCmd::Show => commands::config::show(&store)?,
            ConfigCmd::Set { key, value } => commands::config::set(&store, key, value)?,
        },
        Cmd::Net { cmd } => match cmd {
            NetCmd::Devices => commands::net::devices()?,
            NetCmd::Capture { iface, seconds, filter, out, i_know_what_im_doing } => {
                commands::net::capture(&store, &dd, iface, seconds, filter, out, i_know_what_im_doing)?
            }
            NetCmd::Analyze { pcap } => commands::net::analyze(&store, &dd, pcap)?,
            NetCmd::Guard { mode, rule, yes } => commands::net::guard(mode, rule, yes)?,
        },
        Cmd::Sec { cmd } => match cmd {
            SecCmd::Check => commands::sec::check()?,
        },
        Cmd::Verifier { port } => verifier_web::run_verifier(&dd, port).await?,
    }

    Ok(())
}
