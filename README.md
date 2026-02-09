# Valentine Zero-Trust Protocol (VZTP)
**Tagline:** "No mutual signature, no Valentine. Situationships officially deprecated."

VZTP is a satirical cybersecurity CLI built in Rust that treats dating like a mutual TLS handshake:
- **No mutual cryptographic consent = no relationship**
- Append-only ledger for receipts
- Brutal debunks for one-sided claims
- X (Twitter) integration for maximum virality

## Core Rules
- Only **mutually signed** bonds qualify for Valentine status.
- Everything else = talking stage / ghosted / revoked / copium.
- Session tokens expire **Feb 15** by default (or custom expiry).
- Immutable append-only JSON ledger.
- Public revocation supported.

## Install / Run
```bash
git clone <your repo>
cd vztp
cargo run -- --help
```

## Feature Flags
VZTP is split into opt-in features so you can build what you need:

- Core (default): CLI + storage + crypto + ledger + local verifier
- `x`: X (Twitter) OAuth + API calls
- `netlove`: NetLove network tooling (`vztp net ...`)
- `netfilter`: Linux-only firewall integration for `vztp net guard --mode block`

Examples:

```bash
# Core only
cargo run -- --help

# X + NetLove
cargo run --features "x netlove" -- --help
```

## Install `vztp` (Recommended)

If you want to run commands like `vztp init ...` without `cargo run`, install the binary into Cargo's bin dir:

```bash
cargo install --path .
vztp --help
```

## Run Without Installing

```bash
# Build + run via Cargo
cargo run -- --help

# Or build then run the produced exe directly
cargo build
./target/debug/vztp --help
```

## CLI Examples

PowerShell note: handles starting with `@` should be quoted, e.g. `"@Quanck_27"`.

```bash
# init identity (positional)
vztp init "@Quanck_27"

# If you did not install `vztp`, you can run from the repo root on Windows CMD via:
#   vztp.cmd init "@Quanck_27"

# flirt
vztp flirt "@someone" "hello. this is cryptographically non-binding."

# propose
vztp propose "@someone" --type valentine --expiry 2026-02-14 --checklist "flowers,chocolate"

# accept
# If the proposal had a checklist, you must pass it exactly (strict by default):
vztp accept <proposal_id> --checklist "flowers,chocolate"
# Or allow normalization (whitespace/casing/order):
vztp accept <proposal_id> --checklist "Chocolate, flowers" --normalize-checklist

# revoke
vztp revoke <bond_id> "not emotionally RFC-compliant" --public

# status
vztp status
vztp status "@someone"

# config (ghosting timeout)
vztp config show
vztp config set ghost_days 14

# access tiers
vztp access

# debunk
vztp debunk "@someone"

# share proof (optionally tweet)
vztp share
vztp share --tweet

# Gift link flow (no X/Twitter needed)
# 1) generate proof (prints a Gift link)
# 2) run the verifier server
# 3) open the printed http://127.0.0.1:8080/gift/<proof_hash> URL
vztp verifier --port 8080

# verify tweet markers (requires --features x)
vztp xverify <tweet_id_or_url>

# export / verify proof JSON offline
vztp export-proof --latest --out proof.json
vztp verify-proof --file proof.json
```

## Web Verifier Links
By default, `vztp share` prints `http://127.0.0.1:8080/gift/<hash>` and `vztp revoke` prints `http://127.0.0.1:8080/revoke/<bond-id>`.

You can override the base URL (useful if you reverse proxy it) by setting:

```bash
VZTP_VERIFIER_URL=http://127.0.0.1:8080
```

## NetLove (Opt-In, Defensive, Metadata-Only)
NetLove is intentionally not spyware. It does not read chat contents, steal credentials, or do covert capture.

Commands:

```bash
vztp net devices

# Live capture (requires explicit consent flag; needs libpcap on Linux/macOS)
vztp net capture --iface <name> --seconds 30 --filter "tcp port 443" --out session.pcap --i-know-what-im-doing

# Offline analysis works anywhere if you have a pcap file
vztp net analyze --pcap session.pcap

# Firewall integration (Linux-only, requires --features netfilter and --yes)
vztp net guard --mode observe --rule "ip:1.2.3.4"
vztp net guard --mode block --rule "cidr:1.2.3.0/24" --yes
```

Windows note: live capture is not supported by default unless you build with Npcap SDK available (`wpcap.lib`). You can still analyze pcaps captured by Wireshark.

## Sec Check (No Scanning)
```bash
vztp sec check
```

## Example Output (Tasteful Violence)
S-tier:

```text
[HEART] S-TIER ACTIVE with @someone: mutual bond verified.
Bond ID: <...>
Expires: 2026-02-14T00:00:00Z
```

Copium detected:

```text
[SAVAGE] GHOSTED by @someone: proposal <...> expired at 2026-01-26T12:00:00Z.
```
