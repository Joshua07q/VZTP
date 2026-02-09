// `x-verify` command implementation.
use anyhow::{anyhow, Result};

use crate::{storage::Store, ui, x_integration};

pub async fn run(store: &Store, tweet_id_or_url: String) -> Result<()> {
    let access = x_integration::ensure_user_token(store).await?;

    let tweet_id = extract_id(&tweet_id_or_url)?;
    let text = x_integration::fetch_tweet_text(&access, &tweet_id).await?;

    let prefix = extract_proof_prefix(&text)?;

    // Compare against local proofs (hashes of local bond tokens).
    let mut matches = 0usize;
    for (_bond_id, token) in store.get_all_bonds()? {
        let json = serde_json::to_string_pretty(&token)?;
        let h = crate::crypto::hash_str(&json);
        if h.to_ascii_uppercase().starts_with(&prefix) {
            matches += 1;
        }
    }

    ui::divider();
    ui::info(&format!("Tweet ID: {}", tweet_id));
    ui::info(&format!("Proof prefix: {}", prefix));

    if matches > 0 {
        ui::heart("VALID: local bond proof matches this tweet.");
        ui::info(&format!("Matches found: {}", matches));
        ui::divider();
        return Ok(());
    }

    ui::warn("Unverifiable locally: no local bond proof matches this prefix.");
    ui::info("If you trust the sender, ask them to export the token JSON and paste it into `vztp verifier`.");
    ui::divider();
    Ok(())
}

fn extract_id(s: &str) -> Result<String> {
    if s.chars().all(|c| c.is_ascii_digit()) {
        return Ok(s.to_string());
    }
    let parts: Vec<&str> = s.split('/').collect();
    for p in parts.into_iter().rev() {
        if p.chars().all(|c| c.is_ascii_digit()) {
            return Ok(p.to_string());
        }
    }
    Err(anyhow!("could not parse tweet id from input"))
}

fn extract_proof_prefix(text: &str) -> Result<String> {
    // Strict pattern: `Proof: ABCDEF1234567890` (16 hex chars).
    // Case-insensitive `proof` label, but hex itself is normalized to uppercase.
    let lower = text.to_ascii_lowercase();
    let key = "proof:";
    let pos = lower.find(key).ok_or_else(|| anyhow!("missing proof marker (expected `Proof: <16 hex>`)"))?;
    let after = &text[pos + key.len()..];
    let after = after.trim_start();
    let mut out = String::with_capacity(16);
    for ch in after.chars() {
        if out.len() >= 16 {
            break;
        }
        if ch.is_ascii_hexdigit() {
            out.push(ch.to_ascii_uppercase());
        } else {
            break;
        }
    }
    if out.len() != 16 {
        return Err(anyhow!("invalid proof marker (expected 16 hex chars after `Proof:`)"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::extract_proof_prefix;

    #[test]
    fn proof_prefix_parses_strict() {
        let t = "hello\\nProof: abcdef1234567890\\n#tag";
        assert_eq!(extract_proof_prefix(t).unwrap(), "ABCDEF1234567890");
    }

    #[test]
    fn proof_prefix_rejects_short() {
        let t = "Proof: deadbeef";
        assert!(extract_proof_prefix(t).is_err());
    }
}
