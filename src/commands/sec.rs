// `sec check` command: practical cyber hygiene for couples (no scanning, no external calls).
use crate::ui;

pub fn check() -> anyhow::Result<()> {
    ui::divider();
    ui::info("Couple Security Posture Check (local-only, no scanning):");

    println!("- Password sharing: F-tier. Use a password manager + shared vault instead.");
    println!("- OTP codes: don't forward. Use device-based MFA, passkeys, and recovery codes stored safely.");
    println!("- Account recovery: verify recovery email/phone; SIM-swap is real.");
    println!("- Device sessions: review logged-in sessions on Google/Apple/Microsoft/social apps monthly.");
    println!("- Cloud photos: understand shared albums vs full library access.");
    println!("- Location sharing: consent + time-bounds. Turn off when not needed.");
    println!("- Breakup protocol: rotate shared secrets, revoke app access, and remove saved devices.");
    println!("- Receipts: keep your own audit trail. Never demand theirs.");

    ui::divider();
    ui::ok("If you did most of that: S-tier security. If you share OTPs via screenshots: F-tier opsec.");
    Ok(())
}

