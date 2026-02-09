use colored::{ColoredString, Colorize};
use image::{ImageReader, imageops::FilterType};
use std::env;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const DEFAULT_ULQIORRA_IMAGE: &str = "assets/ulquiorra-reference.png";
const ULQIORRA_IMAGE_ENV: &str = "ULQIORRA_IMAGE";
const VZTP_ART_ENV: &str = "VZTP_ART"; // "auto" (default), "always", "never"
const TARGET_CHAR_WIDTH: u32 = 58;
const COMPOSITE_BG: (u8, u8, u8) = (30, 35, 47);

static CACHED_PORTRAIT: OnceLock<Option<Vec<String>>> = OnceLock::new();

fn art_mode() -> String {
    env::var(VZTP_ART_ENV)
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".to_string())
}

fn resolve_image_path() -> PathBuf {
    match env::var(ULQIORRA_IMAGE_ENV) {
        Ok(custom) if !custom.trim().is_empty() => PathBuf::from(custom),
        _ => PathBuf::from(DEFAULT_ULQIORRA_IMAGE),
    }
}

fn blend_over_bg(rgba: [u8; 4], bg: (u8, u8, u8)) -> (u8, u8, u8) {
    let a = rgba[3] as u16;
    let inv = 255 - a;

    let r = ((rgba[0] as u16 * a) + (bg.0 as u16 * inv)) / 255;
    let g = ((rgba[1] as u16 * a) + (bg.1 as u16 * inv)) / 255;
    let b = ((rgba[2] as u16 * a) + (bg.2 as u16 * inv)) / 255;

    (r as u8, g as u8, b as u8)
}

fn render_from_image(path: &Path) -> Result<Vec<String>, String> {
    let reader = ImageReader::open(path)
        .map_err(|e| format!("could not open {}: {}", path.display(), e))?;
    let decoded = reader
        .decode()
        .map_err(|e| format!("could not decode {}: {}", path.display(), e))?;

    let src_w = decoded.width();
    let src_h = decoded.height();
    if src_w == 0 || src_h == 0 {
        return Err("image has zero width/height".to_string());
    }

    let out_w = TARGET_CHAR_WIDTH;
    let scaled_h = ((src_h as f32 * out_w as f32) / src_w as f32).round() as u32;
    let out_h = scaled_h.max(2);
    let out_h_even = if out_h % 2 == 0 { out_h } else { out_h + 1 };

    let rgba = decoded
        .resize_exact(out_w, out_h_even, FilterType::CatmullRom)
        .to_rgba8();

    let mut lines = Vec::with_capacity((out_h_even / 2) as usize);
    for y in (0..out_h_even).step_by(2) {
        let mut line = String::with_capacity(out_w as usize * 40);

        for x in 0..out_w {
            let top = rgba.get_pixel(x, y).0;
            let bottom = rgba.get_pixel(x, y + 1).0;
            let (tr, tg, tb) = blend_over_bg(top, COMPOSITE_BG);
            let (br, bg, bb) = blend_over_bg(bottom, COMPOSITE_BG);

            let _ = write!(
                &mut line,
                "\x1b[38;2;{};{};{}m\x1b[48;2;{};{};{}m#",
                tr, tg, tb, br, bg, bb
            );
        }

        line.push_str("\x1b[0m");
        lines.push(line);
    }

    Ok(lines)
}

fn fallback_art(path: &Path, reason: &str) -> Vec<String> {
    vec![
        "\x1b[38;2;190;198;216m[ulquiorra portrait unavailable]\x1b[0m".to_string(),
        format!(
            "\x1b[38;2;130;139;163mset {}={} (or place {})\x1b[0m",
            ULQIORRA_IMAGE_ENV,
            path.display(),
            DEFAULT_ULQIORRA_IMAGE
        ),
        format!("\x1b[38;2;130;139;163mreason: {}\x1b[0m", reason),
    ]
}

fn portrait_lines() -> Option<&'static [String]> {
    CACHED_PORTRAIT.get_or_init(|| {
        match art_mode().as_str() {
            "never" | "off" | "0" | "false" => return None,
            _ => {}
        }

        let path = resolve_image_path();
        match render_from_image(&path) {
            Ok(lines) => Some(lines),
            Err(reason) => {
                // Default behavior: don't spam the terminal if no art asset is present.
                // Opt-in to the hint output with `VZTP_ART=always`.
                if art_mode() == "always" {
                    Some(fallback_art(&path, &reason))
                } else {
                    None
                }
            }
        }
    })
    .as_deref()
}

fn print_art(err: bool) {
    if let Some(lines) = portrait_lines() {
        for line in lines {
            if err {
                eprintln!("{line}");
            } else {
                println!("{line}");
            }
        }
    }
}

fn paint<F>(err: bool, tag: &str, msg: &str, style: F)
where
    F: Fn(&str) -> ColoredString,
{
    print_art(err);

    if err {
        eprintln!("{} {}", style(tag), style(msg));
    } else {
        println!("{} {}", style(tag), style(msg));
    }
}

pub fn ok(msg: &str) {
    paint(false, "[OK]", msg, |s| s.green());
}

pub fn warn(msg: &str) {
    paint(false, "[WARN]", msg, |s| s.yellow());
}

pub fn fail(msg: &str) {
    paint(true, "[FAIL]", msg, |s| s.red());
}

pub fn savage(msg: &str) {
    paint(false, "[SAVAGE]", msg, |s| s.magenta());
}

pub fn heart(msg: &str) {
    paint(false, "[HEART]", msg, |s| s.bright_red());
}

pub fn info(msg: &str) {
    paint(false, "[INFO]", msg, |s| s.cyan());
}

pub fn divider() {
    println!("{}", "=".repeat(68).bright_black());
    println!("{}", "      [ ulquiorra ansi truecolor image mode ]".bright_black());
    println!("{}", "=".repeat(68).bright_black());
}
