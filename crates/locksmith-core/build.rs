use std::env;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    println!("cargo:rerun-if-env-changed=LOCKSMITH_BUILD_DATE_OVERRIDE");

    emit_git_rerun_hints();

    let commit = resolve_git_sha().unwrap_or_else(|| "unknown".to_string());
    let build_date = env::var("LOCKSMITH_BUILD_DATE_OVERRIDE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(current_utc_date);
    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    let version_full = format!("{pkg_version} ({commit}, {build_date})");

    println!("cargo:rustc-env=LOCKSMITH_GIT_SHA={commit}");
    println!("cargo:rustc-env=LOCKSMITH_BUILD_DATE={build_date}");
    println!("cargo:rustc-env=LOCKSMITH_VERSION_FULL={version_full}");
}

fn emit_git_rerun_hints() {
    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => return,
    };
    let Some(repo_root) = manifest_dir.parent().and_then(|p| p.parent()) else {
        return;
    };
    let git_dir = repo_root.join(".git");
    let head = git_dir.join("HEAD");
    if !head.is_file() {
        return;
    }
    println!("cargo:rerun-if-changed={}", head.display());
    if let Ok(content) = std::fs::read_to_string(&head)
        && let Some(ref_path) = content.trim().strip_prefix("ref: ")
    {
        let full_ref = git_dir.join(ref_path.trim());
        if full_ref.is_file() {
            println!("cargo:rerun-if-changed={}", full_ref.display());
        }
    }
}

fn resolve_git_sha() -> Option<String> {
    if let Ok(sha) = env::var("GITHUB_SHA") {
        let trimmed = sha.trim();
        if trimmed.len() >= 7 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(trimmed[..7].to_ascii_lowercase());
        }
    }

    let output = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

/// Computes current UTC `YYYY-MM-DD` without external crates or OS subprocesses
/// using Howard Hinnant's civil-from-days algorithm.
fn current_utc_date() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02}")
}
