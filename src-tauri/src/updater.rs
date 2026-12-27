//! In-app update checker and installer using GitHub Releases.
//!
//! Queries `https://api.github.com/repos/ed1ct7/tunnel-guard/releases` via
//! Windows `curl.exe` (`-q`, native Schannel TLS), compares semver against
//! `CARGO_PKG_VERSION`, verifies optional SHA-256 checksums, downloads the
//! signed/official release asset strictly from `github.com/ed1ct7/tunnel-guard`,
//! and launches the NSIS installer.

use crate::{settings::storage, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{cmp::Ordering, env, fs, path::PathBuf, process::Command};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const REPO_SLUG: &str = "ed1ct7/tunnel-guard";
const ALLOWED_DOWNLOAD_PREFIX: &str = "https://github.com/ed1ct7/tunnel-guard/releases/download/";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UpdateInfo {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub tag_name: Option<String>,
    pub release_url: String,
    pub notes: String,
    pub published_at: Option<String>,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub asset_size: Option<u64>,
    pub expected_sha256: Option<String>,
}

fn curl_path() -> PathBuf {
    if cfg!(windows) {
        let root = env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join("System32").join("curl.exe")
    } else {
        PathBuf::from("curl")
    }
}

fn fetch_json(url: &str) -> Result<Value> {
    let mut cmd = Command::new(curl_path());
    cmd.args([
        "-q",
        "-fsSL",
        "--proto",
        "=https",
        "--connect-timeout",
        "6",
        "--max-time",
        "12",
        "-H",
        "Accept: application/vnd.github+json",
        "-A",
        concat!("TunDeck/", env!("CARGO_PKG_VERSION")),
        url,
    ]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd
        .output()
        .map_err(|_| "Не удалось запустить curl для проверки обновлений.")?;
    if !out.status.success() {
        return Err(
            "Не удалось проверить обновления на GitHub (проверь подключение к сети).".into(),
        );
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|_| "GitHub вернул некорректный ответ при проверке обновлений.".into())
}

/// Compare semver-like strings (`0.7.0`, `0.6.0-preview.4`, `v0.7.1`).
/// Stable release (`0.7.0`) ranks higher than pre-release (`0.7.0-preview.1`).
pub(crate) fn compare_versions(left: &str, right: &str) -> Ordering {
    fn parse(raw: &str) -> (Vec<u64>, Option<String>) {
        let trimmed = raw.trim().trim_start_matches(['v', 'V']);
        let (core, pre) = match trimmed.split_once('-') {
            Some((c, p)) => (c, Some(p.to_owned())),
            None => (trimmed, None),
        };
        let nums: Vec<u64> = core
            .split('.')
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect();
        (nums, pre)
    }

    let (l_nums, l_pre) = parse(left);
    let (r_nums, r_pre) = parse(right);
    let len = l_nums.len().max(r_nums.len());
    for i in 0..len {
        let a = *l_nums.get(i).unwrap_or(&0);
        let b = *r_nums.get(i).unwrap_or(&0);
        match a.cmp(&b) {
            Ordering::Equal => continue,
            ord => return ord,
        }
    }
    match (l_pre, r_pre) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => a.cmp(&b),
    }
}

fn extract_sha256(body: &str, asset_name: &str) -> Option<String> {
    let lower_name = asset_name.to_lowercase();
    for line in body.lines() {
        let l = line.trim();
        let l_lower = l.to_lowercase();
        if !l_lower.contains(&lower_name) && body.lines().count() > 3 {
            continue;
        }
        for token in l.split(|c: char| !c.is_ascii_hexdigit()) {
            if token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(token.to_lowercase());
            }
        }
    }
    None
}

pub(crate) fn check_update() -> Result<UpdateInfo> {
    let current = env!("CARGO_PKG_VERSION").to_owned();
    let releases_url = format!("https://github.com/{REPO_SLUG}/releases");

    // Try `/releases/latest` first; if repo only has pre-releases (404), fall back to `/releases?per_page=1`.
    let release = fetch_json(&format!(
        "https://api.github.com/repos/{REPO_SLUG}/releases/latest"
    ))
    .or_else(|_| {
        let arr = fetch_json(&format!(
            "https://api.github.com/repos/{REPO_SLUG}/releases?per_page=1"
        ))?;
        arr.as_array()
            .and_then(|list| list.first().cloned())
            .ok_or_else(|| "На GitHub пока нет опубликованных релизов.".to_string())
    });

    let release = match release {
        Ok(r) => r,
        Err(_) => {
            return Ok(UpdateInfo {
                current_version: current,
                latest_version: None,
                update_available: false,
                tag_name: None,
                release_url: releases_url,
                notes: "Релизы на GitHub ещё не опубликованы. После пуша тега v* (например v0.7.0) релиз соберётся автоматически.".into(),
                published_at: None,
                asset_name: None,
                asset_url: None,
                asset_size: None,
                expected_sha256: None,
            });
        }
    };

    let tag = release
        .get("tag_name")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let latest_ver = tag
        .as_deref()
        .map(|t| t.trim_start_matches(['v', 'V']).to_owned());
    let update_available = latest_ver
        .as_deref()
        .is_some_and(|latest| compare_versions(latest, &current) == Ordering::Greater);

    let html_url = release
        .get("html_url")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or(releases_url);
    let notes = release
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .chars()
        .take(2000)
        .collect::<String>();
    let published_at = release
        .get("published_at")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let assets = release
        .get("assets")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let chosen = assets
        .iter()
        .find(|a| {
            a.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.to_lowercase().ends_with("-setup.exe"))
        })
        .or_else(|| {
            assets.iter().find(|a| {
                a.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| n.to_lowercase().ends_with(".exe"))
            })
        });

    let asset_name = chosen
        .and_then(|a| a.get("name").and_then(Value::as_str))
        .map(str::to_owned);
    let asset_url = chosen
        .and_then(|a| a.get("browser_download_url").and_then(Value::as_str))
        .filter(|u| u.starts_with(ALLOWED_DOWNLOAD_PREFIX))
        .map(str::to_owned);
    let asset_size = chosen.and_then(|a| a.get("size").and_then(Value::as_u64));
    let expected_sha256 = asset_name
        .as_deref()
        .and_then(|name| extract_sha256(&notes, name));

    Ok(UpdateInfo {
        current_version: current,
        latest_version: latest_ver,
        update_available,
        tag_name: tag,
        release_url: html_url,
        notes,
        published_at,
        asset_name,
        asset_url,
        asset_size,
        expected_sha256,
    })
}

fn sanitize_filename(name: &str) -> Result<String> {
    let clean = name.trim();
    if clean.is_empty()
        || clean.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        || clean.contains("..")
        || !clean.to_lowercase().ends_with(".exe")
    {
        return Err("Некорректное имя файла установщика.".into());
    }
    Ok(clean.to_owned())
}

#[cfg(windows)]
fn sha256_file(path: &std::path::Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn download_and_launch_update(
    asset_url: &str,
    asset_name: &str,
    expected_sha256: Option<&str>,
) -> Result<String> {
    if !asset_url.starts_with(ALLOWED_DOWNLOAD_PREFIX) {
        return Err(
            "Разрешена загрузка обновлений только из официального репозитория GitHub.".into(),
        );
    }
    let filename = sanitize_filename(asset_name)?;
    let updates_dir = storage()?.join("updates");
    fs::create_dir_all(&updates_dir).map_err(|e| e.to_string())?;
    let dest = updates_dir.join(&filename);
    let tmp = updates_dir.join(format!("{filename}.part"));
    let _ = fs::remove_file(&tmp);

    let mut cmd = Command::new(curl_path());
    cmd.args([
        "-q",
        "-fsSL",
        "--proto",
        "=https",
        "--connect-timeout",
        "10",
        "--max-time",
        "180",
        "-o",
    ])
    .arg(&tmp)
    .arg(asset_url);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd
        .output()
        .map_err(|_| "Не удалось запустить загрузку обновления.")?;
    if !out.status.success() || !tmp.is_file() {
        let _ = fs::remove_file(&tmp);
        return Err("Не удалось скачать установщик с GitHub Releases.".into());
    }

    #[cfg(windows)]
    if let Some(expected) = expected_sha256.filter(|s| s.len() == 64) {
        let actual = sha256_file(&tmp)?;
        if !actual.eq_ignore_ascii_case(expected) {
            let _ = fs::remove_file(&tmp);
            return Err(
                "Контрольная сумма SHA-256 установщика не совпала. Установка отменена.".into(),
            );
        }
    }
    #[cfg(not(windows))]
    let _ = expected_sha256;

    fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
    Command::new(&dest)
        .spawn()
        .map_err(|e| format!("Установщик скачан, но не запустился: {e}"))?;

    Ok(dest.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_and_prereleases() {
        assert_eq!(
            compare_versions("0.7.0", "0.6.0-preview.4"),
            Ordering::Greater
        );
        assert_eq!(
            compare_versions("v0.6.0", "0.6.0-preview.4"),
            Ordering::Greater
        );
        assert_eq!(
            compare_versions("0.6.0-preview.5", "0.6.0-preview.4"),
            Ordering::Greater
        );
        assert_eq!(
            compare_versions("0.6.0-preview.4", "0.6.0-preview.4"),
            Ordering::Equal
        );
        assert_eq!(compare_versions("0.5.9", "0.6.0-preview.4"), Ordering::Less);
    }

    #[test]
    fn extracts_sha256_from_release_notes() {
        let hash = "a".repeat(64);
        let body = format!("Release notes\n`{hash}` TunDeck_0.7.0_x64-setup.exe\n");
        assert_eq!(
            extract_sha256(&body, "TunDeck_0.7.0_x64-setup.exe").as_deref(),
            Some(hash.as_str())
        );
    }
}
