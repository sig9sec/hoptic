//! Download GeoLite2 City and ASN from MaxMind.
//!
//! The current download API is a permalink plus HTTP basic auth (account id,
//! license key). It redirects to a signed URL. ureq does not forward the
//! Authorization header on that redirect, so the key is not sent to the
//! storage host. A HEAD request checks Last-Modified and does not count
//! against the daily download limit.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, anyhow};
use base64::Engine;

use crate::config::{Config, GeoCredentials};

const EDITIONS: [&str; 2] = ["GeoLite2-City", "GeoLite2-ASN"];

/// ureq refuses a body above 10MB unless the caller raises the limit.
/// GeoLite2-City is larger than that.
const MAX_DOWNLOAD_BYTES: u64 = 100 * 1024 * 1024;

pub fn download_url(edition: &str, suffix: &str) -> String {
    format!("https://download.maxmind.com/geoip/databases/{edition}/download?suffix={suffix}")
}

/// Refresh both databases if MaxMind has a newer build. Already-current files
/// are left in place. Missing credentials are an error: the caller decides
/// whether that is fatal.
pub fn ensure_current(config: &Config) -> anyhow::Result<()> {
    let creds = config.geo.as_ref().ok_or_else(|| {
        anyhow!("geo.account_id and geo.license_key are required to download GeoLite2")
    })?;
    fs::create_dir_all(&config.data_dir)?;
    for edition in EDITIONS {
        update_edition(&config.data_dir, edition, creds)?;
    }
    Ok(())
}

fn update_edition(data_dir: &Path, edition: &str, creds: &GeoCredentials) -> anyhow::Result<()> {
    let mmdb_path = data_dir.join(format!("{edition}.mmdb"));
    let stamp_path = data_dir.join(format!("{edition}.stamp"));
    let remote = remote_last_modified(edition, creds)?;
    if mmdb_path.exists() && stamp_matches(&stamp_path, &remote) {
        tracing::info!("{edition} is current");
        return Ok(());
    }
    tracing::info!("downloading {edition}");
    let archive = download_bytes(edition, "tar.gz", creds)?;
    let checksum = download_text(edition, "tar.gz.sha256", creds)?;
    let expected = parse_checksum(&checksum)
        .ok_or_else(|| anyhow!("{edition} checksum file is not a sha256"))?;
    let actual = sha256_hex(&archive.body);
    if !actual.eq_ignore_ascii_case(expected) {
        anyhow::bail!("{edition} checksum mismatch");
    }
    let files = extract_archive(&archive.body)?;
    atomic_write(&mmdb_path, &files.mmdb)?;
    if let Some(license) = files.license {
        atomic_write(&data_dir.join(format!("{edition}.LICENSE.txt")), &license)?;
    }
    if let Some(copyright) = files.copyright {
        atomic_write(
            &data_dir.join(format!("{edition}.COPYRIGHT.txt")),
            &copyright,
        )?;
    }
    let stamp = archive.last_modified.unwrap_or(remote);
    fs::write(&stamp_path, stamp).with_context(|| format!("write {}", stamp_path.display()))?;
    tracing::info!("installed {edition}");
    Ok(())
}

fn stamp_matches(path: &Path, remote: &str) -> bool {
    fs::read_to_string(path)
        .ok()
        .is_some_and(|local| local.trim() == remote.trim())
}

fn remote_last_modified(edition: &str, creds: &GeoCredentials) -> anyhow::Result<String> {
    let fetched = fetch(true, edition, "tar.gz", creds)?;
    fetched
        .last_modified
        .ok_or_else(|| anyhow!("MaxMind response for {edition} has no Last-Modified header"))
}

struct Fetched {
    last_modified: Option<String>,
    body: Vec<u8>,
}

fn download_bytes(edition: &str, suffix: &str, creds: &GeoCredentials) -> anyhow::Result<Fetched> {
    fetch(false, edition, suffix, creds)
}

fn download_text(edition: &str, suffix: &str, creds: &GeoCredentials) -> anyhow::Result<String> {
    let fetched = fetch(false, edition, suffix, creds)?;
    String::from_utf8(fetched.body).with_context(|| format!("{edition} {suffix} is not utf-8"))
}

fn fetch(
    head: bool,
    edition: &str,
    suffix: &str,
    creds: &GeoCredentials,
) -> anyhow::Result<Fetched> {
    let url = download_url(edition, suffix);
    let auth = basic_auth(&creds.account_id, &creds.license_key);
    let request = if head {
        ureq::head(&url)
    } else {
        ureq::get(&url)
    };
    let mut response = request
        .header("Authorization", &auth)
        .config()
        .https_only(true)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(180)))
        .build()
        .call()
        .with_context(|| format!("request to MaxMind for {edition} failed"))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.body_mut().read_to_string().unwrap_or_default();
        let body = body.trim();
        let detail = if body.is_empty() {
            String::new()
        } else {
            format!(": {}", truncate(body, 300))
        };
        anyhow::bail!("MaxMind {edition} download failed ({status}){detail}");
    }
    let last_modified = response
        .headers()
        .get("last-modified")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let body = if head {
        Vec::new()
    } else {
        response
            .body_mut()
            .with_config()
            .limit(MAX_DOWNLOAD_BYTES)
            .read_to_vec()
            .map_err(|err| anyhow!("read {edition} download: {err}"))?
    };
    Ok(Fetched {
        last_modified,
        body,
    })
}

fn basic_auth(account_id: &str, license_key: &str) -> String {
    let token =
        base64::engine::general_purpose::STANDARD.encode(format!("{account_id}:{license_key}"));
    format!("Basic {token}")
}

pub fn parse_checksum(body: &str) -> Option<&str> {
    let token = body.split_whitespace().next()?;
    if token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(token)
    } else {
        None
    }
}

pub struct ArchiveFiles {
    pub mmdb: Vec<u8>,
    pub license: Option<Vec<u8>>,
    pub copyright: Option<Vec<u8>>,
}

pub fn extract_archive(bytes: &[u8]) -> anyhow::Result<ArchiveFiles> {
    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(decoder);
    let mut mmdb = None;
    let mut license = None;
    let mut copyright = None;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        match name {
            "LICENSE.txt" => license = Some(read_entry(&mut entry)?),
            "COPYRIGHT.txt" => copyright = Some(read_entry(&mut entry)?),
            other if other.ends_with(".mmdb") => mmdb = Some(read_entry(&mut entry)?),
            _ => {}
        }
    }
    let mmdb = mmdb.ok_or_else(|| anyhow!("archive has no .mmdb file"))?;
    if mmdb.is_empty() {
        anyhow::bail!("mmdb entry is empty");
    }
    Ok(ArchiveFiles {
        mmdb,
        license,
        copyright,
    })
}

fn read_entry(entry: &mut impl Read) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::new();
    entry.read_to_end(&mut buf)?;
    Ok(buf)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let tmp = temp_path(path);
    {
        let mut file = File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("install {}", path.display()))?;
    Ok(())
}

fn temp_path(path: &Path) -> PathBuf {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    PathBuf::from(tmp)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        text.to_string()
    } else {
        format!("{}...", &text[..max])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_parser_accepts_a_sha256_line() {
        assert_eq!(
            parse_checksum(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  file.tar.gz\n"
            ),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert!(parse_checksum("not-a-hash").is_none());
        assert!(parse_checksum("").is_none());
    }

    #[test]
    fn download_url_uses_the_permalink_api() {
        assert_eq!(
            download_url("GeoLite2-City", "tar.gz"),
            "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz"
        );
    }

    #[test]
    fn extract_archive_finds_the_mmdb_and_notices() {
        let raw = sample_archive();
        let files = extract_archive(&raw).unwrap();
        assert_eq!(files.mmdb, b"not-a-real-mmdb");
        assert_eq!(files.license.as_deref(), Some(&b"license"[..]));
        assert_eq!(files.copyright.as_deref(), Some(&b"copyright"[..]));
    }

    fn sample_archive() -> Vec<u8> {
        let mut raw = Vec::new();
        {
            let encoder = flate2::write::GzEncoder::new(&mut raw, flate2::Compression::default());
            let mut builder = tar::Builder::new(encoder);
            append(
                &mut builder,
                "GeoLite2-City_20260101/GeoLite2-City.mmdb",
                b"not-a-real-mmdb",
            );
            append(
                &mut builder,
                "GeoLite2-City_20260101/LICENSE.txt",
                b"license",
            );
            append(
                &mut builder,
                "GeoLite2-City_20260101/COPYRIGHT.txt",
                b"copyright",
            );
            builder.finish().unwrap();
        }
        raw
    }

    fn append(builder: &mut tar::Builder<impl Write>, path: &str, body: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, path, body).unwrap();
    }
}
