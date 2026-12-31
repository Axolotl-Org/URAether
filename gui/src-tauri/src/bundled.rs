//! Extracts bundled `aether` and `urnetwork-proxy-socks` binaries from the
//! single-file executable into a versioned cache directory so they live side
//! by side and can be executed directly without external files.

use std::fs::File;
use std::io::{BufWriter, Read};
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use flate2::read::GzDecoder;

#[cfg(bundled_aether)]
const BUNDLED_AETHER_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/aether.bin.gz"));

#[cfg(bundled_urnetwork)]
const BUNDLED_URNETWORK_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/urnetwork.bin.gz"));

#[cfg(bundled_geoip)]
const BUNDLED_GEOIP_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/geoip.dat.gz"));

#[cfg(bundled_geosite)]
const BUNDLED_GEOSITE_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/geosite.dat.gz"));

#[allow(dead_code)]
fn bundle_tag() -> String {
    let a = option_env!("URAETHER_BUNDLED_AETHER_TAG").unwrap_or("none");
    let u = option_env!("URAETHER_BUNDLED_URNETWORK_TAG").unwrap_or("none");
    let gi = option_env!("URAETHER_BUNDLED_GEOIP_TAG").unwrap_or("none");
    let gs = option_env!("URAETHER_BUNDLED_GEOSITE_TAG").unwrap_or("none");
    format!("a-{a}_u-{u}_gi-{gi}_gs-{gs}")
}

#[allow(dead_code)]
pub fn runtime_dir() -> Option<PathBuf> {
    let proj = ProjectDirs::from("io", "uraether", "URAether")?;
    Some(proj.cache_dir().join("runtime").join(bundle_tag()))
}

#[allow(dead_code)]
pub fn extract_gzip_to(gz_bytes: &[u8], dest: &Path) -> Result<PathBuf, String> {
    if let Ok(meta) = std::fs::metadata(dest) {
        if meta.is_file() && meta.len() > 0 {
            return Ok(dest.to_path_buf());
        }
    }

    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("无法创建运行时解压目录 {}: {e}", parent.display()))?;
    }

    let tmp = dest.with_extension("tmp");
    {
        let mut decoder = GzDecoder::new(gz_bytes);
        let out = File::create(&tmp)
            .map_err(|e| format!("无法写入临时文件 {}: {e}", tmp.display()))?;
        let mut writer = BufWriter::new(out);
        std::io::copy(&mut decoder, &mut writer)
            .map_err(|e| format!("解压内置二进制失败: {e}"))?;
        let mut buf = Vec::new();
        let _ = decoder.read_to_end(&mut buf);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(&tmp) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = std::fs::set_permissions(&tmp, perms);
        }
    }

    if dest.exists() {
        let _ = std::fs::remove_file(dest);
    }
    std::fs::rename(&tmp, dest)
        .map_err(|e| format!("无法重命名解压文件到 {}: {e}", dest.display()))?;
    Ok(dest.to_path_buf())
}

pub fn bundled_aether_path() -> Option<PathBuf> {
    #[cfg(bundled_aether)]
    {
        let dir = runtime_dir()?;
        let name = if cfg!(windows) { "aether.exe" } else { "aether" };
        let dest = dir.join(name);
        match extract_gzip_to(BUNDLED_AETHER_GZ, &dest) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("[uraether] {e}");
                None
            }
        }
    }
    #[cfg(not(bundled_aether))]
    {
        None
    }
}

pub fn bundled_urnetwork_path() -> Option<PathBuf> {
    #[cfg(bundled_urnetwork)]
    {
        let dir = runtime_dir()?;
        let name = if cfg!(windows) {
            "urnetwork-proxy-socks.exe"
        } else {
            "urnetwork-proxy-socks"
        };
        let dest = dir.join(name);
        match extract_gzip_to(BUNDLED_URNETWORK_GZ, &dest) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("[uraether] {e}");
                None
            }
        }
    }
    #[cfg(not(bundled_urnetwork))]
    {
        None
    }
}

pub fn bundled_geoip_path() -> Option<PathBuf> {
    #[cfg(bundled_geoip)]
    {
        let dir = runtime_dir()?;
        let dest = dir.join("geoip.dat");
        match extract_gzip_to(BUNDLED_GEOIP_GZ, &dest) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("[uraether] {e}");
                None
            }
        }
    }
    #[cfg(not(bundled_geoip))]
    {
        None
    }
}

pub fn bundled_geosite_path() -> Option<PathBuf> {
    #[cfg(bundled_geosite)]
    {
        let dir = runtime_dir()?;
        let dest = dir.join("geosite.dat");
        match extract_gzip_to(BUNDLED_GEOSITE_GZ, &dest) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("[uraether] {e}");
                None
            }
        }
    }
    #[cfg(not(bundled_geosite))]
    {
        None
    }
}

pub fn ensure_extracted() {
    let _ = bundled_aether_path();
    let _ = bundled_urnetwork_path();
    let _ = bundled_geoip_path();
    let _ = bundled_geosite_path();
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn extracts_gzip_binary_idempotently() {
        let payload = b"uraether-bundled-test-payload";
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(payload).unwrap();
        let gz = enc.finish().unwrap();

        let dir = std::env::temp_dir().join(format!("uraether-bundle-test-{}", std::process::id()));
        let dest = dir.join("dummy.exe");
        let _ = std::fs::remove_dir_all(&dir);

        let p1 = extract_gzip_to(&gz, &dest).unwrap();
        assert_eq!(std::fs::read(&p1).unwrap(), payload);

        // Second call should be a no-op and keep existing file intact.
        let p2 = extract_gzip_to(b"invalid-gzip-should-not-be-read", &dest).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(std::fs::read(&p2).unwrap(), payload);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
