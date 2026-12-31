use std::env;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read};
use std::path::{Path, PathBuf};

use flate2::write::GzEncoder;
use flate2::Compression;

fn fnv1a_file(path: &Path) -> (u64, u64) {
    let file = File::open(path).expect("failed to open binary for hashing");
    let mut reader = BufReader::new(file);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).expect("failed to read binary");
        if n == 0 {
            break;
        }
        total += n as u64;
        for &b in &buf[..n] {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    (hash, total)
}

fn gzip_binary(src: &Path, dst: &Path) -> String {
    let (hash, len) = fnv1a_file(src);
    let tag = format!("{hash:016x}-{len}");

    let input = File::open(src).expect("failed to open binary to compress");
    let mut reader = BufReader::new(input);
    let output = File::create(dst).expect("failed to create gzip output in OUT_DIR");
    let writer = BufWriter::new(output);
    let mut encoder = GzEncoder::new(writer, Compression::default());
    std::io::copy(&mut reader, &mut encoder).expect("failed to gzip binary");
    encoder.finish().expect("failed to finalize gzip stream");

    tag
}

fn find_candidate(env_key: &str, bundled_name: &str, fallback_rel: &str) -> Option<PathBuf> {
    if let Ok(raw) = env::var(env_key) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
            panic!("{env_key} points to missing file: {}", p.display());
        }
    }
    let bundled = PathBuf::from("bundled").join(bundled_name);
    if bundled.is_file() {
        return Some(bundled);
    }
    let fallback = PathBuf::from(fallback_rel);
    if fallback.is_file() {
        return Some(fallback);
    }
    None
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(bundled_aether)");
    println!("cargo:rustc-check-cfg=cfg(bundled_urnetwork)");
    println!("cargo:rustc-check-cfg=cfg(bundled_geoip)");
    println!("cargo:rustc-check-cfg=cfg(bundled_geosite)");
    println!("cargo:rerun-if-env-changed=URAETHER_EMBED_BINS");
    println!("cargo:rerun-if-env-changed=URAETHER_BUNDLE_AETHER");
    println!("cargo:rerun-if-env-changed=URAETHER_BUNDLE_URNETWORK");
    println!("cargo:rerun-if-env-changed=URAETHER_BUNDLE_GEOIP");
    println!("cargo:rerun-if-env-changed=URAETHER_BUNDLE_GEOSITE");

    let embed = env::var("URAETHER_EMBED_BINS")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);

    if embed {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
        let aether_name = if cfg!(windows) { "aether.exe" } else { "aether" };
        let aether_fallback = if cfg!(windows) {
            "../../bin/aether.exe"
        } else {
            "../../bin/aether"
        };

        let aether_src = find_candidate(
            "URAETHER_BUNDLE_AETHER",
            aether_name,
            aether_fallback,
        )
        .unwrap_or_else(|| {
            panic!(
                "URAETHER_EMBED_BINS=1 requires upstream aether binary (run scripts/setup-aether.ps1 or set URAETHER_BUNDLE_AETHER)"
            )
        });
        println!("cargo:rerun-if-changed={}", aether_src.display());
        let aether_tag = gzip_binary(&aether_src, &out_dir.join("aether.bin.gz"));
        println!("cargo:rustc-cfg=bundled_aether");
        println!("cargo:rustc-env=URAETHER_BUNDLED_AETHER_TAG={aether_tag}");

        let urnet_name = if cfg!(windows) {
            "urnetwork-proxy-socks.exe"
        } else {
            "urnetwork-proxy-socks"
        };
        let urnet_fallback = if cfg!(windows) {
            "../../bin/urnetwork-proxy-socks.exe"
        } else {
            "../../bin/urnetwork-proxy-socks"
        };

        if let Some(urnet_src) =
            find_candidate("URAETHER_BUNDLE_URNETWORK", urnet_name, urnet_fallback)
        {
            println!("cargo:rerun-if-changed={}", urnet_src.display());
            let urnet_tag = gzip_binary(&urnet_src, &out_dir.join("urnetwork.bin.gz"));
            println!("cargo:rustc-cfg=bundled_urnetwork");
            println!("cargo:rustc-env=URAETHER_BUNDLED_URNETWORK_TAG={urnet_tag}");
        } else {
            println!("cargo:warning=URAETHER_EMBED_BINS=1: urnetwork-proxy-socks not found; building without bundled URNetwork binary");
        }

        if let Some(geoip_src) =
            find_candidate("URAETHER_BUNDLE_GEOIP", "geoip.dat", "../../bin/geoip.dat")
        {
            println!("cargo:rerun-if-changed={}", geoip_src.display());
            let geoip_tag = gzip_binary(&geoip_src, &out_dir.join("geoip.dat.gz"));
            println!("cargo:rustc-cfg=bundled_geoip");
            println!("cargo:rustc-env=URAETHER_BUNDLED_GEOIP_TAG={geoip_tag}");
        } else {
            println!("cargo:warning=URAETHER_EMBED_BINS=1: geoip.dat not found; building without bundled geoip.dat");
        }

        if let Some(geosite_src) =
            find_candidate("URAETHER_BUNDLE_GEOSITE", "geosite.dat", "../../bin/geosite.dat")
        {
            println!("cargo:rerun-if-changed={}", geosite_src.display());
            let geosite_tag = gzip_binary(&geosite_src, &out_dir.join("geosite.dat.gz"));
            println!("cargo:rustc-cfg=bundled_geosite");
            println!("cargo:rustc-env=URAETHER_BUNDLED_GEOSITE_TAG={geosite_tag}");
        } else {
            println!("cargo:warning=URAETHER_EMBED_BINS=1: geosite.dat not found; building without bundled geosite.dat");
        }
    }

    tauri_build::build()
}
