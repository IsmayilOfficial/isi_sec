use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

#[derive(Debug, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    pub sha256_bundle_hex: String,
    pub signature_hex: String,
    pub download_url: String,
}

/// Проверяет цифровую подпись Ed25519 и контрольную сумму SHA-256 пакета баз перед атомарной заменой.
pub fn verify_and_stage_update(
    manifest: &UpdateManifest,
    bundle_bytes: &[u8],
    public_key_bytes: &[u8; 32],
    target_dir: &Path,
) -> Result<(), String> {
    let mut hasher = Sha256::new();
    hasher.update(bundle_bytes);
    let actual_hex = format!("{:x}", hasher.finalize());

    if actual_hex != manifest.sha256_bundle_hex.to_ascii_lowercase() {
        return Err("Несовпадение SHA-256 загруженного пакета баз".into());
    }

    let sig_raw = hex_decode_64(&manifest.signature_hex)
        .ok_or_else(|| "Некорректный формат Ed25519 подписи".to_string())?;
    let verifying_key = VerifyingKey::from_bytes(public_key_bytes).map_err(|e| e.to_string())?;
    let signature = Signature::from_bytes(&sig_raw);

    verifying_key
        .verify(bundle_bytes, &signature)
        .map_err(|_| "Подпись пакета обновлений не прошла проверку".to_string())?;

    let staging = target_dir.join("signatures.bundle.tmp");
    let final_path = target_dir.join("signatures.bundle");
    fs::write(&staging, bundle_bytes).map_err(|e| e.to_string())?;
    fs::rename(&staging, &final_path).map_err(|e| e.to_string())?;
    Ok(())
}

fn hex_decode_64(s: &str) -> Option<[u8; 64]> {
    if s.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
        let hex = std::str::from_utf8(pair).ok()?;
        out[i] = u8::from_str_radix(hex, 16).ok()?;
    }
    Some(out)
}

fn main() {
    println!("[исиSec Updater] Модуль подписанного автообновления баз готов.");
}
