//! easyli-core: Security, Tool Lock, GRUB KDF, and Post-Quantum Backup Engine
//! License: GNU GPLv3
//! Author: Rohulamin Erfani

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2, Params,
};
use flate2::{write::GzEncoder, Compression};
use pbkdf2::pbkdf2_hmac;
use pqcrypto_kyber::kyber1024;
use pqcrypto_traits::kem::{Ciphertext, PublicKey, SecretKey, SharedSecret};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process,
};
use zeroize::Zeroize;

const MAGIC_HEADER: &[u8; 8] = b"EASYLIQ1";

#[derive(Serialize, Deserialize)]
struct LockRecord {
    username: String,
    password_hash: String,
    updated_at: u64,
}

#[derive(Serialize, Deserialize)]
struct PqcEnvelopeHeader {
    version: u8,
    username_hash: String,
    argon2_salt: String,
    kyber_pk: String,
    kyber_ct: String,
    sealed_sk_nonce: String,
    sealed_sk: String,
    payload_nonce: String,
    cipher: String,
}

fn lock_file_path() -> PathBuf {
    if unsafe { libc_geteuid() } == 0 {
        PathBuf::from("/etc/easyli/lock.json")
    } else {
        let home = env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        PathBuf::from(home).join(".config/easyli/lock.json")
    }
}

#[cfg(unix)]
unsafe fn libc_geteuid() -> u32 {
    // Avoid extra libc dependency by reading /proc/self/status Uid or using env fallback
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(euid_str) = rest.split_whitespace().nth(1) {
                    if let Ok(euid) = euid_str.parse::<u32>() {
                        return euid;
                    }
                }
            }
        }
    }
    1000
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| format!("open tmp failed: {e}"))?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod failed: {e}"))?;
        f.write_all(bytes).map_err(|e| format!("write failed: {e}"))?;
        f.sync_all().map_err(|e| format!("sync failed: {e}"))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("atomic rename failed: {e}"))?;
    Ok(())
}

fn cmd_lock_set(username: &str, mut password: String) -> Result<(), String> {
    if username.trim().is_empty() || password.len() < 8 {
        password.zeroize();
        return Err("Username must be non-empty and password at least 8 characters.".into());
    }
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| format!("Argon2id hash error: {e}"))?
        .to_string();
    password.zeroize();

    let rec = LockRecord {
        username: username.trim().to_string(),
        password_hash: hash,
        updated_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    };
    let json = serde_json::to_vec_pretty(&rec).map_err(|e| e.to_string())?;
    let path = lock_file_path();
    write_private_file(&path, &json)?;
    println!(
        "{}",
        serde_json::json!({"ok": true, "path": path.display().to_string(), "username": rec.username})
    );
    Ok(())
}

fn cmd_lock_verify(username: &str, mut password: String) -> Result<(), String> {
    let path = lock_file_path();
    if !path.exists() {
        password.zeroize();
        return Err("No tool lock configured.".into());
    }
    let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let rec: LockRecord = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let parsed = PasswordHash::new(&rec.password_hash).map_err(|e| e.to_string())?;
    let ok = rec.username == username.trim()
        && Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok();
    password.zeroize();
    println!("{}", serde_json::json!({"ok": ok}));
    if ok {
        Ok(())
    } else {
        Err("Invalid credentials.".into())
    }
}

fn derive_key_32(username: &str, password: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let mut combined = format!("{username}:{password}");
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|e| e.to_string())?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    let res = argon2
        .hash_password_into(combined.as_bytes(), salt, &mut out)
        .map_err(|e| format!("KDF failed: {e}"));
    combined.zeroize();
    res?;
    Ok(out)
}

fn should_exclude(path: &Path, archive_abs: &Path) -> bool {
    if path == archive_abs {
        return true;
    }
    let s = path.to_string_lossy();
    let excluded_prefixes = [
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/mnt",
        "/media",
        "/tmp",
        "/var/tmp",
        "/lost+found",
    ];
    excluded_prefixes
        .iter()
        .any(|prefix| s == *prefix || s.starts_with(&format!("{prefix}/")))
}

fn append_dir_recursive(
    builder: &mut tar::Builder<GzEncoder<Vec<u8>>>,
    root: &Path,
    archive_abs: &Path,
) -> Result<(), String> {
    let entries = match fs::read_dir(root) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if should_exclude(&path, archive_abs) {
            continue;
        }
        let rel = match path.strip_prefix("/") {
            Ok(r) if !r.as_os_str().is_empty() => r,
            _ => continue,
        };
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            let _ = builder.append_dir(rel, &path);
            append_dir_recursive(builder, &path, archive_abs)?;
        } else if meta.is_file() || meta.file_type().is_symlink() {
            let _ = builder.append_path_with_name(&path, rel);
        }
    }
    Ok(())
}

fn cmd_backup_create(
    source_root: &str,
    output_file: &str,
    username: &str,
    mut password: String,
) -> Result<(), String> {
    if username.trim().is_empty() || password.len() < 8 {
        password.zeroize();
        return Err("Backup encryption requires username and >=8 char password.".into());
    }
    let out_path = PathBuf::from(output_file);
    let abs_out = fs::canonicalize(out_path.parent().unwrap_or_else(|| Path::new(".")))
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(out_path.file_name().unwrap_or_default());

    // 1. Build compressed tar archive in memory or staged temp file
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar = tar::Builder::new(encoder);
    let root_path = Path::new(source_root);
    if root_path == Path::new("/") {
        append_dir_recursive(&mut tar, root_path, &abs_out)?;
    } else {
        tar.append_dir_all(".", root_path)
            .map_err(|e| format!("tar error: {e}"))?;
    }
    let compressed = tar
        .into_inner()
        .map_err(|e| format!("tar finish error: {e}"))?
        .finish()
        .map_err(|e| format!("gzip finish error: {e}"))?;

    // 2. Generate ML-KEM-1024 (Kyber1024) keypair & encapsulate shared secret
    let (pk, sk) = kyber1024::keypair();
    let (ss, ct) = kyber1024::encapsulate(&pk);

    // 3. Derive password KEK via Argon2id
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut kek = derive_key_32(username.trim(), &password, &salt)?;
    password.zeroize();

    // 4. Seal ML-KEM secret key with password KEK (AES-256-GCM)
    let mut sk_nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut sk_nonce_bytes);
    let kek_cipher = Aes256Gcm::new_from_slice(&kek).map_err(|e| e.to_string())?;
    let sealed_sk = kek_cipher
        .encrypt(AesNonce::from_slice(&sk_nonce_bytes), sk.as_bytes())
        .map_err(|_| "Failed sealing PQC secret key".to_string())?;

    // 5. Combine ML-KEM shared secret + KEK via SHA-256 for hybrid payload key
    let mut hasher = Sha256::new();
    hasher.update(ss.as_bytes());
    hasher.update(kek);
    let hybrid_key: [u8; 32] = hasher.finalize().into();
    kek.zeroize();

    let mut payload_nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut payload_nonce_bytes);
    let payload_cipher = Aes256Gcm::new_from_slice(&hybrid_key).map_err(|e| e.to_string())?;
    let ciphertext = payload_cipher
        .encrypt(
            AesNonce::from_slice(&payload_nonce_bytes),
            Payload {
                msg: &compressed,
                aad: MAGIC_HEADER,
            },
        )
        .map_err(|_| "Backup encryption failed".to_string())?;

    let mut uname_hasher = Sha256::new();
    uname_hasher.update(username.trim().as_bytes());
    let header = PqcEnvelopeHeader {
        version: 1,
        username_hash: hex::encode(uname_hasher.finalize()),
        argon2_salt: hex::encode(salt),
        kyber_pk: hex::encode(pk.as_bytes()),
        kyber_ct: hex::encode(ct.as_bytes()),
        sealed_sk_nonce: hex::encode(sk_nonce_bytes),
        sealed_sk: hex::encode(sealed_sk),
        payload_nonce: hex::encode(payload_nonce_bytes),
        cipher: "ML-KEM-1024 + Argon2id + AES-256-GCM".to_string(),
    };
    let hdr_bytes = serde_json::to_vec(&header).map_err(|e| e.to_string())?;
    let hdr_len = (hdr_bytes.len() as u32).to_be_bytes();

    // 6. Atomic write to temp file then rename
    let tmp_out = out_path.with_extension("easyli.tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_out)
            .map_err(|e| format!("open backup output failed: {e}"))?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
        f.write_all(MAGIC_HEADER).map_err(|e| e.to_string())?;
        f.write_all(&hdr_len).map_err(|e| e.to_string())?;
        f.write_all(&hdr_bytes).map_err(|e| e.to_string())?;
        f.write_all(&ciphertext).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp_out, &out_path).map_err(|e| format!("atomic rename failed: {e}"))?;

    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "output": out_path.display().to_string(),
            "encrypted_bytes": ciphertext.len(),
            "cipher": header.cipher
        })
    );
    Ok(())
}

fn cmd_grub_pbkdf2(mut password: String) -> Result<(), String> {
    if password.len() < 8 {
        password.zeroize();
        return Err("GRUB password should be at least 8 characters.".into());
    }
    let mut salt = [0u8; 64];
    OsRng.fill_bytes(&mut salt);
    let mut dk = [0u8; 64];
    pbkdf2_hmac::<Sha512>(password.as_bytes(), &salt, 10000, &mut dk);
    password.zeroize();
    println!(
        "grub.pbkdf2.sha512.10000.{}.{}",
        hex::encode_upper(salt),
        hex::encode_upper(dk)
    );
    Ok(())
}

fn read_stdin_secret() -> Result<String, String> {
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| e.to_string())?;
    Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: easyli-core <lock-set|lock-verify|backup-create|grub-hash>");
        process::exit(2);
    }

    let res = match args[1].as_str() {
        "lock-set" => {
            let user = args.get(2).map(String::as_str).unwrap_or("");
            read_stdin_secret().and_then(|pw| cmd_lock_set(user, pw))
        }
        "lock-verify" => {
            let user = args.get(2).map(String::as_str).unwrap_or("");
            read_stdin_secret().and_then(|pw| cmd_lock_verify(user, pw))
        }
        "backup-create" => {
            let src = args.get(2).map(String::as_str).unwrap_or("/");
            let out = args.get(3).map(String::as_str).unwrap_or("/var/backups/easyli-full.eq1");
            let user = args.get(4).map(String::as_str).unwrap_or("");
            read_stdin_secret().and_then(|pw| cmd_backup_create(src, out, user, pw))
        }
        "grub-hash" => read_stdin_secret().and_then(cmd_grub_pbkdf2),
        other => Err(format!("Unknown subcommand: {other}")),
    };

    if let Err(err) = res {
        eprintln!("{{\"ok\":false,\"error\":{}}}", serde_json::json!(err));
        process::exit(1);
    }
}
