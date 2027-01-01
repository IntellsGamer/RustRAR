//! Password manager: named archive passwords encrypted at rest in a
//! vault file beside the config, unlocked with a master password.
//!
//! Format: magic "RRVAULT1" | salt(16) | iv(16) | ciphertext | tag(32)
//! Keys: PBKDF2-HMAC-SHA256(master, salt, 600_000, 64 bytes), split
//! into AES-256-CBC encryption key + HMAC-SHA256 key. Encrypt-then-MAC
//! over magic|salt|iv|ciphertext; a wrong master password or any
//! tampering fails the MAC check before decryption (fail closed).
//! Plaintext is length-prefixed name/password pairs, never logged.

use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;

const MAGIC: &[u8; 8] = b"RRVAULT1";
const ROUNDS: u32 = 600_000;
/// Largest vault file accepted. The bound is checked
/// while reading, before authentication, so a replaced or
/// forged vault cannot force an unbounded allocation.
const MAX_VAULT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 10_000;

/// Credential environment variables, moved into memory at
/// startup and removed from the environment so child
/// processes (Setup programs, scanners, viewers, mail
/// clients) never inherit a master or saved password.
pub const CREDENTIAL_ENV_KEYS: [&str; 3] = [
    "RUSTAR_MASTER_PASSWORD",
    "RUSTAR_SAVED_PASSWORD",
    "RUSTAR_NEW_MASTER_PASSWORD",
];

static CREDENTIAL_STORE: std::sync::Mutex<[Option<String>; 3]> =
    std::sync::Mutex::new([None, None, None]);

pub fn scrub_credential_env() {
    // Environment mutation takes the shared lock, like
    // every other path that rewrites variables around an
    // operation or a launch.
    let _lock = crate::env_lock();
    for (slot, key) in CREDENTIAL_ENV_KEYS.iter().enumerate() {
        // var_os, not var: a non-UTF-8 credential value is
        // still a credential. Reading it with var() would
        // both drop it (the operation then runs without it)
        // and leave it in the environment for child
        // processes to inherit. The legacy name decode is
        // the same one non-UTF-8 argv gets.
        if let Some(raw) = std::env::var_os(key) {
            let value = crate::decode_raw_name(&crate::os_bytes(&raw));
            if !value.is_empty() {
                if let Ok(mut store) = CREDENTIAL_STORE.lock() {
                    if store[slot].is_none() {
                        store[slot] = Some(value);
                    }
                }
            }
            std::env::remove_var(key);
        }
    }
}

/// Whether a credential variable was supplied, in the
/// environment or already moved into memory by the scrub.
/// Presence only; the value stays in the store.
pub fn credential_present(key: &str) -> bool {
    credential_env(key).is_some()
}

fn credential_env(key: &str) -> Option<String> {
    // Scrub first in case a caller reaches here without the
    // startup scrub (GUI entry points, tests).
    scrub_credential_env();
    let slot = CREDENTIAL_ENV_KEYS.iter().position(|k| *k == key)?;
    CREDENTIAL_STORE
        .lock()
        .ok()
        .and_then(|store| store[slot].clone())
        .filter(|value| !value.is_empty())
}

pub fn vault_path() -> PathBuf {
    // var_os: a non-UTF-8 path is still the chosen vault;
    // falling back to the default would silently swap it.
    if let Some(p) = std::env::var_os("RUSTAR_VAULT") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    crate::config_path()
        .parent()
        .map(|p| p.join("passwords.vault"))
        .unwrap_or_else(|| PathBuf::from("passwords.vault"))
}

pub fn vault_exists() -> bool {
    vault_path().is_file()
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(buf);
}

fn random_bytes(n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).map_err(|e| io::Error::other(format!("random: {e}")))?;
    Ok(buf)
}

/// PBKDF2-HMAC-SHA256, dk_len <= 64 (two blocks).
fn derive(master: &str, salt: &[u8]) -> [u8; 64] {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let mut out = [0u8; 64];
    for block in 1..=2u32 {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(master.as_bytes())
            .expect("HMAC accepts any key length");
        mac.update(salt);
        mac.update(&block.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..ROUNDS {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(master.as_bytes())
                .expect("HMAC accepts any key length");
            mac.update(&u);
            u = mac.finalize().into_bytes();
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        out[(block as usize - 1) * 32..block as usize * 32].copy_from_slice(&t);
    }
    out
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

fn cbc_crypt(key: &[u8], iv: &[u8], data: &[u8], encrypt: bool) -> io::Result<Vec<u8>> {
    use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
    let cipher = aes::Aes256::new_from_slice(key).map_err(io::Error::other)?;
    let mut out = Vec::with_capacity(data.len());
    let mut prev: [u8; 16] = iv.try_into().map_err(|_| bad("bad iv"))?;
    for chunk in data.chunks_exact(16) {
        let mut block: [u8; 16] = chunk.try_into().unwrap();
        if encrypt {
            for i in 0..16 {
                block[i] ^= prev[i];
            }
            cipher.encrypt_block((&mut block).into());
            prev = block;
            out.extend_from_slice(&block);
        } else {
            let ct = block;
            cipher.decrypt_block((&mut block).into());
            for i in 0..16 {
                block[i] ^= prev[i];
            }
            prev = ct;
            out.extend_from_slice(&block);
        }
    }
    Ok(out)
}

fn serialize(entries: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (name, pw) in entries {
        out.extend_from_slice(&(name.len() as u32).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(pw.len() as u32).to_be_bytes());
        out.extend_from_slice(pw.as_bytes());
    }
    out
}

fn deserialize(data: &[u8]) -> io::Result<Vec<(String, String)>> {
    let mut pos = 0usize;
    let take = |data: &[u8], pos: &mut usize, n: usize| -> io::Result<Vec<u8>> {
        if *pos + n > data.len() {
            return Err(bad("password vault is corrupt"));
        }
        let v = data[*pos..*pos + n].to_vec();
        *pos += n;
        Ok(v)
    };
    let count = u32::from_be_bytes(take(data, &mut pos, 4)?.try_into().unwrap()) as usize;
    if count > MAX_ENTRIES {
        return Err(bad("password vault is corrupt"));
    }
    let mut entries = Vec::new();
    for _ in 0..count {
        let nl = u32::from_be_bytes(take(data, &mut pos, 4)?.try_into().unwrap()) as usize;
        let name = String::from_utf8(take(data, &mut pos, nl)?)
            .map_err(|_| bad("password vault is corrupt"))?;
        let pl = u32::from_be_bytes(take(data, &mut pos, 4)?.try_into().unwrap()) as usize;
        let pw = String::from_utf8(take(data, &mut pos, pl)?)
            .map_err(|_| bad("password vault is corrupt"))?;
        entries.push((name, pw));
    }
    if pos != data.len() {
        return Err(bad("password vault is corrupt"));
    }
    Ok(entries)
}

fn load(master: &str) -> io::Result<Vec<(String, String)>> {
    let path = vault_path();
    let file = fs::File::open(&path)
        .map_err(|_| bad("no password vault yet; add one first (passwords add <name>)"))?;
    let metadata = file
        .metadata()
        .map_err(|_| bad("password vault is corrupt or not a RustRAR vault"))?;
    if !metadata.is_file() || metadata.len() > MAX_VAULT_BYTES {
        return Err(bad("password vault is corrupt or not a RustRAR vault"));
    }
    let mut raw = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_VAULT_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| bad("password vault is corrupt or not a RustRAR vault"))?;
    if raw.len() as u64 > MAX_VAULT_BYTES {
        return Err(bad("password vault is corrupt or not a RustRAR vault"));
    }
    if raw.len() < 8 + 16 + 16 + 16 + 32 || &raw[..8] != MAGIC {
        return Err(bad("password vault is corrupt or not a RustRAR vault"));
    }
    let (salt, iv) = (&raw[8..24], &raw[24..40]);
    let (ct, tag) = raw[40..].split_at(raw.len() - 40 - 32);
    if ct.is_empty() || ct.len() % 16 != 0 {
        return Err(bad("password vault is corrupt"));
    }
    let mut keys = derive(master, salt);
    let expect = hmac_sha256(&keys[32..], &[MAGIC, salt, iv, ct]);
    // Constant-time tag compare; wrong master password fails here.
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= expect[i] ^ tag[i];
    }
    if diff != 0 {
        wipe(&mut keys);
        return Err(bad("wrong master password (or vault tampered)"));
    }
    let mut padded = cbc_crypt(&keys[..32], iv, ct, false)?;
    wipe(&mut keys);
    let pad = *padded.last().unwrap() as usize;
    if pad == 0 || pad > 16 || pad > padded.len()
        || padded[padded.len() - pad..].iter().any(|b| *b as usize != pad)
    {
        wipe(&mut padded);
        return Err(bad("password vault is corrupt"));
    }
    padded.truncate(padded.len() - pad);
    let entries = deserialize(&padded);
    wipe(&mut padded);
    entries
}

fn store(master: &str, entries: &[(String, String)]) -> io::Result<()> {
    if master.is_empty() {
        return Err(bad("master password must not be empty"));
    }
    if entries.len() > MAX_ENTRIES {
        return Err(bad("password vault holds at most 10000 entries"));
    }
    // Serialized plaintext plus padding and the fixed
    // header/tag must stay within the load bound, so a
    // vault this code writes is always a vault it can read.
    let plain_len = entries.iter().try_fold(4u64, |total, (name, pw)| {
        total
            .checked_add(8)?
            .checked_add(name.len() as u64)?
            .checked_add(pw.len() as u64)
    });
    let Some(plain_len) = plain_len else {
        return Err(bad("password vault is too large"));
    };
    let padded_len = plain_len.div_ceil(16) * 16;
    if padded_len + 8 + 16 + 16 + 32 > MAX_VAULT_BYTES {
        return Err(bad("password vault is too large"));
    }
    let salt = random_bytes(16)?;
    let iv = random_bytes(16)?;
    let mut plain = serialize(entries);
    let pad = 16 - (plain.len() % 16);
    plain.extend(std::iter::repeat(pad as u8).take(pad));
    let mut keys = derive(master, &salt);
    let ct = cbc_crypt(&keys[..32], &iv, &plain, true)?;
    wipe(&mut plain);
    let tag = hmac_sha256(&keys[32..], &[MAGIC, &salt, &iv, &ct]);
    wipe(&mut keys);
    let mut raw = Vec::new();
    raw.extend_from_slice(MAGIC);
    raw.extend_from_slice(&salt);
    raw.extend_from_slice(&iv);
    raw.extend_from_slice(&ct);
    raw.extend_from_slice(&tag);
    let path = vault_path();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    crate::atomic_write(&path, &raw)
}

fn valid_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() > 128 || name.chars().any(|c| c.is_control()) {
        return Err(bad("password name must be 1-128 chars, no control characters"));
    }
    Ok(())
}

/// Names only; passwords are never returned by listing.
pub fn vault_list(master: &str) -> io::Result<Vec<String>> {
    Ok(load(master)?.into_iter().map(|(n, _)| n).collect())
}

pub fn vault_get(master: &str, name: &str) -> io::Result<String> {
    load(master)?
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, pw)| pw)
        .ok_or_else(|| bad(&format!("no saved password named {name:?}")))
}

/// Add or replace a saved password. Creates the vault on first use
/// (the master password given then becomes the vault's master).
pub fn vault_add(master: &str, name: &str, password: &str) -> io::Result<()> {
    valid_name(name)?;
    if password.is_empty() {
        return Err(bad("saved password must not be empty"));
    }
    let mut entries = if vault_exists() { load(master)? } else { Vec::new() };
    entries.retain(|(n, _)| n != name);
    if entries.len() >= MAX_ENTRIES {
        return Err(bad("password vault holds at most 10000 entries"));
    }
    entries.push((name.to_string(), password.to_string()));
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    store(master, &entries)
}

pub fn vault_delete(master: &str, name: &str) -> io::Result<()> {
    let mut entries = load(master)?;
    let before = entries.len();
    entries.retain(|(n, _)| n != name);
    if entries.len() == before {
        return Err(bad(&format!("no saved password named {name:?}")));
    }
    store(master, &entries)
}

pub fn vault_change_master(old: &str, new: &str) -> io::Result<()> {
    let entries = load(old)?;
    store(new, &entries)
}

/// Master password from RUSTAR_MASTER_PASSWORD, else one stdin line.
/// Never echoed by us; set the env var to avoid terminal echo.
/// The variable is removed from the environment at startup
/// and read from memory, so no child process inherits it.
pub fn master_from_env_or_stdin() -> io::Result<String> {
    if let Some(pw) = credential_env("RUSTAR_MASTER_PASSWORD") {
        return Ok(pw);
    }
    eprint!("Master password: ");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let pw = line.trim_end_matches(['\r', '\n']).to_string();
    if pw.is_empty() {
        return Err(bad("master password must not be empty"));
    }
    Ok(pw)
}

/// `passwords list|add <name>|delete <name>|change-master`
/// Saved password for `add` comes from RUSTAR_SAVED_PASSWORD or stdin.
pub fn passwords_cmd(args: &[String]) -> io::Result<()> {
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("");
    match sub {
        "list" => {
            if args.len() > 2 {
                return Err(bad("passwords list takes no arguments"));
            }
            let master = master_from_env_or_stdin()?;
            let names = vault_list(&master)?;
            if names.is_empty() {
                println!("(no saved passwords)");
            }
            for n in names {
                println!("{n}");
            }
            Ok(())
        }
        "add" => {
            let name = args.get(2).ok_or_else(|| bad("passwords add needs a name"))?;
            if args.len() > 3 {
                return Err(bad("passwords add takes only a name; the password comes from RUSTAR_SAVED_PASSWORD or stdin, never argv"));
            }
            let master = master_from_env_or_stdin()?;
            let saved = match credential_env("RUSTAR_SAVED_PASSWORD") {
                Some(pw) => pw,
                None => {
                    eprint!("Password to save for {name:?}: ");
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line)?;
                    line.trim_end_matches(['\r', '\n']).to_string()
                }
            };
            vault_add(&master, name, &saved)?;
            println!("saved password {name:?}");
            Ok(())
        }
        "delete" | "remove" => {
            let name = args.get(2).ok_or_else(|| bad("passwords delete needs a name"))?;
            if args.len() > 3 {
                return Err(bad("passwords delete takes only a name"));
            }
            valid_name(name)?;
            let master = master_from_env_or_stdin()?;
            vault_delete(&master, name)?;
            println!("deleted saved password {name:?}");
            Ok(())
        }
        "change-master" => {
            if args.len() > 2 {
                return Err(bad("passwords change-master takes no arguments"));
            }
            let old = master_from_env_or_stdin()?;
            let new = match credential_env("RUSTAR_NEW_MASTER_PASSWORD") {
                Some(pw) => pw,
                None => {
                    eprint!("New master password: ");
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line)?;
                    line.trim_end_matches(['\r', '\n']).to_string()
                }
            };
            vault_change_master(&old, &new)?;
            println!("master password changed");
            Ok(())
        }
        _ => Err(bad(
            "usage: passwords list | add <name> | delete <name> | change-master (use a saved password with -pm<name>)",
        )),
    }
}
