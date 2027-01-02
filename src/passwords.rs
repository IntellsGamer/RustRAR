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
use std::io;
use std::path::PathBuf;

const MAGIC: &[u8; 8] = b"RRVAULT1";
const ROUNDS: u32 = 600_000;
/// The vault is read whole for its MAC, so its size is
/// budgeted like the other snapshot files: a forged or
/// swapped multi-gigabyte file refuses before it is loaded
/// or a key is derived from it.
const MAX_VAULT_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 10_000;
const MAX_SAVED_PASSWORD_BYTES: usize = 1024 * 1024;
/// A secret typed or piped on stdin is one line; reading it
/// without a bound lets a pipe fill memory before any
/// validation runs.
const MAX_SECRET_LINE_BYTES: usize = 1024 * 1024;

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
    // Any spelling of a carrier name (case, separators,
    // fullwidth) names the same carrier: reading only the
    // canonical spelling would leave an alias spelling in
    // the environment for child processes to inherit and
    // run the operation without the credential it carries.
    // var_os, not var: a non-UTF-8 credential value is
    // still a credential, decoded the way non-UTF-8 argv is.
    for (slot, key) in CREDENTIAL_ENV_KEYS.iter().enumerate() {
        // Canonical spelling first, then aliases in name
        // order: which value wins never depends on
        // environment iteration order, and every spelling
        // leaves the environment.
        let mut supplied: Option<String> = None;
        for (name, raw) in crate::carrier_env_entries(key) {
            let value =
                crate::decode_raw_name(&crate::os_bytes(&raw));
            if supplied.is_none() && !value.is_empty() {
                supplied = Some(value);
            }
            std::env::remove_var(name);
        }
        if let Some(value) = supplied {
            // A newly supplied value wins over the stored
            // one: keeping an earlier one would run the
            // operation with a credential nobody just gave
            // it, while removing the new one from the
            // environment as if it had been taken.
            if let Ok(mut store) = CREDENTIAL_STORE.lock() {
                store[slot] = Some(value);
            }
        }
    }
}

/// Whether a credential variable was supplied, in the
/// environment or already moved into memory by the scrub.
/// Presence only; the value stays in the store.
pub fn credential_present(key: &str) -> bool {
    credential_env(key).is_some()
}

/// Credential values held in memory, for spotting an alias
/// variable or script expansion carrying the same secret
/// under an innocuous name. The master, saved, and new
/// master passwords live here once startup has removed
/// them from the environment, so judging aliases by the
/// environment alone would miss exactly these values.
pub fn held_credential_values() -> Vec<String> {
    scrub_credential_env();
    CREDENTIAL_STORE
        .lock()
        .map(|store| {
            store
                .iter()
                .filter_map(|value| value.clone())
                .filter(|value| !value.is_empty())
                .collect()
        })
        .unwrap_or_default()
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
    // Any spelling of the carrier names the same vault.
    if let Some(p) = crate::carrier_env_value("RUSTAR_VAULT") {
        return PathBuf::from(p);
    }
    crate::config_path()
        .parent()
        .map(|p| p.join("passwords.vault"))
        .unwrap_or_else(|| PathBuf::from("passwords.vault"))
}

pub fn vault_exists() -> bool {
    resolved_vault_path().is_file()
}

/// Canonical spelling of the vault path, for the lock
/// and the existence check: a relative spelling or a
/// case variant of the same file must lock the same
/// lock file as every other spelling, or overlapping
/// updates under different spellings would race. A link
/// at the vault name itself is refused by load, store
/// and the lock before any of them follow it; resolving
/// here only keeps the existence check honest about a
/// linked vault being present but unusable.
fn resolved_vault_path() -> PathBuf {
    let mut path = vault_path();
    for _ in 0..8 {
        let is_link = fs::symlink_metadata(&path)
            .is_ok_and(|m| m.file_type().is_symlink());
        if !is_link {
            break;
        }
        let Ok(target) = fs::read_link(&path) else {
            break;
        };
        path = if target.is_absolute() {
            target
        } else {
            path.parent()
                .map(|parent| parent.join(&target))
                .unwrap_or(target)
        };
    }
    if let Ok(canonical) = fs::canonicalize(&path) {
        return canonical;
    }
    // Not created yet: canonicalize the parent so relative
    // and case-variant spellings still agree on the lock.
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(parent) = fs::canonicalize(parent) {
            return parent.join(name);
        }
    }
    path
}

/// Serializes vault updates. An update is load, modify,
/// store: without a lock spanning all three, two updates
/// that overlap each store the state they loaded plus
/// their own change, and the later store silently drops
/// the earlier one (or restores a master password a
/// concurrent change had replaced); two first-time
/// creations race the same way. The in-process mutex
/// covers threads; the lock file beside the vault covers
/// other processes and also covers creation, when the
/// vault itself does not exist yet to lock. A planted
/// symlink at the lock path refuses instead of locking
/// whatever it points at. The lock is held across the
/// key derivations an update performs, so waiting is
/// bounded and a vault that stays busy refuses instead
/// of freezing the caller.
static VAULT_UPDATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct VaultLock {
    _process: std::sync::MutexGuard<'static, ()>,
    _file: fs::File,
}

/// O_NOFOLLOW for the lock open, per platform (the value
/// is not portable across Unix variants).
#[cfg(unix)]
fn libc_o_nofollow() -> i32 {
    #[cfg(target_os = "linux")]
    {
        0o400_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

fn vault_lock() -> io::Result<VaultLock> {
    let process = VAULT_UPDATE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    refuse_vault_link(&vault_path())?;
    let path = resolved_vault_path();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut lock_name = path.as_os_str().to_os_string();
    lock_name.push(".lock");
    let lock_path = PathBuf::from(lock_name);
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(30);
    // Opening and locking are separate steps: a lock
    // file swapped between them leaves this process
    // holding a lock on an unlinked file while another
    // process locks the file now at the name, and both
    // update the vault at once. The acquired lock is
    // therefore proven to be the file the name still
    // holds, reopening a bounded number of times when
    // it is not.
    let mut attempts = 0;
    'attempt: loop {
        attempts += 1;
    // A planted link at the lock name would lock some
    // other file while updates race on the vault itself.
    if crate::is_reparse_point(&lock_path)
        || fs::symlink_metadata(&lock_path)
            .is_ok_and(|m| m.file_type().is_symlink() || !m.is_file())
    {
        return Err(bad("password vault lock path is not a regular file"));
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    // The check above and the open are not atomic: refuse
    // to follow a link swapped in between, rather than
    // locking whatever it points at.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc_o_nofollow());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: open the link
        // itself so the check below can refuse it.
        // WRITE_DAC | READ_CONTROL | WRITE_OWNER
        // alongside the write access: restricting the
        // lock file to its owner through this handle
        // needs all three.
        options.custom_flags(0x0020_0000);
        options.access_mode(
            0x4000_0000 | 0x0004_0000 | 0x0002_0000 | 0x0008_0000,
        );
    }
    let file = options.open(&lock_path)?;
    let opened = file.metadata()?;
    #[cfg(windows)]
    let reparse = {
        use std::os::windows::fs::MetadataExt;
        opened.file_attributes() & 0x400 != 0
    };
    #[cfg(not(windows))]
    let reparse = false;
    if reparse || !opened.is_file() {
        return Err(bad("password vault lock path is not a regular file"));
    }
    // The lock file is created by an ordinary open, so it
    // would keep an inherited DACL/mode from a shared
    // folder and let other local users hold or remove it;
    // restrict the opened file to its owner.
    crate::restrict_private_handle(&file, &lock_path)?;
    let opened_id = crate::handle_file_identity(&file);
    loop {
        match file.try_lock() {
            Ok(()) => {
                let still_named = opened_id.is_none()
                    || crate::stable_file_identity(&lock_path)
                        == opened_id;
                if still_named {
                    refuse_vault_link(&vault_path())?;
                    return Ok(VaultLock {
                        _process: process,
                        _file: file,
                    });
                }
                let _ = file.unlock();
                if attempts >= 8
                    || std::time::Instant::now() >= deadline
                {
                    return Err(bad(
                        "password vault lock changed repeatedly while locking; try again",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue 'attempt;
            }
            Err(fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    return Err(bad(
                        "password vault is busy in another process; try again",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(fs::TryLockError::Error(e)) => return Err(e),
        }
    }
    }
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

/// PBKDF2-HMAC-SHA256, dk_len <= 64 (two blocks). The
/// HMAC key pads are hashed once and the two digest states
/// cloned per round: rebuilding an HMAC from the master
/// password every round re-hashes a long master password
/// 1.2 million times, so derivation time grew with master
/// length instead of only with the round count.
fn derive(master: &str, salt: &[u8]) -> io::Result<[u8; 64]> {
    // Charged against the operation budget like every
    // other derivation: repeated vault opens in one
    // operation must not derive without bound. Both
    // PBKDF2 output blocks charge their rounds.
    if !crate::charge_kdf_operation(2 * ROUNDS as u64) {
        return Err(bad(
            "key derivation budget for this operation is exhausted",
        ));
    }
    use sha2::{Digest, Sha256};
    let mut key_block = [0u8; 64];
    if master.len() > 64 {
        let hashed = Sha256::digest(master.as_bytes());
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..master.len()].copy_from_slice(master.as_bytes());
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    wipe(&mut key_block);
    let inner0 = Sha256::new().chain_update(ipad);
    let outer0 = Sha256::new().chain_update(opad);
    wipe(&mut ipad);
    wipe(&mut opad);
    let hmac = |parts: &[&[u8]]| -> [u8; 32] {
        let mut inner = inner0.clone();
        for part in parts {
            inner.update(part);
        }
        let inner_hash = inner.finalize();
        outer0
            .clone()
            .chain_update(inner_hash)
            .finalize()
            .into()
    };
    let mut out = [0u8; 64];
    for block in 1..=2u32 {
        let mut u = hmac(&[salt, &block.to_be_bytes()]);
        let mut t = u;
        for _ in 1..ROUNDS {
            u = hmac(&[&u]);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        out[(block as usize - 1) * 32..block as usize * 32].copy_from_slice(&t);
    }
    Ok(out)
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
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut seen_names = std::collections::HashSet::new();
    for _ in 0..count {
        let nl = u32::from_be_bytes(take(data, &mut pos, 4)?.try_into().unwrap()) as usize;
        // 128 characters at up to four bytes each: the
        // name limit is in characters, as valid_name
        // states, not bytes.
        if nl == 0 || nl > 512 {
            return Err(bad("password vault is corrupt"));
        }
        let name = String::from_utf8(take(data, &mut pos, nl)?)
            .map_err(|_| bad("password vault is corrupt"))?;
        if valid_name(&name).is_err() || !seen_names.insert(name.clone())
        {
            return Err(bad("password vault is corrupt"));
        }
        let pl = u32::from_be_bytes(take(data, &mut pos, 4)?.try_into().unwrap()) as usize;
        if pl == 0 || pl > MAX_SAVED_PASSWORD_BYTES {
            return Err(bad("password vault is corrupt"));
        }
        let pw = String::from_utf8(take(data, &mut pos, pl)?)
            .map_err(|_| bad("password vault is corrupt"))?;
        entries.push((name, pw));
    }
    if pos != data.len() {
        return Err(bad("password vault is corrupt"));
    }
    Ok(entries)
}

/// A planted link at the vault path would redirect the
/// master-password vault to another file: loading would
/// read whatever it points at and storing would replace
/// the link target's directory entry. Refuse links and
/// non-regular files at the vault name itself.
fn refuse_vault_link(path: &std::path::Path) -> io::Result<()> {
    if crate::is_reparse_point(path)
        || fs::symlink_metadata(path)
            .is_ok_and(|m| m.file_type().is_symlink() || !m.is_file())
    {
        return Err(bad("password vault path is not a regular file"));
    }
    // A link at any ancestor folder redirects the vault
    // the same way one at the vault name does: checking
    // only the parent would follow a link planted one
    // level up, with a real folder beneath it. Every
    // ancestor as written is judged, so a relative
    // spelling or a `..` component cannot hide the link
    // it traverses. The operating system's own top-level
    // aliases are not planted links.
    let mut ancestor = path.parent();
    while let Some(dir) = ancestor {
        if dir.as_os_str().is_empty() {
            break;
        }
        let system_alias = matches!(
            dir.to_str(),
            Some("/tmp" | "/var" | "/etc" | "/home" | "/Users")
        );
        if !system_alias
            && (crate::is_reparse_point(dir)
                || fs::symlink_metadata(dir)
                    .is_ok_and(|m| m.file_type().is_symlink()))
        {
            return Err(bad(
                "password vault folder is a link; refusing to follow it",
            ));
        }
        ancestor = dir.parent();
    }
    Ok(())
}

fn load(master: &str) -> io::Result<Vec<(String, String)>> {
    if master.is_empty() {
        return Err(bad("master password must not be empty"));
    }
    let path = vault_path();
    refuse_vault_link(&path)?;
    let raw = match crate::read_capped_path(&path, MAX_VAULT_BYTES) {
        Ok(raw) if raw.len() > MAX_VAULT_BYTES => {
            return Err(bad("password vault is too large to read"));
        }
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(bad(
                "no password vault yet; add one first (passwords add <name>)",
            ));
        }
        Err(e) => {
            return Err(bad(&format!(
                "cannot read password vault {}: {e}",
                path.display()
            )));
        }
    };
    // The ciphertext is an offline verifier: a vault
    // found readable beyond its owner is restricted
    // before any key is derived from it, and one that
    // cannot be restricted refuses instead of being
    // used while exposed.
    crate::repair_private_file(&path)?;
    if raw.len() < 8 + 16 + 16 + 16 + 32 || &raw[..8] != MAGIC {
        return Err(bad("password vault is corrupt or not a RustRAR vault"));
    }
    let (salt, iv) = (&raw[8..24], &raw[24..40]);
    let (ct, tag) = raw[40..].split_at(raw.len() - 40 - 32);
    if ct.is_empty() || ct.len() % 16 != 0 {
        return Err(bad("password vault is corrupt"));
    }
    let mut keys = derive(master, salt)?;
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
    // The predecessor this update replaces, bound into
    // the install: a vault swapped in while the new
    // ciphertext is derived refuses instead of being
    // overwritten by an update built from its predecessor.
    let expected = crate::expected_target_state(&vault_path());
    // The same budgets load enforces, checked before any
    // derivation or write: a vault this build writes must
    // always be one it can read back.
    if entries.len() > MAX_ENTRIES {
        return Err(bad("too many saved passwords in the vault"));
    }
    let mut total = 4usize;
    let mut seen_names = std::collections::HashSet::new();
    for (name, password) in entries {
        valid_name(name)?;
        if !seen_names.insert(name.as_str()) {
            return Err(bad("duplicate saved password name in the vault"));
        }
        if password.is_empty() || password.len() > MAX_SAVED_PASSWORD_BYTES {
            return Err(bad(
                "saved password must be 1 byte to 1 MiB",
            ));
        }
        total = total
            .checked_add(8 + name.len() + password.len())
            .ok_or_else(|| bad("password vault is too large to write"))?;
    }
    // Magic, salt, IV, tag, and one padding block ride
    // along with the serialized entries.
    if total + 8 + 16 + 16 + 32 + 16 > MAX_VAULT_BYTES {
        return Err(bad("password vault is too large to write"));
    }
    let salt = random_bytes(16)?;
    let iv = random_bytes(16)?;
    let mut plain = serialize(entries);
    let pad = 16 - (plain.len() % 16);
    plain.extend(std::iter::repeat(pad as u8).take(pad));
    let mut keys = derive(master, &salt)?;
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
    refuse_vault_link(&path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    // Judged again after creating the folder: a link
    // swapped in for an ancestor while it was created
    // must not receive the vault.
    refuse_vault_link(&path)?;
    // The vault is encrypted, but its ciphertext is still
    // an offline verifier: it is installed owner-only
    // from creation (0600, or a protected owner-only DACL
    // on Windows) and verified as such, never inheriting
    // a shared folder's ACL and never keeping a
    // world-readable predecessor's mode or DACL.
    crate::atomic_write_private_expected(&path, &raw, expected)?;
    Ok(())
}

fn valid_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.chars().count() > 128
        || name.chars().any(|c| c.is_control())
    {
        return Err(bad("password name must be 1-128 chars, no control characters"));
    }
    Ok(())
}

/// Names only; passwords are never returned by listing.
pub fn vault_list(master: &str) -> io::Result<Vec<String>> {
    Ok(load(master)?.into_iter().map(|(n, _)| n).collect())
}

pub fn vault_get(master: &str, name: &str) -> io::Result<String> {
    // A name that cannot be in the vault fails before the
    // expensive derivation, not after it.
    valid_name(name)?;
    load(master)?
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, pw)| pw)
        .ok_or_else(|| bad(&format!("no saved password named {name:?}")))
}

/// Add or replace a saved password. Creates the vault on first use
/// (the master password given then becomes the vault's master).
/// Returns true when an existing saved password was
/// replaced, so callers announce the replacement
/// instead of reporting a plain save.
pub fn vault_add(master: &str, name: &str, password: &str) -> io::Result<bool> {
    vault_add_confirmed(master, name, password, true)
}

/// `vault_add` with the creation confirmation judged
/// under the update lock: when no vault exists at that
/// moment, the master being set must have been
/// confirmed by the caller, or the add refuses instead
/// of creating a vault under an unconfirmed master.
/// Judging existence before the lock would let a vault
/// deleted (or not yet created) between the caller's
/// check and the add turn an ordinary add into an
/// unconfirmed creation.
pub fn vault_add_confirmed(
    master: &str,
    name: &str,
    password: &str,
    creation_confirmed: bool,
) -> io::Result<bool> {
    valid_name(name)?;
    if password.is_empty() || password.len() > MAX_SAVED_PASSWORD_BYTES {
        return Err(bad("saved password must be 1 byte to 1 MiB"));
    }
    let _lock = vault_lock()?;
    let mut entries = if vault_exists() {
        load(master)?
    } else if creation_confirmed {
        Vec::new()
    } else {
        return Err(bad(
            "no password vault yet; confirm the master password to create it",
        ));
    };
    let replaced = entries.iter().any(|(n, _)| n == name);
    entries.retain(|(n, _)| n != name);
    entries.push((name.to_string(), password.to_string()));
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    store(master, &entries)?;
    Ok(replaced)
}

pub fn vault_delete(master: &str, name: &str) -> io::Result<()> {
    valid_name(name)?;
    let _lock = vault_lock()?;
    let mut entries = load(master)?;
    let before = entries.len();
    entries.retain(|(n, _)| n != name);
    if entries.len() == before {
        return Err(bad(&format!("no saved password named {name:?}")));
    }
    store(master, &entries)
}

pub fn vault_change_master(old: &str, new: &str) -> io::Result<()> {
    if new.is_empty() {
        return Err(bad("master password must not be empty"));
    }
    let _lock = vault_lock()?;
    let entries = load(old)?;
    store(new, &entries)
}

/// One secret line from stdin, bounded. The read stops at
/// the newline or the budget, whichever comes first, so a
/// piped line without a newline cannot fill memory; a
/// line past the budget refuses instead of truncating
/// into a different secret.
fn read_secret_line(prompt: &str) -> io::Result<String> {
    use std::io::Read as _;
    eprint!("{prompt}");
    let stdin = std::io::stdin();
    let mut locked = stdin.lock();
    let mut raw = Vec::new();
    // Read byte-wise through the buffered lock until the
    // newline: a bulk take() could buffer past it and
    // swallow the next prompt's line.
    let mut byte = [0u8; 1];
    loop {
        let n = locked.read(&mut byte)?;
        if n == 0 || byte[0] == b'\n' {
            break;
        }
        raw.push(byte[0]);
        if raw.len() > MAX_SECRET_LINE_BYTES + 1 {
            return Err(bad("secret line is too long"));
        }
    }
    if raw.last() == Some(&b'\r') {
        raw.pop();
    }
    if raw.len() > MAX_SECRET_LINE_BYTES {
        return Err(bad("secret line is too long"));
    }
    String::from_utf8(raw)
        .map_err(|_| bad("secret line is not valid UTF-8"))
}

/// Master password from RUSTAR_MASTER_PASSWORD, else one stdin line.
/// Never echoed by us; set the env var to avoid terminal echo.
/// The variable is removed from the environment at startup
/// and read from memory, so no child process inherits it.
pub fn master_from_env_or_stdin() -> io::Result<String> {
    if let Some(pw) = credential_env("RUSTAR_MASTER_PASSWORD") {
        return Ok(pw);
    }
    let pw = read_secret_line("Master password: ")?;
    if pw.is_empty() {
        return Err(bad("master password must not be empty"));
    }
    Ok(pw)
}

/// `passwords list|add <name>|delete <name>|change-master`
/// Saved password for `add` comes from RUSTAR_SAVED_PASSWORD or stdin.
pub fn passwords_cmd(args: &[String]) -> io::Result<()> {
    // Subactions fold case like commands; names and
    // secrets never do.
    let sub_owned = args
        .get(1)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let sub = sub_owned.as_str();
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
            valid_name(name)?;
            let creating = !vault_exists();
            let master_from_env =
                credential_env("RUSTAR_MASTER_PASSWORD").is_some();
            let master = master_from_env_or_stdin()?;
            if creating && !master_from_env {
                // The master typed here becomes the
                // vault's master: a typo would lock the
                // vault it just created, so it is
                // confirmed before anything is written.
                let again =
                    read_secret_line("Confirm master password: ")?;
                if again != master {
                    return Err(bad(
                        "master passwords do not match; vault not created",
                    ));
                }
            }
            let saved = match credential_env("RUSTAR_SAVED_PASSWORD") {
                Some(pw) => pw,
                None => read_secret_line(&format!(
                    "Password to save for {name:?}: "
                ))?,
            };
            // An environment master is the caller's own
            // confirmed value; a typed master counts as
            // confirmed only when the prompt above ran.
            // Either way the locked add re-judges whether
            // this is a creation.
            let creation_confirmed = master_from_env || creating;
            if vault_add_confirmed(&master, name, &saved, creation_confirmed)? {
                println!("replaced saved password {name:?}");
            } else {
                println!("saved password {name:?}");
            }
            Ok(())
        }
        "delete" | "remove" => {
            let name = args.get(2).ok_or_else(|| bad("passwords delete needs a name"))?;
            if args.len() > 3 {
                return Err(bad(
                    "passwords delete takes only a name; refusing to delete with extra arguments present",
                ));
            }
            valid_name(name)?;
            let master = master_from_env_or_stdin()?;
            vault_delete(&master, name)?;
            println!("deleted saved password {name:?}");
            Ok(())
        }
        "change-master" => {
            if args.len() > 2 {
                return Err(bad(
                    "passwords change-master takes no arguments; the new master password comes from RUSTAR_NEW_MASTER_PASSWORD or stdin, never argv",
                ));
            }
            let old = master_from_env_or_stdin()?;
            let new_from_env =
                credential_env("RUSTAR_NEW_MASTER_PASSWORD").is_some();
            let new = match credential_env("RUSTAR_NEW_MASTER_PASSWORD") {
                Some(pw) => pw,
                None => read_secret_line("New master password: ")?,
            };
            if !new_from_env {
                let again =
                    read_secret_line("Confirm new master password: ")?;
                if again != new {
                    return Err(bad(
                        "new master passwords do not match; master password not changed",
                    ));
                }
            }
            vault_change_master(&old, &new)?;
            println!("master password changed");
            Ok(())
        }
        _ => Err(bad(
            "usage: passwords list | add <name> | delete <name> | change-master (use a saved password with -pm<name>)",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn derive_matches_pbkdf2_vector() {
        let salt: Vec<u8> = (0u8..16).collect();
        assert_eq!(
            hex(&derive("master", &salt).unwrap()),
            "9391f1dd435af16c2648e49db9ad8a7ce16f97b86f62c5f9f72e6656c53fd2c617c1aa600c37c9fef5eb1794e3f58cb47ba14f7f552623b8f327c499399b532b"
        );
        // A master past the HMAC block size takes the
        // hashed-key path and still round-trips.
        let long = "m".repeat(5000);
        assert_ne!(derive(&long, &salt).unwrap(), derive("master", &salt).unwrap());
    }

    #[test]
    fn deserialize_rejects_duplicates_and_oversize() {
        let dup = serialize(&[
            ("a".to_string(), "one".to_string()),
            ("a".to_string(), "two".to_string()),
        ]);
        assert!(deserialize(&dup).is_err());
        let big = serialize(&[(
            "a".to_string(),
            "x".repeat(MAX_SAVED_PASSWORD_BYTES + 1),
        )]);
        assert!(deserialize(&big).is_err());
        let ok = serialize(&[("a".to_string(), "one".to_string())]);
        assert_eq!(deserialize(&ok).unwrap().len(), 1);
        // The name limit is 128 characters, not bytes: a
        // multibyte name inside it round-trips, and one
        // past it refuses by name.
        let wide = "\u{6f22}".repeat(100);
        assert!(valid_name(&wide).is_ok());
        let stored = serialize(&[(wide.clone(), "one".to_string())]);
        assert_eq!(deserialize(&stored).unwrap()[0].0, wide);
        assert!(valid_name(&"\u{6f22}".repeat(129)).is_err());
    }

    #[test]
    fn store_and_load_budgets() {
        let dir = std::env::temp_dir().join(format!(
            "rustrar-vault-budget-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vault = dir.join("passwords.vault");
        std::env::set_var("RUSTAR_VAULT", &vault);
        // Oversize saved password refuses before a vault
        // file appears.
        assert!(vault_add(
            "master",
            "work",
            &"x".repeat(MAX_SAVED_PASSWORD_BYTES + 1)
        )
        .is_err());
        assert!(!vault.exists());
        vault_add("master", "work", "saved").unwrap();
        assert_eq!(vault_get("master", "work").unwrap(), "saved");
        // Concurrent additions of different names all
        // survive: the mutation lock serializes the
        // load-modify-store sequence instead of letting
        // each writer store over the others' entries.
        let writers: Vec<_> = ["alpha", "beta", "gamma"]
            .into_iter()
            .map(|name| {
                std::thread::spawn(move || {
                    vault_add("master", name, "pw").unwrap();
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        assert_eq!(
            vault_list("master").unwrap(),
            ["alpha", "beta", "gamma", "work"]
        );
        // A symlink planted at the lock path refuses the
        // mutation instead of locking its target, and the
        // vault is unchanged once the link is removed.
        #[cfg(unix)]
        {
            let lock = dir.join("passwords.vault.lock");
            let _ = fs::remove_file(&lock);
            std::os::unix::fs::symlink(dir.join("elsewhere"), &lock).unwrap();
            assert!(vault_add("master", "delta", "pw").is_err());
            fs::remove_file(&lock).unwrap();
            vault_add("master", "delta", "pw").unwrap();
            assert_eq!(vault_get("master", "delta").unwrap(), "pw");
            vault_delete("master", "delta").unwrap();
        }
        // A symlink at the vault path itself refuses both
        // load and store instead of following it to the
        // target, and the target stays byte-identical.
        #[cfg(unix)]
        {
            let target = dir.join("vault-target");
            fs::rename(&vault, &target).unwrap();
            std::os::unix::fs::symlink(&target, &vault).unwrap();
            let before = fs::read(&target).unwrap();
            assert!(vault_list("master").is_err());
            assert!(vault_add("master", "delta", "pw").is_err());
            assert_eq!(fs::read(&target).unwrap(), before);
            fs::remove_file(&vault).unwrap();
            fs::rename(&target, &vault).unwrap();
            assert_eq!(vault_get("master", "work").unwrap(), "saved");
        }
        // Duplicate names refuse on store, before writing
        // a vault the loader would reject.
        assert!(store(
            "master",
            &[
                ("a".to_string(), "one".to_string()),
                ("a".to_string(), "two".to_string()),
            ]
        )
        .is_err());
        // A swapped-in oversize file refuses by size, and
        // the refusal leaves it byte-identical.
        let huge = vec![0u8; MAX_VAULT_BYTES + 1];
        fs::write(&vault, &huge).unwrap();
        let err = vault_list("master").unwrap_err().to_string();
        assert!(err.contains("too large"), "{err}");
        assert_eq!(fs::read(&vault).unwrap().len(), huge.len());
        // Extra arguments refuse before any prompt or
        // deletion.
        for args in [
            vec!["passwords", "list", "extra"],
            vec!["passwords", "delete", "work", "extra"],
            vec!["passwords", "change-master", "extra"],
        ] {
            let args: Vec<String> =
                args.into_iter().map(str::to_string).collect();
            assert!(passwords_cmd(&args).is_err(), "{args:?}");
        }
        // Overlapping updates serialize instead of each
        // storing the state it loaded: every concurrent
        // addition survives.
        let _ = fs::remove_file(&vault);
        let handles: Vec<_> = (0..4)
            .map(|i| {
                std::thread::spawn(move || {
                    vault_add("master", &format!("entry{i}"), "saved")
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
        let mut names = vault_list("master").unwrap();
        names.sort();
        assert_eq!(
            names,
            ["entry0", "entry1", "entry2", "entry3"]
        );
        // A world-readable predecessor does not keep the
        // stored vault world-readable.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                &vault,
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            vault_add("master", "modecheck", "saved").unwrap();
            let mode = fs::metadata(&vault)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        // A switch-shaped extra operand is an operand, not
        // a switch to swallow: the delete refuses on arity
        // and the entry survives.
        let args: Vec<String> = ["passwords", "delete", "entry0", "-o+"]
            .into_iter()
            .map(str::to_string)
            .collect();
        assert!(crate::run(&args).is_err());
        assert_eq!(vault_get("master", "entry0").unwrap(), "saved");
        // A symlinked vault path refuses instead of
        // following the link to its target, whichever
        // spelling names it, and the target is untouched.
        #[cfg(unix)]
        {
            let link_dir = dir.join("linkdir");
            fs::create_dir_all(&link_dir).unwrap();
            let link = link_dir.join("passwords.vault");
            std::os::unix::fs::symlink(&vault, &link).unwrap();
            let before = fs::read(&vault).unwrap();
            std::env::set_var("RUSTAR_VAULT", &link);
            assert!(vault_list("master").is_err());
            assert!(vault_add("master", "linked", "pw").is_err());
            assert!(
                fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "vault symlink was replaced by a regular file"
            );
            std::env::set_var("RUSTAR_VAULT", &vault);
            assert_eq!(fs::read(&vault).unwrap(), before);
        }
        // A symlinked ancestor above a real subfolder
        // refuses too: the vault and its parent are
        // regular, but the path reaches them through a
        // link, and the target stays byte-identical.
        #[cfg(unix)]
        {
            let sub = dir.join("sub");
            fs::create_dir_all(&sub).unwrap();
            let nested = sub.join("passwords.vault");
            fs::copy(&vault, &nested).unwrap();
            let link = dir.join("ancestor-link");
            std::os::unix::fs::symlink(&dir, &link).unwrap();
            let through = link.join("sub").join("passwords.vault");
            let before = fs::read(&nested).unwrap();
            std::env::set_var("RUSTAR_VAULT", &through);
            assert!(vault_list("master").is_err());
            assert!(vault_add("master", "linked", "pw").is_err());
            assert_eq!(fs::read(&nested).unwrap(), before);
            std::env::set_var("RUSTAR_VAULT", &vault);
        }
        // A world-readable vault is restricted by a plain
        // read, not only by the next update.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&vault, fs::Permissions::from_mode(0o644))
                .unwrap();
            assert!(!vault_list("master").unwrap().is_empty());
            let mode = fs::metadata(&vault).unwrap().permissions().mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Creation without a confirmed master refuses
        // under the lock and leaves no vault; confirmed
        // creation works, and an unconfirmed add to the
        // now-existing vault is an ordinary add.
        let _ = fs::remove_file(&vault);
        assert!(vault_add_confirmed("master", "work", "saved", false).is_err());
        assert!(!vault.exists());
        vault_add_confirmed("master", "work", "saved", true).unwrap();
        vault_add_confirmed("master", "home", "saved", false).unwrap();
        assert_eq!(vault_list("master").unwrap(), ["home", "work"]);
        std::env::remove_var("RUSTAR_VAULT");
        let _ = fs::remove_dir_all(&dir);
    }
}
