use std::io::{Read, Seek, Write};

#[cfg(feature = "compress")]
pub use self::enc::*;
use crate::Password;
use aes::cipher::{generic_array::GenericArray, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use lzma_rust::CountingWriter;
use rand::Rng;
use sha2::Digest;

type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

pub struct Aes256Sha256Decoder<R> {
    cipher: Cipher,
    input: R,
    done: bool,
    obuffer: Vec<u8>,
    ostart: usize,
    ofinish: usize,
    pos: usize,
}

impl<R: Read> Aes256Sha256Decoder<R> {
    pub fn new(input: R, properties: &[u8], password: &[u8]) -> Result<Self, crate::Error> {
        let cipher = Cipher::from_properties(properties, password)?;
        Ok(Self {
            input,
            cipher,
            done: false,
            obuffer: Default::default(),
            ostart: 0,
            ofinish: 0,
            pos: 0,
        })
    }

    fn get_more_data(&mut self) -> std::io::Result<usize> {
        if self.done {
            Ok(0)
        } else {
            self.ofinish = 0;
            self.ostart = 0;
            self.obuffer.clear();
            let mut ibuffer = [0; 512];
            let readin = self.input.read(&mut ibuffer)?;
            if readin == 0 {
                self.done = true;
                self.ofinish = self.cipher.do_final(&mut self.obuffer)?;
                Ok(self.ofinish)
            } else {
                let n = self
                    .cipher
                    .update(&mut ibuffer[..readin], &mut self.obuffer)?;
                self.ofinish = n;
                Ok(n)
            }
        }
    }
}

impl<R: Read> Read for Aes256Sha256Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.ostart >= self.ofinish {
            let mut n: usize;
            n = self.get_more_data()?;
            while n == 0 && !self.done {
                n = self.get_more_data()?;
            }
            if n == 0 {
                return Ok(0);
            }
        }

        if buf.is_empty() {
            return Ok(0);
        }
        let buf_len = self.ofinish - self.ostart;
        let size = buf_len.min(buf.len());
        buf[..size].copy_from_slice(&self.obuffer[self.ostart..self.ostart + size]);
        self.ostart += size;
        self.pos += size;
        Ok(size)
    }
}

impl<R: Read + Seek> Seek for Aes256Sha256Decoder<R> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        let len = self.ofinish - self.ostart;
        match pos {
            std::io::SeekFrom::Start(p) => {
                let n = (p as i64 - self.pos as i64).min(len as i64);

                if n < 0 {
                    Ok(0)
                } else {
                    self.ostart += n as usize;
                    Ok(p)
                }
            }
            std::io::SeekFrom::End(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Aes256 decoder unsupport seek from end",
            )),
            std::io::SeekFrom::Current(n) => {
                let n = n.min(len as i64);
                if n < 0 {
                    Ok(0)
                } else {
                    self.ostart += n as usize;
                    Ok(self.pos as u64 + n as u64)
                }
            }
        }
    }
}

/// Aggregate key-derivation work budget for one
/// operation, in bytes fed to SHA-256. The derivation
/// hashes salt + password + counter on every cycle, so
/// its cost is cycles x password length: a long
/// password, a forged cycle count, or many folders each
/// carrying their own AES coder all multiply the same
/// way, and a per-folder cap alone lets a small archive
/// demand unbounded hashing. The budget allows hundreds
/// of folders at the standard cycle count (each folder
/// carries its own salt, so a many-file non-solid
/// archive legitimately derives per folder) while still
/// bounding a forged archive to a small number of
/// maximum-count derivations. Identical coder properties
/// under the same password derive once and reuse the
/// key, so duplicated folders cost nothing extra. The
/// budget spans every archive an operation opens; it
/// resets only when the caller starts a new operation
/// (see `reset_kdf_budget`), never per archive, per
/// entry, or per validation candidate. The work total
/// belongs to one operation context, not to a thread:
/// parallel workers carrying that context charge the
/// same aggregate, so spawning more threads cannot
/// multiply the total derivation work an archive can
/// demand, while a separate concurrent operation has
/// its own total and neither resets nor spends the
/// other's. Work outside any context charges a shared
/// fallback total. Derivations
/// for writing are not charged: their cycle count and
/// folder count come from the caller, not from an
/// untrusted archive.
const KDF_WORK_BUDGET: u64 = 1 << 34;
const KDF_CACHE_ENTRIES: usize = 64;

/// Aggregate derivation work charged outside an
/// operation context.
static KDF_WORK: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// One operation's derivation-work total, shared by
/// every worker thread the operation carries it into.
#[derive(Clone)]
pub struct KdfOperationContext {
    work: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl KdfOperationContext {
    fn new() -> Self {
        Self {
            work: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }
}

thread_local! {
    static KDF_CONTEXT: std::cell::RefCell<Option<KdfOperationContext>> =
        const { std::cell::RefCell::new(None) };
}

/// The current thread's operation context, for carrying
/// into a worker thread with `with_kdf_operation_context`.
pub fn kdf_operation_context() -> Option<KdfOperationContext> {
    KDF_CONTEXT.with(|context| context.borrow().clone())
}

/// Run `work` under an operation context carried from
/// another thread, restoring the previous context after.
pub fn with_kdf_operation_context<T>(
    context: Option<KdfOperationContext>,
    work: impl FnOnce() -> T,
) -> T {
    let previous = KDF_CONTEXT.with(|slot| {
        let mut slot = slot.borrow_mut();
        let previous = slot.clone();
        *slot = context;
        previous
    });
    // A carried context may name a different operation
    // than this thread's cached keys came from.
    clear_kdf_cache();
    let result = work();
    KDF_CONTEXT.with(|slot| *slot.borrow_mut() = previous);
    clear_kdf_cache();
    result
}

/// Installs a carried operation context on this thread
/// until dropped, for worker closures that cannot be
/// wrapped in `with_kdf_operation_context`.
pub struct KdfContextGuard {
    previous: Option<KdfOperationContext>,
}

pub fn install_kdf_operation_context(
    context: Option<KdfOperationContext>,
) -> KdfContextGuard {
    let previous = KDF_CONTEXT.with(|slot| {
        let mut slot = slot.borrow_mut();
        let previous = slot.clone();
        *slot = context;
        previous
    });
    clear_kdf_cache();
    KdfContextGuard { previous }
}

impl Drop for KdfContextGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        KDF_CONTEXT.with(|slot| *slot.borrow_mut() = previous);
        clear_kdf_cache();
    }
}

/// Marks one operation for the derivation budget. A
/// nested guard shares the operation already running on
/// this thread; a guard on another thread starts its
/// own operation instead of resetting or spending a
/// concurrent operation's total.
pub struct KdfOperationGuard {
    previous: Option<KdfOperationContext>,
}

impl KdfOperationGuard {
    pub fn begin() -> Self {
        let previous = kdf_operation_context();
        if previous.is_none() {
            KDF_CONTEXT.with(|slot| {
                *slot.borrow_mut() = Some(KdfOperationContext::new());
            });
            clear_kdf_cache();
        }
        Self { previous }
    }
}

impl Drop for KdfOperationGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        KDF_CONTEXT.with(|slot| *slot.borrow_mut() = previous);
        clear_kdf_cache();
    }
}

struct KdfState {
    // (SHA-256 of the password, coder properties, key, IV).
    // The password itself is never retained.
    cache: Vec<([u8; 32], Vec<u8>, [u8; 32], [u8; 16])>,
}

thread_local! {
    static KDF_STATE: std::cell::RefCell<KdfState> =
        const { std::cell::RefCell::new(KdfState { cache: Vec::new() }) };
}

/// Charge `work` against the aggregate budget. The
/// charge lands before deriving, and a charge that
/// would pass the budget is refused without counting,
/// so concurrent workers cannot each spend up to the
/// budget on their own.
fn charge_kdf_work(work: u64) -> Result<(), crate::Error> {
    let context = kdf_operation_context();
    let counter = context
        .as_ref()
        .map(|context| &*context.work)
        .unwrap_or(&KDF_WORK);
    let mut total = counter.load(std::sync::atomic::Ordering::SeqCst);
    loop {
        let next = total
            .checked_add(work)
            .filter(|next| *next <= KDF_WORK_BUDGET)
            .ok_or_else(|| {
                crate::Error::other("AES256 key derivation work limit exceeded")
            })?;
        match counter.compare_exchange_weak(
            total,
            next,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        ) {
            Ok(_) => return Ok(()),
            Err(current) => total = current,
        }
    }
}

/// Start a fresh aggregate derivation budget, dropping
/// any cached keys. The caller invokes this at an
/// operation boundary; opening or writing an archive
/// inside the operation does not reset the budget, so
/// reopening per entry or validating candidate after
/// candidate cannot multiply the total derivation work.
pub fn reset_kdf_budget() {
    match kdf_operation_context() {
        Some(context) => {
            context.work.store(0, std::sync::atomic::Ordering::SeqCst)
        }
        None => KDF_WORK.store(0, std::sync::atomic::Ordering::SeqCst),
    }
    KDF_STATE.with(|state| {
        wipe_kdf_cache(&mut state.borrow_mut());
    });
}

/// Drop cached keys without resetting the work total.
/// Opening or writing an archive calls this so derived
/// keys are not retained across archives, while the
/// aggregate work budget keeps counting across the
/// whole operation.
pub(crate) fn clear_kdf_cache() {
    KDF_STATE.with(|state| {
        wipe_kdf_cache(&mut state.borrow_mut());
    });
}

fn wipe_kdf_cache(state: &mut KdfState) {
    for (_, _, key, _) in state.cache.iter_mut() {
        for byte in key.iter_mut() {
            // SAFETY: volatile writes keep the wipe from
            // being optimized away; the buffer is valid.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
    state.cache.clear();
}

#[cfg(test)]
pub(crate) fn exhaust_kdf_budget_for_test() {
    KDF_WORK.store(KDF_WORK_BUDGET, std::sync::atomic::Ordering::SeqCst);
}

/// Serializes tests that reset, exhaust, or depend on
/// the process-wide budget: a reset or exhaustion in
/// one test must not land inside another test's
/// derivations.
#[cfg(test)]
pub(crate) fn kdf_budget_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn get_aes_key(properties: &[u8], password: &[u8]) -> Result<([u8; 32], [u8; 16]), crate::Error> {
    get_aes_key_charged(properties, password, true)
}

/// Derivation for writing: the parameters are the
/// caller's own, so the untrusted-input budget does not
/// apply, but the exact-shape rules still do.
#[cfg(feature = "compress")]
fn get_aes_key_for_write(
    properties: &[u8],
    password: &[u8],
) -> Result<([u8; 32], [u8; 16]), crate::Error> {
    get_aes_key_charged(properties, password, false)
}

fn get_aes_key_charged(
    properties: &[u8],
    password: &[u8],
    charge_budget: bool,
) -> Result<([u8; 32], [u8; 16]), crate::Error> {
    if properties.len() < 2 {
        return Err(crate::Error::other("AES256 properties too short"));
    }
    let b0 = properties[0];
    let num_cycles_power = b0 & 63;
    let b1 = properties[1];
    let iv_size = ((b0 >> 6 & 1) + (b1 & 15)) as usize;
    let salt_size = ((b0 >> 7 & 1) + (b1 >> 4)) as usize;
    // Exact shape: the property block is the two size
    // bytes plus exactly the salt and IV they declare.
    // Trailing bytes are unaccounted coder parameters,
    // and a zero-length salt or IV makes the key and the
    // CBC chain deterministic across archives; no writer
    // produces either, so both refuse before derivation.
    if 2 + salt_size + iv_size != properties.len() {
        return Err(crate::Error::other(
            "AES256 properties size does not match salt and IV sizes",
        ));
    }
    if salt_size == 0 || iv_size == 0 {
        return Err(crate::Error::other("AES256 salt and IV must not be empty"));
    }
    let mut salt = vec![0u8; salt_size];
    salt.copy_from_slice(&properties[2..(2 + salt_size)]);
    let mut iv = [0u8; 16];
    iv[0..iv_size].copy_from_slice(&properties[(2 + salt_size)..(2 + salt_size + iv_size)]);
    if password.is_empty() {
        return Err(crate::Error::PasswordRequired);
    }
    // The cycle count is archive-controlled. Values above
    // 24 would make key derivation run for an impractical
    // time (and overflow the 32-bit shift at 32), so refuse
    // them before deriving. The 0x3f form skips iterated
    // hashing and uses password bytes as key material
    // directly; accepting it would let a forged archive
    // claim AES encryption with no key derivation at all,
    // so it refuses too.
    if num_cycles_power == 0x3f {
        return Err(crate::Error::other(
            "AES256 raw-key properties are not accepted",
        ));
    }
    if num_cycles_power > 24 {
        return Err(crate::Error::other(
            "AES256 key derivation cycle count is too large",
        ));
    }
    let aes_key = {
        // Charge the aggregate budget before deriving, and
        // reuse an identical derivation instead of paying
        // for it again per folder.
        let password_hash: [u8; 32] = sha2::Sha256::digest(password).into();
        let cached = KDF_STATE.with(|state| {
            state
                .borrow()
                .cache
                .iter()
                .find(|(hash, props, _, _)| {
                    *hash == password_hash && props.as_slice() == properties
                })
                .map(|(_, _, key, cached_iv)| (*key, *cached_iv))
        });
        if let Some((key, cached_iv)) = cached {
            return Ok((key, cached_iv));
        }
        // Charge at least one SHA-256 block per cycle: with
        // a short password the per-cycle update overhead,
        // not the byte count, is the real cost, and charging
        // bytes alone would let many high-cycle folders
        // through under the budget.
        if charge_budget {
            let work = (salt_size as u64 + password.len() as u64 + 8)
                .max(64)
                .checked_mul(1u64 << num_cycles_power)
                .ok_or_else(|| crate::Error::other("AES256 key derivation work limit exceeded"))?;
            charge_kdf_work(work)?;
        }
        let mut sha = sha2::Sha256::default();
        let mut extra = [0u8; 8];
        for _ in 0..(1u32 << num_cycles_power) {
            sha.update(&salt);
            sha.update(password);
            sha.update(extra);
            for item in &mut extra {
                *item = item.wrapping_add(1);
                if *item != 0 {
                    break;
                }
            }
        }
        let aes_key: [u8; 32] = sha.finalize().into();
        if charge_budget {
            KDF_STATE.with(|state| {
                let mut state = state.borrow_mut();
                if state.cache.len() >= KDF_CACHE_ENTRIES {
                    let (_, _, mut evicted, _) = state.cache.remove(0);
                    for byte in evicted.iter_mut() {
                        // SAFETY: see reset_kdf_budget.
                        unsafe { std::ptr::write_volatile(byte, 0) };
                    }
                }
                state
                    .cache
                    .push((password_hash, properties.to_vec(), aes_key, iv));
            });
        }
        aes_key
    };
    Ok((aes_key, iv))
}

struct Cipher {
    dec: Aes256CbcDec,
    buf: Vec<u8>,
}

impl Cipher {
    fn from_properties(properties: &[u8], password: &[u8]) -> Result<Self, crate::Error> {
        let (aes_key, iv) = get_aes_key(properties, password)?;
        Ok(Self {
            dec: Aes256CbcDec::new(&GenericArray::from(aes_key), &iv.into()),
            buf: Default::default(),
        })
    }

    fn update<W: std::io::Write>(
        &mut self,
        mut data: &mut [u8],
        mut output: W,
    ) -> std::io::Result<usize> {
        let mut n = 0;
        if !self.buf.is_empty() {
            assert!(self.buf.len() < 16);
            let end = 16 - self.buf.len();
            self.buf.extend_from_slice(&data[..end]);
            data = &mut data[end..];
            let block = GenericArray::from_mut_slice(&mut self.buf);
            self.dec.decrypt_block_mut(block);
            let out = block.as_slice();
            output.write_all(out)?;
            n += out.len();
            self.buf.clear();
        }

        for a in data.chunks_mut(16) {
            if a.len() < 16 {
                self.buf.extend_from_slice(a);
                break;
            }
            let block = GenericArray::from_mut_slice(a);
            self.dec.decrypt_block_mut(block);
            let out = block.as_slice();
            output.write_all(out)?;
            n += out.len();
        }
        Ok(n)
    }

    fn do_final(&mut self, output: &mut Vec<u8>) -> std::io::Result<usize> {
        if self.buf.is_empty() {
            output.clear();
            Ok(0)
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "IllegalBlockSize",
            ))
        }
    }
}
#[cfg(feature = "compress")]
mod enc {
    type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
    use super::*;
    pub struct Aes256Sha256Encoder<W> {
        output: CountingWriter<W>,
        enc: Aes256CbcEnc,
        buffer: Vec<u8>,
        done: bool,
        write_size: u32,
    }
    #[derive(Debug, Clone)]
    pub struct AesEncoderOptions {
        pub password: Password,
        pub iv: [u8; 16],
        pub salt: [u8; 16],
        pub num_cycles_power: u8,
    }

    /// The cycle count every folder is written with:
    /// 2^19 iterated SHA-256 rounds, the count the 7z
    /// format's reference writer uses. A lower count
    /// would make the password proportionally cheaper
    /// to brute-force than the format promises.
    pub const AES_NUM_CYCLES_POWER: u8 = 19;

    impl AesEncoderOptions {
        pub fn new(password: Password) -> Self {
            fn random_arr() -> [u8; 16] {
                let mut a = [0u8; 16];
                let mut r = rand::thread_rng();
                for i in a.iter_mut() {
                    *i = r.gen();
                }
                a
            }
            Self {
                password,
                iv: random_arr(),
                salt: random_arr(),
                num_cycles_power: AES_NUM_CYCLES_POWER,
            }
        }

        /// The same password with a fresh salt and IV, for
        /// the next folder. Reusing one salt/IV pair across
        /// folders derives the same key and CBC chain for
        /// every folder, so identical plaintext prefixes
        /// produce identical ciphertext and one folder's
        /// known plaintext leaks into the others. The
        /// cycle count is also raised to at least the
        /// standard count, so a caller-supplied weaker
        /// value is never written.
        pub fn refreshed(&self) -> Self {
            let mut next = Self::new(self.password.clone());
            next.num_cycles_power = self.num_cycles_power.max(AES_NUM_CYCLES_POWER);
            next
        }

        pub fn properties(&self) -> [u8; 34] {
            let mut props = [0u8; 34];
            self.write_properties(&mut props);
            props
        }

        #[inline]
        pub fn write_properties(&self, props: &mut [u8]) {
            assert!(props.len() >= 34);
            props[0] = (self.num_cycles_power & 0x3f) | 0xc0;
            props[1] = 0xff;
            props[2..18].copy_from_slice(&self.salt);
            props[18..34].copy_from_slice(&self.iv);
        }
    }

    impl<W> Aes256Sha256Encoder<W> {
        pub fn new(
            output: CountingWriter<W>,
            options: &AesEncoderOptions,
        ) -> Result<Self, crate::Error> {
            let (key, iv) =
                get_aes_key_for_write(&options.properties(), options.password.as_slice())?;

            Ok(Self {
                output,
                enc: Aes256CbcEnc::new(&GenericArray::from(key), &iv.into()),
                buffer: Default::default(),
                done: false,
                write_size: 0,
            })
        }

        #[inline(always)]
        fn write_block(&mut self, block: &mut [u8]) -> std::io::Result<()>
        where
            W: Write,
        {
            let block2 = GenericArray::from_mut_slice(block);
            self.enc.encrypt_block_mut(block2);
            self.output.write_all(block)?;
            self.write_size += block.len() as u32;
            Ok(())
        }
    }

    impl<W: Write> Write for Aes256Sha256Encoder<W> {
        fn write(&mut self, mut buf: &[u8]) -> std::io::Result<usize> {
            if self.done && !buf.is_empty() {
                return Ok(0);
            }
            if buf.is_empty() {
                self.done = true;
                self.flush()?;
                return self.output.write(buf);
            }
            let len = buf.len();
            if !self.buffer.is_empty() {
                assert!(self.buffer.len() < 16);
                if buf.len() + self.buffer.len() >= 16 {
                    let buffer = &self.buffer[..];
                    let end = 16 - buffer.len();

                    let mut block = [0u8; 16];
                    block[0..buffer.len()].copy_from_slice(buffer);
                    block[buffer.len()..16].copy_from_slice(&buf[..end]);
                    // let block2 = GenericArray::from_mut_slice(&mut block);
                    // self.enc.encrypt_block_mut(block2);
                    // self.output.write_all(&block)?;
                    // self.write_size += block.len() as _;
                    self.write_block(&mut block)?;
                    self.buffer.clear();
                    buf = &buf[end..];
                } else {
                    // self.buffer.drain(..start);
                    self.buffer.extend_from_slice(buf);
                    return Ok(len);
                }
            }

            for data in buf.chunks(16) {
                if data.len() < 16 {
                    self.buffer.extend_from_slice(data);
                    break;
                }
                let mut block = [0u8; 16];
                block.copy_from_slice(data);
                self.write_block(&mut block)?;
            }

            Ok(len)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if !self.buffer.is_empty() && self.done {
                assert!(self.buffer.len() < 16);
                let mut block = [0u8; 16];
                block[..self.buffer.len()].copy_from_slice(&self.buffer);
                self.write_block(&mut block)?;
                self.buffer.clear();
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_operation_contexts_are_independent() {
        let _lock = kdf_budget_test_lock();
        // One operation exhausts its own total; a second
        // operation on another thread still derives, and
        // a worker carrying the first context is charged
        // to the first operation.
        let exhausted = std::thread::spawn(|| {
            let _guard = KdfOperationGuard::begin();
            let context = kdf_operation_context().unwrap();
            let charged = charge_kdf_work(KDF_WORK_BUDGET).is_ok();
            let worker = std::thread::spawn(move || {
                let _installed =
                    install_kdf_operation_context(Some(context));
                charge_kdf_work(1).is_ok()
            });
            charged && charge_kdf_work(1).is_err() && !worker.join().unwrap()
        });
        let fresh = std::thread::spawn(|| {
            let _guard = KdfOperationGuard::begin();
            get_aes_key(&[8 | 0x40, 0x10, 1, 2], b"password").is_ok()
        });
        assert!(exhausted.join().unwrap());
        assert!(fresh.join().unwrap());
        reset_kdf_budget();
    }

    #[test]
    fn aes_key_cycles_are_bounded() {
        let _lock = kdf_budget_test_lock();
        reset_kdf_budget();
        // One salt byte and one IV byte: b0 carries the
        // cycle count plus the IV-size high bit, b1 the
        // salt-size high nibble.
        for cycles in [25u8, 31, 32, 62] {
            assert!(
                get_aes_key(&[cycles | 0x40, 0x10, 1, 2], b"password").is_err(),
                "cycles power {cycles} must refuse before derivation"
            );
        }
        assert!(get_aes_key(&[0x40, 0x10, 1, 2], b"password").is_ok());
        // The raw-key form does no iterated hashing and
        // must refuse, not derive a password-byte key.
        assert!(get_aes_key(&[0x3f | 0x40, 0x10, 1, 2], b"password").is_err());
    }

    #[test]
    fn aes_properties_must_be_exact_shape() {
        let _lock = kdf_budget_test_lock();
        reset_kdf_budget();
        // Trailing bytes past the declared salt and IV.
        assert!(get_aes_key(&[0x40, 0x10, 1, 2, 3], b"password").is_err());
        // Declared salt/IV longer than the block.
        assert!(get_aes_key(&[0xc0, 0xff, 1, 2], b"password").is_err());
        // Empty salt or empty IV: deterministic key/chain.
        assert!(get_aes_key(&[0x40, 0x00, 2], b"password").is_err());
        assert!(get_aes_key(&[0x00, 0x10, 1], b"password").is_err());
        assert!(get_aes_key(&[0x00, 0x00], b"password").is_err());
    }

    #[test]
    fn aes_key_work_budget_covers_long_passwords_and_aggregate() {
        let _lock = kdf_budget_test_lock();
        reset_kdf_budget();
        // A 1 MiB password at a modest cycle count hashes
        // gigabytes: refused before deriving, not after.
        let long = vec![b'x'; 1024 * 1024];
        assert!(get_aes_key(&[15 | 0x40, 0x10, 1, 2], &long).is_err());
        // An ordinary derivation succeeds and is cached:
        // the identical coder under the same password
        // reuses it even with the budget spent, while a
        // different salt is charged and refused.
        let first = get_aes_key(&[8 | 0x40, 0x10, 1, 2], b"password").unwrap();
        exhaust_kdf_budget_for_test();
        assert_eq!(
            get_aes_key(&[8 | 0x40, 0x10, 1, 2], b"password").unwrap(),
            first
        );
        assert!(get_aes_key(&[8 | 0x40, 0x10, 3, 2], b"password").is_err());
        // Opening another archive drops cached keys but
        // must not restart the work count: the same coder
        // now re-derives and is charged, so it refuses
        // while the operation budget is spent.
        clear_kdf_cache();
        assert!(get_aes_key(&[8 | 0x40, 0x10, 1, 2], b"password").is_err());
        // Only an explicit operation-boundary reset
        // restores the budget; opening another archive
        // does not (the reader no longer resets it).
        reset_kdf_budget();
        assert!(get_aes_key(&[8 | 0x40, 0x10, 3, 2], b"password").is_ok());
        // Short passwords charge a block per cycle, not
        // just their bytes: 2^20 cycles at 16 charged
        // bytes would fit in the remaining 32 MiB, the
        // per-cycle floor does not.
        reset_kdf_budget();
        KDF_WORK.store(
            KDF_WORK_BUDGET - 32 * 1024 * 1024,
            std::sync::atomic::Ordering::SeqCst,
        );
        assert!(get_aes_key(&[20 | 0x40, 0x10, 1, 2], b"password").is_err());
        reset_kdf_budget();
    }

    #[test]
    fn aes_key_work_budget_is_aggregate_across_threads() {
        let _lock = kdf_budget_test_lock();
        reset_kdf_budget();
        // Leave room for exactly one small derivation.
        // Workers on other threads charge the same total:
        // the first succeeds and every later one refuses,
        // where a per-thread budget would let each worker
        // derive once. Distinct salts keep the per-thread
        // key cache from reusing the first derivation.
        let charge = 64u64 << 8;
        KDF_WORK.store(
            KDF_WORK_BUDGET - charge,
            std::sync::atomic::Ordering::SeqCst,
        );
        let mut handles = Vec::new();
        for salt in 1..=4u8 {
            handles.push(std::thread::spawn(move || {
                get_aes_key(&[8 | 0x40, 0x10, salt, 2], b"password").is_ok()
            }));
        }
        let succeeded = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(succeeded, 1, "workers share one aggregate budget");
        // A worker spawned after the budget is spent is
        // charged against the spent total, not a fresh one.
        let late = std::thread::spawn(|| {
            get_aes_key(&[8 | 0x40, 0x10, 9, 2], b"password").is_ok()
        });
        assert!(!late.join().unwrap());
        reset_kdf_budget();
    }

    #[cfg(feature = "compress")]
    #[test]
    fn test_aes_codec() {
        let _lock = kdf_budget_test_lock();
        reset_kdf_budget();
        let mut encoded = vec![];
        let mut writer = CountingWriter::new(&mut encoded);
        let pwd: Password = "1234".into();
        let options = AesEncoderOptions::new(pwd.clone());
        let mut enc = Aes256Sha256Encoder::new(writer, &options).unwrap();
        let original = include_bytes!("./aes256sha256.rs");
        enc.write_all(original).expect("encode data");
        enc.write(&[]);

        let mut encoded_data = &encoded[..];
        let mut dec =
            Aes256Sha256Decoder::new(&mut encoded_data, &options.properties(), pwd.as_slice())
                .unwrap();

        let mut decoded = vec![];
        std::io::copy(&mut dec, &mut decoded);
        assert_eq!(&decoded[..original.len()], &original[..]);
    }
}
