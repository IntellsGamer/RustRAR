//! Native RAR4 (RAR 1.5-4.x format) decoder, batches
//! 5-6: container parsing (main/file/comment/AV/
//! subblock/end blocks), listing metadata, store
//! extraction, LZSS decompression for UNP_VER 29/36
//! methods 1-5 (Huffman tables with delta-coded
//! lengths, literals, matches, repeat distances,
//! low-distance nibble table, solid state), PPMd
//! compression blocks (variant-H order model, SEE
//! escape estimation, binary contexts, range coder,
//! solid model state), Unicode-encoded names, extended
//! times, split volumes (old `.rar`+`.r00` naming and
//! `.partN.rar`), AES-128 encryption (file data and
//! header encryption, SHA-1 key derivation), and
//! archive comments (CMT subblock, old comment block
//! when stored).
//!
//! Clean-room basis: the published RAR4 format layout
//! (block framing, file header fields, Unicode name
//! encoding, AES-128/SHA-1 derivation parameters are all
//! public format documentation), our own RAR5 decoder's
//! architecture, and general format knowledge. No UnRAR
//! source was read for this module.
//!
//! Explicitly unsupported for now (clear errors, never
//! wrong bytes; later batches):
//! - VM filter programs (batch 7): symbol 257 is parsed
//!   and reported. The standard filter transforms (delta,
//!   E8, E8E9, RGB) are implemented below for that batch;
//!   Itanium and audio transforms are stubbed.
//! - Pre-2.9 LZ generations (UNP_VER 15/20/26 compressed
//!   entries) and the pre-AES proprietary cipher.
//! - Compressed old-format comments (0x75 with method
//!   above store): skipped, comment not surfaced.
//!
//! Oracle-confirmation owed (original-created RAR4
//! fixtures, see DECODER-HARNESS.md) before the flag
//! defaults on: block framing bits (PPMd bit, table
//! reset bit), table-length delta/RLE symbol semantics,
//! length/distance slot formulas, low-distance nibble
//! condition, length-bonus thresholds, repeat-distance
//! length bonus, VM filter header encoding, header
//! encryption salt placement, split-entry header field
//! repetition, ext-time remainder scaling, versioned
//! name suffix handling, and the whole PPMd surface
//! (block header layout, order/memory encoding, escape
//! character convention, model update constants, SEE
//! and binary-context indexing, range-coder framing,
//! memory-exhaustion behavior). PPMd bit-exactness is
//! only provable against original-created PPMd
//! fixtures; until then the PPMd path is self-consistent
//! (mirrored test encoder) but unproven, and a mismatch
//! surfaces as a CRC failure, never silent wrong bytes
//! past the entry check. Every such assumption is
//! marked ORACLE-CONFIRM at its site.
//!
//! Wiring: only used when `RUSTRAR_NATIVE_DECODE=1`; the
//! default extraction path is unchanged.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const SIGNATURE: &[u8; 7] = b"Rar!\x1a\x07\x00";
/// Name cap: hostile name lengths must not force allocation.
/// HEAD_SIZE is u16 so headers are inherently bounded.
const MAX_NAME_SIZE: usize = 64 * 1024;
/// Comment cap: comments are surfaced as text, never bulk data.
const MAX_COMMENT_SIZE: u64 = 4 * 1024 * 1024;

pub fn is_rar4(path: &Path) -> bool {
    let mut sig = [0u8; 7];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut sig))
        .is_ok_and(|()| &sig == SIGNATURE)
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn corrupt(what: &str) -> io::Error {
    bad(format!("corrupt RAR4 archive: {what} (bad archive)"))
}

fn unsupported(what: &str) -> io::Error {
    bad(format!(
        "unsupported RAR4 feature: {what} is not supported by the native decoder yet (bad archive)"
    ))
}

fn wrong_password() -> io::Error {
    bad("wrong password: password is incorrect for this archive")
}

fn password_required() -> io::Error {
    bad("password required: this archive is encrypted")
}

// CRC32 (IEEE). Duplicated from rar5_decode (private there);
// header CRCs are the low 16 bits of this over the header
// bytes after the CRC field itself.
struct Crc32 {
    table: [u32; 256],
    state: u32,
}

impl Crc32 {
    fn new() -> Self {
        let mut table = [0u32; 256];
        for i in 0..256u32 {
            let mut c = i;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            table[i as usize] = c;
        }
        Crc32 { table, state: 0xFFFF_FFFF }
    }
    fn update(&mut self, data: &[u8]) {
        let mut crc = self.state;
        for &b in data {
            crc = self.table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
        }
        self.state = crc;
    }
    fn finish(&self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.update(data);
    c.finish()
}

fn u16le(d: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(off..off + 2)?.try_into().ok()?))
}

fn u32le(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(off..off + 4)?.try_into().ok()?))
}

/// One file entry header. Data portions are retained so the
/// caller can extract or skip without re-parsing; split
/// entries are resolved across volumes before being handed
/// out, so `portions` always holds the full data chain.
#[derive(Debug, Clone)]
#[allow(dead_code)] // metadata surface for verbose listing
pub struct Entry {
    /// Name bytes: UTF-8 when the Unicode-encoded form was
    /// present, otherwise the raw stored bytes (OEM/ANSI)
    /// for the caller's name decoding.
    pub name_bytes: Vec<u8>,
    pub is_dir: bool,
    pub unpacked_size: u64,
    /// Total packed size across all portions.
    pub packed_size: u64,
    pub attributes: u64,
    /// Unix mtime seconds from DOS time / ext time.
    pub mtime: Option<u32>,
    pub data_crc32: Option<u32>,
    /// Compression method 0 (store) .. 5.
    pub method: u64,
    pub solid: bool,
    /// Dictionary window bytes from the header flag bits
    /// (64 KiB .. 4 MiB).
    pub dictionary_size: u64,
    pub host_os: u8,
    /// Algorithm generation: 15/20/26/29/36.
    pub unp_ver: u8,
    pub is_encrypted: bool,
    /// 8-byte encryption salt when the salt flag is set.
    pub salt: Option<[u8; 8]>,
    pub split_before: bool,
    pub split_after: bool,
    pub portions: Vec<Portion>,
}

/// One volume's slice of an entry's packed data.
#[derive(Debug, Clone)]
pub struct Portion {
    pub path: PathBuf,
    pub offset: u64,
    pub len: u64,
}

impl Entry {
    pub fn name_lossy(&self) -> String {
        String::from_utf8_lossy(&self.name_bytes).into_owned()
    }
}

/// Decode the Unicode-encoded name form: plain bytes, a
/// 0x00 separator, then the encoded form. The encoded form
/// starts with a high byte; flag bytes carry four 2-bit
/// codes (most significant pair first): 0 = plain byte,
/// 1 = byte with the high byte, 2 = raw UTF-16LE unit,
/// 3 = copy a run from the plain part, optionally with a
/// byte correction added. This is the published encoding;
/// every read is bounds-checked and the output capped.
fn decode_unicode_name(raw: &[u8]) -> io::Result<Vec<u8>> {
    let sep = raw
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| corrupt("unicode name without separator"))?;
    let plain = &raw[..sep];
    let enc = &raw[sep + 1..];
    if enc.is_empty() {
        return Err(corrupt("unicode name without encoded form"));
    }
    let high = enc[0] as u16;
    let mut pos = 1usize;
    let mut flag_bits = 0u32;
    let mut flag_byte = 0u8;
    let mut units: Vec<u16> = Vec::new();
    while pos < enc.len() {
        if units.len() > MAX_NAME_SIZE {
            return Err(corrupt("unicode name too long"));
        }
        if flag_bits == 0 {
            flag_byte = enc[pos];
            pos += 1;
            flag_bits = 8;
            if pos > enc.len() {
                break;
            }
        }
        flag_bits -= 2;
        let code = (flag_byte >> flag_bits) & 3;
        match code {
            0 => {
                let b = *enc.get(pos).ok_or_else(|| corrupt("unicode name overrun"))?;
                pos += 1;
                units.push(b as u16);
            }
            1 => {
                let b = *enc.get(pos).ok_or_else(|| corrupt("unicode name overrun"))?;
                pos += 1;
                units.push((high << 8) | b as u16);
            }
            2 => {
                let lo = *enc.get(pos).ok_or_else(|| corrupt("unicode name overrun"))?;
                let hi = *enc
                    .get(pos + 1)
                    .ok_or_else(|| corrupt("unicode name overrun"))?;
                pos += 2;
                units.push(u16::from_le_bytes([lo, hi]));
            }
            _ => {
                let len_byte = *enc.get(pos).ok_or_else(|| corrupt("unicode name overrun"))?;
                pos += 1;
                let (run, correction) = if len_byte & 0x80 != 0 {
                    let c = *enc
                        .get(pos)
                        .ok_or_else(|| corrupt("unicode name overrun"))?;
                    pos += 1;
                    ((len_byte & 0x7F) as usize + 2, c)
                } else {
                    (len_byte as usize + 2, 0)
                };
                for _ in 0..run {
                    let idx = units.len();
                    let base = *plain
                        .get(idx)
                        .ok_or_else(|| corrupt("unicode name copy past plain part"))?;
                    units.push(base.wrapping_add(correction) as u16);
                }
            }
        }
    }
    Ok(String::from_utf16_lossy(&units).into_bytes())
}

/// DOS date/time (2-second resolution) to Unix seconds.
/// Returns None for zero/implausible fields.
fn dos_to_unix(dos: u32) -> Option<u32> {
    if dos == 0 {
        return None;
    }
    let sec = (dos & 0x1F) * 2;
    let min = (dos >> 5) & 0x3F;
    let hour = (dos >> 11) & 0x1F;
    let day = (dos >> 16) & 0x1F;
    let month = (dos >> 21) & 0x0F;
    let year = ((dos >> 25) & 0x7F) + 1980;
    if !(1..=12).contains(&month) || day == 0 || day > 31 || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    // Days since epoch via civil calendar arithmetic.
    let (y, m) = if month <= 2 {
        (year as i64 - 1, month as i64 + 9)
    } else {
        (year as i64, month as i64 - 3)
    };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + hour as i64 * 3600 + min as i64 * 60 + sec as i64;
    u32::try_from(secs).ok()
}

/// Parse the EXT_TIME field: a flags u16 with one nibble
/// per time (mtime, ctime, atime, arctime from the top
/// nibble down); nibble bit 3 = present, low bits = count
/// of sub-second remainder bytes. The mtime DOS part is
/// the FTIME field, so only its remainder bytes follow;
/// the other times carry a full DOS u32 plus remainder.
/// Returns (mtime_unix, bytes_consumed). The remainder
/// only refines below one second for our purposes except
/// the odd second DOS time cannot express: a remainder
/// of at least half the 2-second span adds one second.
/// ORACLE-CONFIRM: remainder byte order/scaling.
fn parse_ext_time(d: &[u8], ftime_dos: u32) -> io::Result<(Option<u32>, usize)> {
    let flags = u16le(d, 0).ok_or_else(|| corrupt("ext time flags truncated"))?;
    let mut pos = 2usize;
    let mut mtime = dos_to_unix(ftime_dos);
    for i in 0..4 {
        let nibble = (flags >> (12 - 4 * i)) & 0xF;
        if nibble & 0x8 == 0 {
            continue;
        }
        let extra = (nibble & 0x7) as usize;
        if extra > 3 {
            return Err(corrupt("ext time remainder count out of range"));
        }
        if i > 0 {
            // ctime/atime/arctime: full DOS time present.
            if d.get(pos..pos + 4).is_none() {
                return Err(corrupt("ext time truncated"));
            }
            pos += 4;
        }
        let rem = d
            .get(pos..pos + extra)
            .ok_or_else(|| corrupt("ext time remainder truncated"))?;
        pos += extra;
        if i == 0 && extra > 0 {
            // Remainder as a big-endian fraction of the
            // 2-second DOS span.
            let mut value: u64 = 0;
            for &b in rem {
                value = (value << 8) | b as u64;
            }
            let span = 1u64 << (8 * extra);
            if value * 2 >= span {
                mtime = mtime.map(|t| t + 1);
            }
        }
    }
    Ok((mtime, pos))
}

/// RAR4 AES-128 key/IV derivation (public parameters):
/// password as UTF-16LE plus the 8-byte salt, hashed with
/// SHA-1 for 262144 rounds, each round also feeding the
/// round counter as 3 little-endian bytes; IV bytes are
/// sampled from the running digest every 16384 rounds;
/// the key is the first 16 bytes of the final digest.
/// ORACLE-CONFIRM against original-created encrypted
/// fixtures (including non-ASCII passwords).
fn rar4_keys(password: &str, salt: &[u8; 8]) -> ([u8; 16], [u8; 16]) {
    use sha1::{Digest, Sha1};
    let mut raw: Vec<u8> = Vec::with_capacity(password.len() * 2 + 8);
    for unit in password.encode_utf16() {
        raw.extend_from_slice(&unit.to_le_bytes());
    }
    raw.extend_from_slice(salt);
    let mut ctx = Sha1::new();
    let mut iv = [0u8; 16];
    for i in 0..262144u32 {
        ctx.update(&raw);
        ctx.update([i as u8, (i >> 8) as u8, (i >> 16) as u8]);
        if i % 16384 == 0 {
            iv[(i / 16384) as usize] = ctx.clone().finalize()[19];
        }
    }
    let digest = ctx.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    (key, iv)
}

fn aes128_cipher(key: &[u8; 16]) -> aes::Aes128 {
    use aes::cipher::KeyInit;
    aes::Aes128::new_from_slice(key).expect("16-byte key")
}

fn decrypt_cbc_block(cipher: &aes::Aes128, prev: &mut [u8; 16], block: &mut [u8; 16]) {
    use aes::cipher::BlockDecrypt;
    let cipher_block = *block;
    let mut ga = aes::cipher::generic_array::GenericArray::clone_from_slice(block);
    cipher.decrypt_block(&mut ga);
    for i in 0..16 {
        block[i] = ga[i] ^ prev[i];
    }
    *prev = cipher_block;
}

/// Streaming AES-128-CBC decryptor over a bounded
/// ciphertext reader. Yields the zero-padded plaintext;
/// the caller knows the true length (store) or stops at
/// the unpacked quota (LZ).
struct CbcDecryptReader<R: Read> {
    inner: R,
    cipher: aes::Aes128,
    prev: [u8; 16],
    plain: [u8; 16],
    plain_pos: usize,
    plain_len: usize,
    cipher_left: u64,
}

impl<R: Read> CbcDecryptReader<R> {
    fn new(inner: R, key: &[u8; 16], iv: &[u8; 16], cipher_len: u64) -> Self {
        CbcDecryptReader {
            inner,
            cipher: aes128_cipher(key),
            prev: *iv,
            plain: [0u8; 16],
            plain_pos: 0,
            plain_len: 0,
            cipher_left: cipher_len,
        }
    }
}

impl<R: Read> Read for CbcDecryptReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.plain_pos >= self.plain_len {
            if self.cipher_left == 0 {
                return Ok(0);
            }
            if self.cipher_left < 16 {
                return Err(corrupt("encrypted data is not a whole number of blocks"));
            }
            let mut block = [0u8; 16];
            self.inner.read_exact(&mut block)?;
            self.cipher_left -= 16;
            decrypt_cbc_block(&self.cipher, &mut self.prev, &mut block);
            self.plain = block;
            self.plain_pos = 0;
            self.plain_len = 16;
        }
        let n = (self.plain_len - self.plain_pos).min(buf.len());
        buf[..n].copy_from_slice(&self.plain[self.plain_pos..self.plain_pos + n]);
        self.plain_pos += n;
        Ok(n)
    }
}

/// MSB-first bit stream over a bounded reader. The RAR4
/// compressed stream has no block-length framing, so bits
/// are pulled on demand; reading past the packed data is
/// a corrupt-stream error, never zero padding, except
/// that `peek` may look ahead into not-yet-real bits for
/// the Huffman lookup and `skip` then validates them.
struct BitStream<'r> {
    reader: &'r mut dyn Read,
    /// Bit reservoir, valid bits right-aligned in `count`
    /// low bits, oldest bit highest of those.
    reservoir: u64,
    count: u32,
    /// Set once the reader is exhausted; peeks pad with
    /// zeros but consuming past the real bits errors.
    eof: bool,
    real_bits_left: u64,
    total_bits: u64,
}

impl<'r> BitStream<'r> {
    fn new(reader: &'r mut dyn Read, packed_len: u64) -> Self {
        BitStream {
            reader,
            reservoir: 0,
            count: 0,
            eof: false,
            real_bits_left: packed_len.saturating_mul(8),
            total_bits: packed_len.saturating_mul(8),
        }
    }

    /// Discard bits up to the next byte boundary (the
    /// PPMd range coder is byte-oriented).
    /// ORACLE-CONFIRM that PPMd data starts byte-aligned
    /// after its block header.
    fn align_to_byte(&mut self) -> io::Result<()> {
        let consumed = self.total_bits - self.real_bits_left;
        let rem = (consumed % 8) as u32;
        if rem != 0 {
            self.skip(8 - rem)?;
        }
        Ok(())
    }

    fn fill(&mut self, want: u32) {
        while self.count < want && !self.eof {
            let mut byte = [0u8; 1];
            match self.reader.read(&mut byte) {
                Ok(1) => {
                    self.reservoir = (self.reservoir << 8) | byte[0] as u64;
                    self.count += 8;
                }
                _ => self.eof = true,
            }
        }
    }

    fn peek(&mut self, bits: u32) -> u32 {
        debug_assert!(bits <= 16);
        self.fill(bits);
        if self.count >= bits {
            ((self.reservoir >> (self.count - bits)) & ((1u64 << bits) - 1)) as u32
        } else {
            // Pad missing low bits with zeros for lookup;
            // skip() rejects consuming them.
            ((self.reservoir << (bits - self.count)) & ((1u64 << bits) - 1)) as u32
        }
    }

    fn skip(&mut self, bits: u32) -> io::Result<()> {
        if bits as u64 > self.real_bits_left {
            return Err(corrupt("compressed stream overruns packed data"));
        }
        self.fill(bits);
        if self.count < bits {
            return Err(corrupt("compressed stream truncated"));
        }
        self.count -= bits;
        self.reservoir &= if self.count == 64 { u64::MAX } else { (1u64 << self.count) - 1 };
        self.real_bits_left -= bits as u64;
        Ok(())
    }

    fn read(&mut self, bits: u32) -> io::Result<u32> {
        if bits == 0 {
            return Ok(0);
        }
        let value = self.peek(bits);
        self.skip(bits)?;
        Ok(value)
    }

    fn read_bit(&mut self) -> io::Result<bool> {
        Ok(self.read(1)? != 0)
    }
}

const LOOKUP_BITS: u32 = 9;

#[derive(Clone)]
struct Huffman {
    lookup: Vec<(i32, u8)>,
    counts: [u32; 16],
    symbols: Vec<u16>,
    max_len: u8,
}

impl Huffman {
    fn build(lengths: &[u8]) -> io::Result<Huffman> {
        let mut counts = [0u32; 16];
        for &len in lengths {
            if len > 15 {
                return Err(corrupt("Huffman code length over 15"));
            }
            counts[len as usize] += 1;
        }
        counts[0] = 0;
        // Oversubscribed tables are corrupt; incomplete
        // tables (single symbol, unused table) are
        // tolerated and undefined codes error at decode.
        let mut left: i64 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i64;
            if left < 0 {
                return Err(corrupt("oversubscribed Huffman table"));
            }
        }
        let mut symbols: Vec<u16> = Vec::new();
        for len in 1..=15u8 {
            for (sym, &l) in lengths.iter().enumerate() {
                if l == len {
                    symbols.push(sym as u16);
                }
            }
        }
        let max_len = (1..16).rev().find(|&l| counts[l] > 0).unwrap_or(0) as u8;
        let mut lookup = vec![(-1i32, 0u8); 1usize << LOOKUP_BITS];
        let mut code: u32 = 0;
        let mut prev_len = 0u8;
        for &sym in &symbols {
            let len = lengths[sym as usize];
            code <<= len - prev_len;
            if code >= (1u32 << len) {
                return Err(corrupt("oversubscribed Huffman table"));
            }
            if len <= LOOKUP_BITS as u8 {
                let shift = LOOKUP_BITS - len as u32;
                let start = (code << shift) as usize;
                for entry in &mut lookup[start..start + (1usize << shift)] {
                    *entry = (sym as i32, len);
                }
            }
            code += 1;
            prev_len = len;
        }
        Ok(Huffman { lookup, counts, symbols, max_len })
    }

    fn decode(&self, br: &mut BitStream) -> io::Result<u16> {
        if self.max_len == 0 {
            return Err(corrupt("symbol from empty Huffman table"));
        }
        let peek = br.peek(LOOKUP_BITS);
        let (sym, len) = self.lookup[peek as usize];
        if len > 0 {
            br.skip(len as u32)?;
            return Ok(sym as u16);
        }
        let mut code: i64 = 0;
        let mut first: i64 = 0;
        let mut index: i64 = 0;
        for len in 1..=self.max_len {
            code = (code << 1) | br.read(1)? as i64;
            let count = self.counts[len as usize] as i64;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(corrupt("invalid Huffman code"))
    }
}

// RAR 2.9/3.6 LZ tables: Main 299 (256 literals, 256 =
// end of block, 257 = VM filter, 258 = repeat last match,
// 259-262 = repeat distance, 263-298 = length slots),
// Distance 60, LowDist 16 (low nibble of large
// distances), Rep 28 (repeat-distance lengths).
// ORACLE-CONFIRM: table sizes against original fixtures.
const MAIN_SYMBOLS: usize = 299;
const DIST_SYMBOLS: usize = 60;
const LOWDIST_SYMBOLS: usize = 16;
const REP_SYMBOLS: usize = 28;
const LEVEL_SYMBOLS: usize = 20;
const TABLE_SIZE: usize = MAIN_SYMBOLS + DIST_SYMBOLS + LOWDIST_SYMBOLS + REP_SYMBOLS;

#[derive(Clone)]
struct Tables {
    main: Huffman,
    dist: Huffman,
    lowdist: Huffman,
    rep: Huffman,
}

/// Length slot inverse: (extra bits, base length).
/// ORACLE-CONFIRM slot formula.
fn length_slot_decode(slot: usize) -> (u32, usize) {
    if slot < 8 {
        (0, slot + 2)
    } else {
        let num_bits = ((slot >> 2) - 1) as u32;
        (num_bits, (((4 | (slot & 3)) << num_bits) + 2) as usize)
    }
}

/// Distance slot inverse: (extra bits, base distance).
/// ORACLE-CONFIRM slot formula.
fn distance_slot_decode(slot: usize) -> (u32, usize) {
    if slot < 4 {
        (0, slot + 1)
    } else {
        let num_bits = ((slot >> 1) - 1) as u32;
        (num_bits, (((2 | (slot & 1)) << num_bits) + 1) as usize)
    }
}

/// Extra length granted to far matches.
/// ORACLE-CONFIRM thresholds.
fn length_bonus(dist: usize) -> usize {
    (dist >= 0x2000) as usize + (dist >= 0x40000) as usize
}

/// Read one block's Huffman tables. A reset bit clears
/// the previous code lengths; the 20 level-code lengths
/// follow as nibbles (15 = zero-run escape, as in RAR5);
/// then TABLE_SIZE lengths are level-coded: symbols
/// 0-15 are deltas added to the previous length modulo
/// 16, 16/17 repeat the previous length, 18/19 are zero
/// runs (short/long forms). ORACLE-CONFIRM: reset bit,
/// delta semantics, and run-symbol assignment.
fn parse_tables(br: &mut BitStream, old_lengths: &mut [u8; TABLE_SIZE]) -> io::Result<Tables> {
    if br.read_bit()? {
        *old_lengths = [0u8; TABLE_SIZE];
    }
    let mut level_lengths = [0u8; LEVEL_SYMBOLS];
    let mut i = 0usize;
    while i < LEVEL_SYMBOLS {
        let value = br.read(4)? as u8;
        if value == 15 {
            let zeros = 1 + br.read(4)? as usize;
            if i + zeros > LEVEL_SYMBOLS {
                return Err(corrupt("level table zero run overruns table"));
            }
            i += zeros;
        } else {
            level_lengths[i] = value;
            i += 1;
        }
    }
    let level = Huffman::build(&level_lengths)?;
    if level.max_len == 0 {
        return Err(corrupt("empty level Huffman table"));
    }
    let mut lengths = [0u8; TABLE_SIZE];
    let mut filled = 0usize;
    while filled < TABLE_SIZE {
        let symbol = level.decode(br)? as usize;
        match symbol {
            0..=15 => {
                lengths[filled] = old_lengths[filled].wrapping_add(symbol as u8) & 0x0F;
                filled += 1;
            }
            16 | 17 => {
                if filled == 0 {
                    return Err(corrupt("code length repeat with no previous length"));
                }
                let prev = lengths[filled - 1];
                let repeat = if symbol == 16 {
                    3 + br.read(3)? as usize
                } else {
                    11 + br.read(7)? as usize
                };
                if filled + repeat > TABLE_SIZE {
                    return Err(corrupt("code length repeat overruns table"));
                }
                for slot in &mut lengths[filled..filled + repeat] {
                    *slot = prev;
                }
                filled += repeat;
            }
            18 | 19 => {
                let repeat = if symbol == 18 {
                    3 + br.read(3)? as usize
                } else {
                    11 + br.read(7)? as usize
                };
                if filled + repeat > TABLE_SIZE {
                    return Err(corrupt("code length zero run overruns table"));
                }
                filled += repeat;
            }
            _ => return Err(corrupt("invalid level symbol")),
        }
    }
    *old_lengths = lengths;
    let (main, rest) = lengths.split_at(MAIN_SYMBOLS);
    let (dist, rest) = rest.split_at(DIST_SYMBOLS);
    let (lowdist, rep) = rest.split_at(LOWDIST_SYMBOLS);
    let tables = Tables {
        main: Huffman::build(main)?,
        dist: Huffman::build(dist)?,
        lowdist: Huffman::build(lowdist)?,
        rep: Huffman::build(rep)?,
    };
    if tables.main.max_len == 0 {
        return Err(corrupt("empty main Huffman table"));
    }
    Ok(tables)
}

// ---- Standard filter transforms (batch 7 groundwork) ----
//
// In UNP_VER 29/36 streams these transforms are invoked
// through VM filter programs (symbol 257), which batch 7
// will interpret; the transforms themselves are
// implemented and unit-tested here so that batch only
// adds the interpreter and standard-program recognition.
// ORACLE-CONFIRM each transform against original-created
// filtered fixtures before wiring it into the stream.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(dead_code)] // wired in batch 7
enum FilterKind {
    Delta(u8),
    E8,
    E8E9,
    Rgb,
    Audio(u8),
    Itanium,
}

#[allow(dead_code)] // wired in batch 7
fn filter_decode(data: &[u8], offset: u64, kind: FilterKind) -> io::Result<Vec<u8>> {
    match kind {
        FilterKind::Delta(channels) => Ok(delta_decode(data, channels as usize)),
        FilterKind::E8 => Ok(e8_decode(data, offset, false)),
        FilterKind::E8E9 => Ok(e8_decode(data, offset, true)),
        FilterKind::Rgb => Ok(rgb_decode(data)),
        FilterKind::Audio(_) => Err(unsupported("audio filter transform")),
        FilterKind::Itanium => Err(unsupported("Itanium filter transform")),
    }
}

/// Inverse delta transform, interleaved form: each byte
/// is the difference from the byte `channels` positions
/// earlier in the same channel.
fn delta_decode(data: &[u8], channels: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    if channels == 0 {
        return out;
    }
    for i in channels..out.len() {
        out[i] = out[i].wrapping_add(out[i - channels]);
    }
    out
}

fn e8_decode_value(a: u32, pos: u32) -> u32 {
    const LIMIT: u32 = 0x0100_0000;
    if a & 0x8000_0000 != 0 && a.wrapping_add(pos) & 0x8000_0000 == 0 {
        a.wrapping_add(LIMIT)
    } else if a & 0x8000_0000 == 0 && a < LIMIT {
        a.wrapping_sub(pos)
    } else {
        a
    }
}

/// Inverse E8 (and optionally E9) call-address transform.
/// `offset` is the filter segment's start position in the
/// unpacked file.
fn e8_decode(data: &[u8], offset: u64, extended: bool) -> Vec<u8> {
    let mut out = data.to_vec();
    let mut cur = 0usize;
    while cur + 4 < out.len() {
        let byte = out[cur];
        cur += 1;
        if byte == 0xE8 || (extended && byte == 0xE9) {
            let pos = ((cur as u64 + offset) & 0x00FF_FFFF) as u32;
            let value = u32::from_le_bytes(out[cur..cur + 4].try_into().unwrap());
            let decoded = e8_decode_value(value, pos);
            out[cur..cur + 4].copy_from_slice(&decoded.to_le_bytes());
            cur += 4;
        }
    }
    out
}

/// Inverse RGB transform: 3-channel delta, then red and
/// blue are corrected by the green channel.
/// ORACLE-CONFIRM correction order.
fn rgb_decode(data: &[u8]) -> Vec<u8> {
    let mut out = delta_decode(data, 3);
    let mut i = 0usize;
    while i + 2 < out.len() {
        let green = out[i + 1];
        out[i] = out[i].wrapping_add(green);
        out[i + 2] = out[i + 2].wrapping_add(green);
        i += 3;
    }
    out
}

// ---- PPMd (batch 6) ----
//
// Clean-room PPMd variant-H model from the published
// algorithm description (Shkarin): order contexts with
// suffix links, per-context symbol frequencies with an
// escape frequency, SEE (secondary escape estimation)
// contexts for escape probability after the first
// escape, binary contexts for single-symbol contexts,
// successor contexts created on update, frequency
// rescaling, and a byte-oriented range coder.
//
// ORACLE-CONFIRM, heavily: every constant and formula
// below (frequency increments, rescale rule, SEE table
// shape/init/indexing/update, binary-context indexing
// and probability update, successor-context initial
// state, new-symbol frequency in escaped contexts,
// order capping, memory-exhaustion restart, range
// coder framing) is the published variant-H shape as
// recalled, not yet proven bit-exact against
// original-created PPMd fixtures. The mirrored test
// encoder proves self-consistency only. A mismatch
// against the original surfaces as a corrupt-stream or
// CRC error at the entry check, never as silently
// accepted wrong bytes.

const PPMD_MAX_ORDER: usize = 16;
const PPMD_MAX_FREQ: u16 = 124;
const PPMD_BIN_SCALE: u32 = 1 << 14;
const PPMD_RANGE_TOP: u32 = 1 << 24;
/// Published variant-H initial binary escape estimates,
/// one per group of 16 binary-context rows.
/// ORACLE-CONFIRM.
const PPMD_INIT_BIN_ESC: [u32; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];

/// Byte-oriented range decoder. `code` is primed with
/// the first five stream bytes; normalization shifts in
/// one byte at a time while `range` is below the top
/// threshold. Reading a few bytes past the packed data
/// (encoder flush tail) yields zeros; more than that is
/// a truncated stream. ORACLE-CONFIRM framing.
struct PpmdRangeDecoder {
    low: u32,
    code: u32,
    range: u32,
    overread: usize,
}

impl PpmdRangeDecoder {
    fn new(br: &mut BitStream) -> io::Result<PpmdRangeDecoder> {
        let mut dec = PpmdRangeDecoder {
            low: 0,
            code: 0,
            range: 0xFFFF_FFFF,
            overread: 0,
        };
        for _ in 0..5 {
            let byte = dec.next_byte(br)?;
            dec.code = (dec.code << 8) | byte as u32;
        }
        Ok(dec)
    }

    fn next_byte(&mut self, br: &mut BitStream) -> io::Result<u8> {
        match br.read(8) {
            Ok(byte) => Ok(byte as u8),
            Err(_) => {
                self.overread += 1;
                if self.overread > 16 {
                    Err(corrupt("PPMd stream truncated"))
                } else {
                    Ok(0)
                }
            }
        }
    }

    fn normalize(&mut self, br: &mut BitStream) -> io::Result<()> {
        while self.range < PPMD_RANGE_TOP {
            let byte = self.next_byte(br)?;
            self.code = (self.code << 8) | byte as u32;
            self.low <<= 8;
            self.range <<= 8;
        }
        Ok(())
    }

    /// Scale `range` by `total` and return the cumulative
    /// count the code value falls into.
    fn get_count(&mut self, total: u32) -> u32 {
        debug_assert!(total > 0);
        self.range /= total.max(1);
        if self.range == 0 {
            self.range = 1;
        }
        let count = self.code.wrapping_sub(self.low) / self.range;
        count.min(total.saturating_sub(1))
    }

    fn decode(
        &mut self,
        br: &mut BitStream,
        cum: u32,
        freq: u32,
    ) -> io::Result<()> {
        self.low = self.low.wrapping_add(self.range.wrapping_mul(cum));
        self.range = self.range.wrapping_mul(freq.max(1));
        self.normalize(br)
    }
}

/// Mirrored range encoder. Only the test encoder uses
/// it; it exists so PPMd tests can build streams the
/// decoder must reproduce byte-exactly.
#[allow(dead_code)]
struct PpmdRangeEncoder {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    out: Vec<u8>,
}

#[allow(dead_code)]
impl PpmdRangeEncoder {
    fn new() -> PpmdRangeEncoder {
        PpmdRangeEncoder {
            low: 0,
            range: 0xFFFF_FFFF,
            cache: 0,
            cache_size: 1,
            out: Vec::new(),
        }
    }

    fn shift_low(&mut self) {
        if self.low < 0xFF00_0000 || (self.low >> 32) != 0 {
            let carry = (self.low >> 32) as u8;
            self.out.push(self.cache.wrapping_add(carry));
            while self.cache_size > 1 {
                self.out.push(0xFFu8.wrapping_add(carry));
                self.cache_size -= 1;
            }
            self.cache = (self.low >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = (self.low & 0x00FF_FFFF) << 8;
    }

    fn encode(&mut self, cum: u32, freq: u32, total: u32) {
        self.range /= total.max(1);
        self.low += self.range as u64 * cum as u64;
        self.range = self.range.wrapping_mul(freq.max(1));
        while self.range < PPMD_RANGE_TOP {
            self.shift_low();
            self.range <<= 8;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.out
    }
}

#[derive(Clone)]
struct PpmdState {
    symbol: u8,
    freq: u8,
    /// Context for (this context + symbol), created on
    /// demand during model update.
    successor: Option<usize>,
}

#[derive(Clone)]
struct PpmdContext {
    /// States sorted by descending frequency (new
    /// symbols append at the end). Cumulative order is
    /// part of the wire format: encoder and decoder must
    /// maintain identical ordering. ORACLE-CONFIRM.
    stats: Vec<PpmdState>,
    /// Sum of state frequencies plus the escape
    /// frequency. ORACLE-CONFIRM escape accounting.
    summ_freq: u16,
    /// Context one order shorter (None only at root).
    suffix: Option<usize>,
    /// Context order (root = 0), capped at max_order.
    depth: usize,
}

impl PpmdContext {
    fn find(&self, symbol: u8) -> Option<usize> {
        self.stats.iter().position(|s| s.symbol == symbol)
    }
    fn freq_sum(&self) -> u32 {
        self.stats.iter().map(|s| s.freq as u32).sum()
    }
}

/// Secondary escape estimation context: `summ >> shift`
/// estimates the escape frequency; `count` decays the
/// estimate and periodically raises `shift`.
/// ORACLE-CONFIRM shape, init, and update.
#[derive(Clone, Copy)]
struct PpmdSee2 {
    summ: u16,
    shift: u8,
    count: u8,
}

#[derive(Clone)]
#[allow(dead_code)] // order_fall/run_length tracked for oracle tuning
struct PpmdModel {
    contexts: Vec<PpmdContext>,
    root: usize,
    /// Longest current context; decoding starts here and
    /// escapes along suffix links.
    max_context: usize,
    max_order: usize,
    /// Escapes taken for the last symbol (order fall).
    order_fall: usize,
    prev_success: bool,
    run_length: i32,
    init_rl: i32,
    bin_summ: [[u16; 64]; 128],
    see2: [[PpmdSee2; 16]; 25],
    char_mask: [bool; 256],
    esc_count: usize,
    /// Approximate model memory accounting against the
    /// header-declared cap. ORACLE-CONFIRM accounting
    /// and exhaustion behavior (restart vs restore).
    approx_used: usize,
    mem_cap: usize,
    escape_char: u8,
}

impl PpmdModel {
    fn new(max_order: usize, mem_cap: usize, escape_char: u8) -> PpmdModel {
        let max_order = max_order.clamp(1, PPMD_MAX_ORDER);
        let mut bin_summ = [[0u16; 64]; 128];
        for (i, row) in bin_summ.iter_mut().enumerate() {
            for (k, cell) in row.iter_mut().enumerate() {
                let esc = PPMD_INIT_BIN_ESC[i >> 4] / (k as u32 + 1);
                *cell = (PPMD_BIN_SCALE - esc.min(PPMD_BIN_SCALE - 1)) as u16;
            }
        }
        let mut see2 = [[PpmdSee2 { summ: 0, shift: 0, count: 7 }; 16]; 25];
        for (i, row) in see2.iter_mut().enumerate() {
            for (k, cell) in row.iter_mut().enumerate() {
                cell.summ = (((i as u32 + 3) << (k as u32 + 4)).min(0xFFFF)) as u16;
                cell.shift = k as u8 + 4;
                cell.count = 7;
            }
        }
        let mut model = PpmdModel {
            contexts: Vec::new(),
            root: 0,
            max_context: 0,
            max_order,
            order_fall: max_order,
            prev_success: false,
            run_length: -(max_order as i32) - 1,
            init_rl: -(max_order as i32) - 1,
            bin_summ,
            see2,
            char_mask: [false; 256],
            esc_count: 0,
            approx_used: 0,
            mem_cap: mem_cap.max(1 << 20),
            escape_char,
        };
        model.restart();
        model
    }

    /// Fresh model: one root context holding all 256
    /// symbols at frequency 1 with escape frequency 1.
    /// ORACLE-CONFIRM initial frequencies.
    fn restart(&mut self) {
        let stats = (0..=255u8)
            .map(|symbol| PpmdState { symbol, freq: 1, successor: None })
            .collect();
        self.contexts = vec![PpmdContext {
            stats,
            summ_freq: 257,
            suffix: None,
            depth: 0,
        }];
        self.root = 0;
        self.max_context = 0;
        self.order_fall = self.max_order;
        self.prev_success = false;
        self.run_length = self.init_rl;
        self.char_mask = [false; 256];
        self.esc_count = 0;
        self.approx_used = 96 + 256 * 16;
    }

    fn see_index(&self, ctx: usize) -> (usize, usize) {
        // ORACLE-CONFIRM: row from symbol count, column
        // from mean frequency.
        let context = &self.contexts[ctx];
        let num = context.stats.len();
        let row = num.saturating_sub(2).min(24);
        let avg = (context.summ_freq as usize) / num.max(1);
        let col = if avg == 0 {
            0
        } else {
            (31 - avg.leading_zeros() as usize).min(15)
        };
        (row, col)
    }

    /// Escape frequency estimate for a context reached
    /// after at least one escape; decays the SEE
    /// estimate. Returns (freq, see index).
    fn see_escape_freq(&mut self, ctx: usize) -> (u32, (usize, usize)) {
        let index = self.see_index(ctx);
        let see = &mut self.see2[index.0][index.1];
        let mean = ((see.summ >> see.shift) as u32).max(1);
        see.summ = see.summ.saturating_sub(mean as u16);
        see.count = see.count.saturating_sub(1);
        if see.count == 0 {
            see.count = 7;
            see.shift = (see.shift + 1).min(12);
            see.summ = see.summ.max(1u16 << see.shift);
        }
        (mean, index)
    }

    fn see_update(&mut self, index: (usize, usize), found: bool, esc_freq: u32, total: u32) {
        // ORACLE-CONFIRM: found adds back the estimate,
        // escape adds the whole total, so escapes raise
        // future escape estimates.
        let add = if found { esc_freq } else { total };
        let see = &mut self.see2[index.0][index.1];
        see.summ = see.summ.saturating_add(add.min(0xFFFF) as u16);
    }

    fn bin_index(&self, ctx: usize) -> (usize, usize) {
        // ORACLE-CONFIRM: row from state frequency and
        // previous success, column from suffix symbol
        // count.
        let context = &self.contexts[ctx];
        let freq = context.stats[0].freq.min(64) as usize;
        let row = ((freq - 1) << 1) | self.prev_success as usize;
        let suffix_stats = context
            .suffix
            .map(|s| self.contexts[s].stats.len())
            .unwrap_or(256);
        let col = suffix_stats.saturating_sub(1).min(63);
        (row.min(127), col)
    }

    fn bin_prob_update(&mut self, index: (usize, usize), matched: bool) -> u32 {
        let cell = &mut self.bin_summ[index.0][index.1];
        let prob = *cell as u32;
        let updated = if matched {
            prob + ((PPMD_BIN_SCALE - prob) >> 7)
        } else {
            prob - (prob >> 7)
        };
        *cell = updated.clamp(1, PPMD_BIN_SCALE - 1) as u16;
        prob
    }

    fn add_state(&mut self, ctx: usize, symbol: u8) {
        // New symbol in a context it escaped from (or a
        // suffix context needing a successor): frequency
        // 1, summ grows by 2 (symbol + escape).
        // ORACLE-CONFIRM.
        if self.contexts[ctx].stats.len() >= 256 {
            return;
        }
        self.contexts[ctx].stats.push(PpmdState {
            symbol,
            freq: 1,
            successor: None,
        });
        self.contexts[ctx].summ_freq =
            self.contexts[ctx].summ_freq.saturating_add(2);
        self.approx_used += 16;
    }

    /// Successor context for (ctx + symbol), creating it
    /// (and the suffix chain) on demand. A fresh
    /// successor starts as a binary context whose single
    /// state is the symbol that created it, frequency 1.
    /// At max order the successor is the capped context
    /// from the suffix chain. ORACLE-CONFIRM all of this.
    fn ensure_successor(&mut self, ctx: usize, symbol: u8) -> usize {
        if let Some(pos) = self.contexts[ctx].find(symbol) {
            if let Some(succ) = self.contexts[ctx].stats[pos].successor {
                return succ;
            }
        } else {
            self.add_state(ctx, symbol);
        }
        let depth = self.contexts[ctx].depth;
        let suffix = self.contexts[ctx].suffix;
        let succ = if depth >= self.max_order {
            match suffix {
                Some(s) => self.ensure_successor(s, symbol),
                None => self.root,
            }
        } else {
            let suffix_succ = match suffix {
                Some(s) => self.ensure_successor(s, symbol),
                None => self.root,
            };
            let id = self.contexts.len();
            self.contexts.push(PpmdContext {
                stats: vec![PpmdState { symbol, freq: 1, successor: None }],
                summ_freq: 1,
                suffix: Some(suffix_succ),
                depth: depth + 1,
            });
            self.approx_used += 96 + 16;
            id
        };
        if let Some(pos) = self.contexts[ctx].find(symbol) {
            self.contexts[ctx].stats[pos].successor = Some(succ);
        }
        succ
    }

    fn rescale(&mut self, ctx: usize) {
        // Halve frequencies (rounding up), keep order by
        // descending frequency, halve the escape too.
        // ORACLE-CONFIRM.
        let context = &mut self.contexts[ctx];
        let escape = (context.summ_freq as u32)
            .saturating_sub(context.freq_sum());
        for state in &mut context.stats {
            state.freq = ((state.freq as u16 + 1) >> 1).max(1) as u8;
        }
        context
            .stats
            .sort_by(|a, b| b.freq.cmp(&a.freq));
        let sum = context.freq_sum();
        context.summ_freq =
            (sum + ((escape + 1) >> 1).max(1)).min(0xFFFF) as u16;
    }

    /// Shared post-symbol update for decoder and the
    /// mirrored test encoder: learn the symbol in every
    /// escaped context, bump its frequency where found,
    /// advance to the successor context.
    fn update_model(
        &mut self,
        found_ctx: usize,
        symbol: u8,
        binary: bool,
        visited: &[usize],
    ) {
        for &ctx in visited {
            if self.contexts[ctx].find(symbol).is_none() {
                self.add_state(ctx, symbol);
            }
        }
        if binary {
            let state = &mut self.contexts[found_ctx].stats[0];
            if state.freq < 32 {
                state.freq += 1;
            }
            let freq = self.contexts[found_ctx].stats[0].freq;
            self.contexts[found_ctx].summ_freq = freq as u16 + 1;
        } else {
            let pos = self.contexts[found_ctx]
                .find(symbol)
                .expect("found symbol present");
            let context = &mut self.contexts[found_ctx];
            context.stats[pos].freq =
                context.stats[pos].freq.saturating_add(4);
            context.summ_freq = context.summ_freq.saturating_add(4);
            let freq = context.stats[pos].freq as u16;
            if freq > PPMD_MAX_FREQ {
                self.rescale(found_ctx);
            } else {
                // Bubble up past lower-frequency states.
                let context = &mut self.contexts[found_ctx];
                let mut pos = pos;
                while pos > 0
                    && context.stats[pos - 1].freq < context.stats[pos].freq
                {
                    context.stats.swap(pos - 1, pos);
                    pos -= 1;
                }
            }
        }
        let succ = self.ensure_successor(found_ctx, symbol);
        self.prev_success = visited.is_empty();
        self.run_length = if binary && visited.is_empty() {
            self.run_length + 1
        } else {
            self.init_rl
        };
        self.order_fall = visited.len();
        self.max_context = succ;
        if self.approx_used > self.mem_cap {
            // Memory exhausted: restart the model rather
            // than grow without bound on hostile input.
            // ORACLE-CONFIRM original restore behavior
            // and accounting; a mismatch desyncs into a
            // CRC failure, never silent wrong output.
            self.restart();
        }
    }

    fn decode_symbol(
        &mut self,
        br: &mut BitStream,
        rc: &mut PpmdRangeDecoder,
    ) -> io::Result<u8> {
        self.char_mask = [false; 256];
        self.esc_count = 0;
        let mut visited: Vec<usize> = Vec::new();
        let mut ctx = self.max_context;
        loop {
            let num_stats = self.contexts[ctx].stats.len();
            if num_stats == 1 {
                let (symbol, _freq) = {
                    let state = &self.contexts[ctx].stats[0];
                    (state.symbol, state.freq)
                };
                if self.char_mask[symbol as usize] {
                    self.esc_count = self.esc_count.max(1);
                    visited.push(ctx);
                    ctx = self.contexts[ctx]
                        .suffix
                        .ok_or_else(|| corrupt("PPMd escape past root context"))?;
                    continue;
                }
                let index = self.bin_index(ctx);
                let prob = self.bin_summ[index.0][index.1] as u32;
                let count = rc.get_count(PPMD_BIN_SCALE);
                if count < prob {
                    rc.decode(br, 0, prob)?;
                    self.bin_prob_update(index, true);
                    self.update_model(ctx, symbol, true, &visited);
                    return Ok(symbol);
                }
                rc.decode(br, prob, PPMD_BIN_SCALE - prob)?;
                self.bin_prob_update(index, false);
                self.char_mask[symbol as usize] = true;
                self.esc_count = 1;
                visited.push(ctx);
                ctx = self.contexts[ctx]
                    .suffix
                    .ok_or_else(|| corrupt("PPMd escape past root context"))?;
                continue;
            }
            if num_stats <= self.esc_count {
                // Every symbol here is already masked.
                visited.push(ctx);
                ctx = self.contexts[ctx]
                    .suffix
                    .ok_or_else(|| corrupt("PPMd escape past root context"))?;
                continue;
            }
            let unmasked: Vec<(u8, u32)> = self.contexts[ctx]
                .stats
                .iter()
                .filter(|s| !self.char_mask[s.symbol as usize])
                .map(|s| (s.symbol, s.freq as u32))
                .collect();
            let unmasked_sum: u32 = unmasked.iter().map(|(_, f)| f).sum();
            let (esc_freq, see_index) = if self.esc_count == 0 {
                let summ = self.contexts[ctx].summ_freq as u32;
                let esc = summ
                    .saturating_sub(self.contexts[ctx].freq_sum())
                    .max(1);
                (esc, None)
            } else {
                let (freq, index) = self.see_escape_freq(ctx);
                (freq, Some(index))
            };
            let total = unmasked_sum + esc_freq;
            let count = rc.get_count(total);
            if count < unmasked_sum {
                let mut cum = 0u32;
                let mut found = None;
                for (symbol, freq) in &unmasked {
                    if count < cum + freq {
                        found = Some((*symbol, cum, *freq));
                        break;
                    }
                    cum += freq;
                }
                let (symbol, cum, freq) =
                    found.ok_or_else(|| corrupt("PPMd symbol lookup failed"))?;
                rc.decode(br, cum, freq)?;
                if let Some(index) = see_index {
                    self.see_update(index, true, esc_freq, total);
                }
                self.update_model(ctx, symbol, false, &visited);
                return Ok(symbol);
            }
            rc.decode(br, unmasked_sum, esc_freq)?;
            if let Some(index) = see_index {
                self.see_update(index, false, esc_freq, total);
            }
            for state in &self.contexts[ctx].stats {
                self.char_mask[state.symbol as usize] = true;
            }
            self.esc_count = num_stats;
            visited.push(ctx);
            ctx = self.contexts[ctx]
                .suffix
                .ok_or_else(|| corrupt("PPMd escape past root context"))?;
        }
    }

    /// Mirrored encoder for tests; must make identical
    /// context, masking, SEE, binary, and update choices
    /// to `decode_symbol`.
    #[allow(dead_code)]
    fn encode_symbol(&mut self, enc: &mut PpmdRangeEncoder, symbol: u8) {
        self.char_mask = [false; 256];
        self.esc_count = 0;
        let mut visited: Vec<usize> = Vec::new();
        let mut ctx = self.max_context;
        loop {
            let num_stats = self.contexts[ctx].stats.len();
            if num_stats == 1 {
                let state_symbol = self.contexts[ctx].stats[0].symbol;
                if self.char_mask[state_symbol as usize] {
                    self.esc_count = self.esc_count.max(1);
                    visited.push(ctx);
                    ctx = self.contexts[ctx].suffix.expect("suffix exists");
                    continue;
                }
                let index = self.bin_index(ctx);
                let prob = self.bin_summ[index.0][index.1] as u32;
                if state_symbol == symbol {
                    enc.encode(0, prob, PPMD_BIN_SCALE);
                    self.bin_prob_update(index, true);
                    self.update_model(ctx, symbol, true, &visited);
                    return;
                }
                enc.encode(prob, PPMD_BIN_SCALE - prob, PPMD_BIN_SCALE);
                self.bin_prob_update(index, false);
                self.char_mask[state_symbol as usize] = true;
                self.esc_count = 1;
                visited.push(ctx);
                ctx = self.contexts[ctx].suffix.expect("suffix exists");
                continue;
            }
            if num_stats <= self.esc_count {
                visited.push(ctx);
                ctx = self.contexts[ctx].suffix.expect("suffix exists");
                continue;
            }
            let unmasked: Vec<(u8, u32)> = self.contexts[ctx]
                .stats
                .iter()
                .filter(|s| !self.char_mask[s.symbol as usize])
                .map(|s| (s.symbol, s.freq as u32))
                .collect();
            let unmasked_sum: u32 = unmasked.iter().map(|(_, f)| f).sum();
            let (esc_freq, see_index) = if self.esc_count == 0 {
                let summ = self.contexts[ctx].summ_freq as u32;
                let esc = summ
                    .saturating_sub(self.contexts[ctx].freq_sum())
                    .max(1);
                (esc, None)
            } else {
                let (freq, index) = self.see_escape_freq(ctx);
                (freq, Some(index))
            };
            let total = unmasked_sum + esc_freq;
            let mut cum = 0u32;
            let mut found = None;
            for (sym, freq) in &unmasked {
                if *sym == symbol {
                    found = Some((cum, *freq));
                    break;
                }
                cum += freq;
            }
            match found {
                Some((cum, freq)) => {
                    enc.encode(cum, freq, total);
                    if let Some(index) = see_index {
                        self.see_update(index, true, esc_freq, total);
                    }
                    self.update_model(ctx, symbol, false, &visited);
                    return;
                }
                None => {
                    enc.encode(unmasked_sum, esc_freq, total);
                    if let Some(index) = see_index {
                        self.see_update(index, false, esc_freq, total);
                    }
                    for state in &self.contexts[ctx].stats {
                        self.char_mask[state.symbol as usize] = true;
                    }
                    self.esc_count = num_stats;
                    visited.push(ctx);
                    ctx = self.contexts[ctx].suffix.expect("suffix exists");
                }
            }
        }
    }
}

/// VM filter interface (batch 7). The filter program
/// header is parsed (size encoding: 3 bits, escape to
/// 7 bits, escape to 16 bits; then that many program
/// bytes) so malformed streams still error as corrupt,
/// then the program is reported unsupported.
/// ORACLE-CONFIRM size encoding.
fn vm_filter_unsupported(br: &mut BitStream) -> io::Error {
    let parsed = (|| -> io::Result<usize> {
        let mut size = br.read(3)? as usize;
        if size == 7 {
            size = br.read(7)? as usize;
            if size == 15 {
                size = br.read(16)? as usize;
            } else {
                size += 7;
            }
        }
        if size > 64 * 1024 {
            return Err(corrupt("VM filter program too large"));
        }
        for _ in 0..size {
            br.read(8)?;
        }
        Ok(size)
    })();
    match parsed {
        Ok(_) => unsupported("VM filter program"),
        Err(e) => e,
    }
}

/// Parse `name.part<digits>.rar` (case-insensitive):
/// returns (prefix incl. ".part", number, digit width).
fn parse_part_name(name: &str) -> Option<(String, u32, usize)> {
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".rar") {
        return None;
    }
    let stem = &name[..name.len() - 4];
    let lower_stem = &lower[..lower.len() - 4];
    let part_at = lower_stem.rfind(".part")?;
    let digits = &stem[part_at + 5..];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let number: u32 = digits.parse().ok()?;
    Some((stem[..part_at + 5].to_string(), number, digits.len()))
}

/// Old-style volume extension number: `.r00` = volume 2,
/// `.r01` = volume 3, and so on. None for `.rar` itself.
fn old_volume_index(name: &str) -> Option<u32> {
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit('.').next()?;
    if ext.len() >= 3 && ext.starts_with('r') && ext[1..].bytes().all(|b| b.is_ascii_digit()) {
        ext[1..].parse::<u32>().ok().map(|n| n + 2)
    } else {
        None
    }
}

/// Candidate paths for volume `n` (1-based) of the set
/// whose first volume is `first`, most likely first.
/// `new_naming` is the main-header flag when known.
fn volume_candidates(first: &Path, n: u32, new_naming: Option<bool>) -> Vec<PathBuf> {
    let dir = first.parent().unwrap_or_else(|| Path::new(""));
    let name = first
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut out: Vec<PathBuf> = Vec::new();
    // .partN.rar scheme.
    let part_candidate = parse_part_name(&name).map(|(prefix, _first_no, width)| {
        dir.join(format!("{prefix}{n:0width$}.rar"))
    });
    // Old scheme: volume 1 is name.rar, volume k>1 is
    // name.r<k-2 as two digits>.
    let stem = name
        .rsplit_once('.')
        .map(|(s, _)| s.to_string())
        .unwrap_or_else(|| name.clone());
    let old_candidate = if n == 1 {
        dir.join(format!("{stem}.rar"))
    } else {
        dir.join(format!("{stem}.r{:02}", n - 2))
    };
    match new_naming {
        Some(true) => {
            if let Some(p) = part_candidate {
                out.push(p);
            }
            out.push(old_candidate);
        }
        _ => {
            out.push(old_candidate);
            if let Some(p) = part_candidate {
                out.push(p);
            }
        }
    }
    out.dedup();
    out
}

/// The first volume's path as derived from any volume's
/// name, for need-first-volume errors.
fn first_volume_path(path: &Path) -> PathBuf {
    volume_candidates(path, 1, None)
        .into_iter()
        .next()
        .unwrap_or_else(|| path.to_path_buf())
}

/// Sequential reader over an entry's data portions.
struct PortionReader {
    portions: std::vec::IntoIter<Portion>,
    current: Option<(File, u64)>,
}

impl PortionReader {
    fn new(entry: &Entry) -> PortionReader {
        PortionReader {
            portions: entry.portions.clone().into_iter(),
            current: None,
        }
    }
}

impl Read for PortionReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if buf.is_empty() {
                return Ok(0);
            }
            match &mut self.current {
                None => match self.portions.next() {
                    Some(portion) => {
                        let mut file = File::open(&portion.path)?;
                        file.seek(SeekFrom::Start(portion.offset))?;
                        self.current = Some((file, portion.len));
                    }
                    None => return Ok(0),
                },
                Some((file, left)) => {
                    if *left == 0 {
                        self.current = None;
                        continue;
                    }
                    let want = (*left).min(buf.len() as u64) as usize;
                    let n = file.read(&mut buf[..want])?;
                    if n == 0 {
                        return Err(corrupt("truncated entry data"));
                    }
                    *left -= n as u64;
                    return Ok(n);
                }
            }
        }
    }
}

#[derive(Clone)]
struct DecodeState {
    window: Vec<u8>,
    window_cap: usize,
    old_dist: [usize; 4],
    last_len: usize,
    old_lengths: [u8; TABLE_SIZE],
    /// PPMd model, persisting across solid entries and
    /// across PPMd blocks until a reset header or a
    /// non-solid entry clears it.
    ppmd: Option<PpmdModel>,
}

impl Default for DecodeState {
    fn default() -> Self {
        DecodeState {
            window: Vec::new(),
            window_cap: 4 * 1024 * 1024,
            old_dist: [0; 4],
            last_len: 0,
            old_lengths: [0u8; TABLE_SIZE],
            ppmd: None,
        }
    }
}

impl DecodeState {
    fn reset(&mut self) {
        self.window.clear();
        self.old_dist = [0; 4];
        self.last_len = 0;
        self.old_lengths = [0u8; TABLE_SIZE];
        self.ppmd = None;
    }
    fn push_window(&mut self, bytes: &[u8]) {
        self.window.extend_from_slice(bytes);
        let cap = self.window_cap.max(64 * 1024);
        if self.window.len() > cap + 1024 * 1024 {
            let excess = self.window.len() - cap;
            self.window.drain(..excess);
        }
    }
    fn trim_window(&mut self) {
        let cap = self.window_cap.max(64 * 1024);
        if self.window.len() > cap {
            let excess = self.window.len() - cap;
            self.window.drain(..excess);
        }
    }
}

struct Block {
    btype: u8,
    flags: u16,
    /// Full header bytes including the CRC field.
    header: Vec<u8>,
    data_offset: u64,
    data_size: u64,
    data_end: u64,
}

pub struct Archive {
    file: File,
    file_len: u64,
    pos: u64,
    first_path: PathBuf,
    cur_path: PathBuf,
    volume: u32,
    /// Main-header new-naming flag once seen.
    new_naming: Option<bool>,
    main_seen: bool,
    /// Current volume's headers are encrypted (main flag
    /// 0x0080): each following header is salt + AES-CBC.
    headers_encrypted: bool,
    pub archive_flags: u16,
    /// Archive comment from a CMT subblock or old comment
    /// block, when seen while iterating.
    pub comment: Option<String>,
    finished: bool,
    state: DecodeState,
    pending: Option<Entry>,
    extraction_begun: bool,
    password: Option<String>,
    /// Derived (key, iv) cache by salt: header encryption
    /// uses a fresh salt per header, file data one per
    /// entry; the SHA-1 derivation is deliberately slow.
    key_cache: Vec<([u8; 8], [u8; 16], [u8; 16])>,
}

impl Archive {
    pub fn open(path: &Path) -> io::Result<Archive> {
        Self::open_with_password(path, None)
    }

    pub fn open_with_password(path: &Path, password: Option<String>) -> io::Result<Archive> {
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();
        let mut sig = [0u8; 7];
        file.read_exact(&mut sig)
            .map_err(|_| corrupt("truncated signature"))?;
        if &sig != SIGNATURE {
            return Err(corrupt("not a RAR4 archive"));
        }
        Ok(Archive {
            file,
            file_len,
            pos: 7,
            first_path: path.to_path_buf(),
            cur_path: path.to_path_buf(),
            volume: 1,
            new_naming: None,
            main_seen: false,
            headers_encrypted: false,
            archive_flags: 0,
            comment: None,
            finished: false,
            state: DecodeState::default(),
            pending: None,
            extraction_begun: false,
            password,
            key_cache: Vec::new(),
        })
    }

    fn keys_for(&mut self, salt: &[u8; 8]) -> io::Result<([u8; 16], [u8; 16])> {
        if let Some((_, key, iv)) = self.key_cache.iter().find(|(s, _, _)| s == salt) {
            return Ok((*key, *iv));
        }
        let password = self.password.as_deref().ok_or_else(password_required)?;
        let (key, iv) = rar4_keys(password, salt);
        self.key_cache.push((*salt, key, iv));
        Ok((key, iv))
    }

    pub fn is_solid_archive(&self) -> bool {
        self.archive_flags & 0x0008 != 0
    }

    pub fn is_locked(&self) -> bool {
        self.archive_flags & 0x0004 != 0
    }

    pub fn has_recovery_record(&self) -> bool {
        self.archive_flags & 0x0040 != 0
    }

    pub fn volume_number(&self) -> u32 {
        self.volume
    }

    fn read_exact_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(off))?;
        self.file.read_exact(buf)
    }

    /// Read and validate one block header at `pos`,
    /// decrypting it first when this volume's headers are
    /// encrypted. Does not advance `pos`; the caller sets
    /// it to `data_end` (or into the data area).
    fn read_block(&mut self) -> io::Result<Block> {
        if self.headers_encrypted {
            self.read_encrypted_block()
        } else {
            self.read_plain_block()
        }
    }

    fn finish_block(&self, header: Vec<u8>, data_offset: u64) -> io::Result<Block> {
        let stored_crc = u16le(&header, 0).ok_or_else(|| corrupt("short block header"))?;
        if crc32(&header[2..]) as u16 != stored_crc {
            return Err(corrupt("block header CRC mismatch"));
        }
        let btype = header[2];
        let flags = u16le(&header, 3).unwrap_or(0);
        let head_size = u16le(&header, 5).unwrap_or(0) as usize;
        if head_size != header.len() {
            return Err(corrupt("block header size mismatch"));
        }
        let data_size = if flags & 0x8000 != 0 {
            u32le(&header, 7).ok_or_else(|| corrupt("block add-size truncated"))? as u64
        } else {
            0
        };
        let data_end = data_offset
            .checked_add(data_size)
            .ok_or_else(|| corrupt("block data size overflow"))?;
        if data_end > self.file_len {
            return Err(corrupt("block data past end of volume"));
        }
        Ok(Block { btype, flags, header, data_offset, data_size, data_end })
    }

    fn read_plain_block(&mut self) -> io::Result<Block> {
        let mut prefix = [0u8; 7];
        self.read_exact_at(self.pos, &mut prefix)
            .map_err(|_| corrupt("truncated block header"))?;
        let head_size = u16le(&prefix, 5).unwrap_or(0) as usize;
        if head_size < 7 {
            return Err(corrupt("block header size too small"));
        }
        let mut header = vec![0u8; head_size];
        self.read_exact_at(self.pos, &mut header)
            .map_err(|_| corrupt("truncated block header"))?;
        let data_offset = self.pos + head_size as u64;
        self.finish_block(header, data_offset)
    }

    /// Header encryption: an 8-byte salt precedes each
    /// header, whose bytes are AES-128-CBC encrypted and
    /// zero-padded to a block boundary. The first decrypted
    /// block reveals HEAD_SIZE, hence the ciphertext
    /// length. A header CRC mismatch on the first encrypted
    /// header is reported as a wrong password (there is no
    /// separate password check value in this format).
    /// ORACLE-CONFIRM salt placement.
    fn read_encrypted_block(&mut self) -> io::Result<Block> {
        let mut salt = [0u8; 8];
        self.read_exact_at(self.pos, &mut salt)
            .map_err(|_| corrupt("truncated encrypted header salt"))?;
        let (key, iv) = self.keys_for(&salt)?;
        let cipher = aes128_cipher(&key);
        let mut prev = iv;
        let mut first = [0u8; 16];
        self.read_exact_at(self.pos + 8, &mut first)
            .map_err(|_| corrupt("truncated encrypted header"))?;
        decrypt_cbc_block(&cipher, &mut prev, &mut first);
        let head_size = u16le(&first, 5).unwrap_or(0) as usize;
        if head_size < 7 {
            return Err(wrong_password());
        }
        let cipher_len = head_size.div_ceil(16) * 16;
        if self.pos + 8 + cipher_len as u64 > self.file_len {
            // A wrong password usually lands here (garbage
            // HEAD_SIZE); a genuinely truncated archive is
            // indistinguishable at this point.
            return Err(wrong_password());
        }
        let mut plain = Vec::with_capacity(cipher_len);
        plain.extend_from_slice(&first);
        let mut read = 16usize;
        while read < cipher_len {
            let mut block = [0u8; 16];
            self.read_exact_at(self.pos + 8 + read as u64, &mut block)
                .map_err(|_| corrupt("truncated encrypted header"))?;
            decrypt_cbc_block(&cipher, &mut prev, &mut block);
            plain.extend_from_slice(&block);
            read += 16;
        }
        if plain[head_size..].iter().any(|&b| b != 0) {
            return Err(wrong_password());
        }
        plain.truncate(head_size);
        let data_offset = self.pos + 8 + cipher_len as u64;
        self.finish_block(plain, data_offset)
            .map_err(|_| wrong_password())
    }

    fn need_first_volume(&self) -> io::Error {
        bad(format!(
            "this is not the first volume; open the first volume {} instead (bad archive)",
            first_volume_path(&self.first_path).display()
        ))
    }

    fn missing_volume(&self, n: u32, candidates: &[PathBuf]) -> io::Error {
        let names: Vec<String> = candidates.iter().map(|p| p.display().to_string()).collect();
        let mut msg = format!(
            "missing volume {}: volume {n} is required to continue",
            names.join(" (also tried ")
        );
        if names.len() > 1 {
            msg.push(')');
        }
        msg.push_str(" (bad archive)");
        bad(msg)
    }

    /// Advance to the next volume file, validating its
    /// signature. Main-header state resets; solid decoder
    /// state and the key cache persist.
    fn advance_volume(&mut self) -> io::Result<()> {
        let next = self.volume + 1;
        let candidates = volume_candidates(&self.first_path, next, self.new_naming);
        for candidate in &candidates {
            if let Ok(mut file) = File::open(candidate) {
                let mut sig = [0u8; 7];
                if file.read_exact(&mut sig).is_ok() && &sig == SIGNATURE {
                    self.file_len = file.metadata()?.len();
                    self.file = file;
                    self.cur_path = candidate.clone();
                    self.volume = next;
                    self.pos = 7;
                    self.main_seen = false;
                    self.headers_encrypted = false;
                    return Ok(());
                }
            }
        }
        Err(self.missing_volume(next, &candidates))
    }

    fn handle_main_header(&mut self, block: &Block) -> io::Result<()> {
        if self.main_seen {
            return Err(corrupt("second main header"));
        }
        if block.header.len() < 13 {
            return Err(corrupt("main header too small"));
        }
        self.main_seen = true;
        self.archive_flags = block.flags;
        self.new_naming = Some(block.flags & 0x0010 != 0);
        self.headers_encrypted = block.flags & 0x0080 != 0;
        // Opening a later volume directly: the file name
        // says so (.partN with N>1, or .rNN), whatever the
        // flags claim. Plain .rar with the volume flag but
        // no first-volume flag is the old-style first
        // volume and is accepted.
        if self.volume == 1 {
            let name = self
                .first_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let later_part = parse_part_name(&name).is_some_and(|(_, n, _)| n > 1);
            if later_part || old_volume_index(&name).is_some() {
                return Err(self.need_first_volume());
            }
        }
        Ok(())
    }
}

/// Parse a file (0x74) or subblock (0x7a) header; both
/// share the layout. `path`/`data_offset` locate this
/// portion's data area in its volume.
fn parse_file_header(block: &Block, path: &Path) -> io::Result<Entry> {
    let h = &block.header;
    if h.len() < 32 {
        return Err(corrupt("file header too small"));
    }
    let flags = block.flags;
    let mut pack_size = u32le(h, 7).unwrap_or(0) as u64;
    let mut unp_size = u32le(h, 11).unwrap_or(0) as u64;
    let host_os = h[15];
    let file_crc = u32le(h, 16).unwrap_or(0);
    let ftime = u32le(h, 20).unwrap_or(0);
    let unp_ver = h[24];
    let method_byte = h[25];
    let name_size = u16le(h, 26).unwrap_or(0) as usize;
    let attr = u32le(h, 28).unwrap_or(0);
    if !(0x30..=0x35).contains(&method_byte) {
        return Err(corrupt("file method out of range"));
    }
    if name_size > MAX_NAME_SIZE {
        return Err(corrupt("file name too long"));
    }
    let mut pos = 32usize;
    if flags & 0x0100 != 0 {
        let high_pack = u32le(h, pos).ok_or_else(|| corrupt("large-file fields truncated"))?;
        let high_unp =
            u32le(h, pos + 4).ok_or_else(|| corrupt("large-file fields truncated"))?;
        pack_size |= (high_pack as u64) << 32;
        unp_size |= (high_unp as u64) << 32;
        pos += 8;
    }
    let raw_name = h
        .get(pos..pos + name_size)
        .ok_or_else(|| corrupt("file name overruns header"))?;
    pos += name_size;
    let mut name_bytes = if flags & 0x0200 != 0 {
        decode_unicode_name(raw_name)?
    } else {
        raw_name.to_vec()
    };
    if flags & 0x0800 != 0 {
        // Versioned file: the stored name carries a
        // ";<version>" suffix that is not part of the
        // file name. ORACLE-CONFIRM suffix handling.
        if let Some(semi) = name_bytes.iter().rposition(|&b| b == b';') {
            if semi + 1 < name_bytes.len()
                && name_bytes[semi + 1..].iter().all(|b| b.is_ascii_digit())
            {
                name_bytes.truncate(semi);
            }
        }
    }
    let salt = if flags & 0x0400 != 0 {
        let bytes: [u8; 8] = h
            .get(pos..pos + 8)
            .ok_or_else(|| corrupt("encryption salt truncated"))?
            .try_into()
            .unwrap();
        pos += 8;
        Some(bytes)
    } else {
        None
    };
    let mut mtime = dos_to_unix(ftime);
    if flags & 0x1000 != 0 {
        let (ext_mtime, _consumed) = parse_ext_time(
            h.get(pos..).ok_or_else(|| corrupt("ext time truncated"))?,
            ftime,
        )?;
        if ext_mtime.is_some() {
            mtime = ext_mtime;
        }
    }
    let dict_bits = (flags >> 5) & 0x7;
    let is_dir = dict_bits == 0x7
        || name_bytes.last().is_some_and(|&b| b == b'\\' || b == b'/');
    let dictionary_size = if dict_bits == 0x7 {
        0
    } else {
        64 * 1024u64 << dict_bits
    };
    // The data area size is ADD_SIZE; it must agree with
    // PACK_SIZE for this portion. ORACLE-CONFIRM: split
    // portions repeat total UNP_SIZE/FILE_CRC and carry
    // their own PACK_SIZE.
    if block.data_size != pack_size {
        return Err(corrupt("file packed size disagrees with block add-size"));
    }
    Ok(Entry {
        name_bytes,
        is_dir,
        unpacked_size: unp_size,
        packed_size: pack_size,
        attributes: attr as u64,
        mtime,
        data_crc32: Some(file_crc),
        method: (method_byte - 0x30) as u64,
        solid: flags & 0x0010 != 0,
        dictionary_size,
        host_os,
        unp_ver,
        is_encrypted: flags & 0x0004 != 0,
        salt,
        split_before: flags & 0x0001 != 0,
        split_after: flags & 0x0002 != 0,
        portions: vec![Portion {
            path: path.to_path_buf(),
            offset: block.data_offset,
            len: pack_size,
        }],
    })
}

impl Archive {
    /// Next file entry, skipping main/subblock/end blocks
    /// and chaining volumes as needed. Split entries are
    /// resolved across volumes before being handed out.
    /// CMT comments are captured into `self.comment`.
    /// Returns Ok(None) at the final end block or at a
    /// clean EOF on a block boundary.
    pub fn next_entry(&mut self) -> io::Result<Option<Entry>> {
        loop {
            if self.finished {
                return Ok(None);
            }
            if self.pos >= self.file_len {
                self.finished = true;
                return Ok(None);
            }
            let block = self.read_block()?;
            match block.btype {
                0x73 => {
                    self.handle_main_header(&block)?;
                    self.pos = block.data_end;
                }
                0x74 => {
                    if !self.main_seen {
                        return Err(corrupt("file block before main header"));
                    }
                    let mut entry = parse_file_header(&block, &self.cur_path.clone())?;
                    self.pos = block.data_end;
                    if entry.split_before {
                        return Err(self.need_first_volume());
                    }
                    self.resolve_split(&mut entry)?;
                    // Solid successor after an unextracted
                    // entry: decode the pending entry to a
                    // sink so dictionary state is exact.
                    // Listing never pays for this.
                    if entry.solid && self.extraction_begun {
                        if let Some(prev) = self.pending.take() {
                            let mut sink = io::sink();
                            self.extract_to(&prev, &mut sink)?;
                        }
                    } else {
                        self.pending = None;
                    }
                    self.pending = Some(entry.clone());
                    return Ok(Some(entry));
                }
                0x7a => {
                    // Subblock: CMT comment, AV authenticity,
                    // RR recovery record, and others. Only
                    // the comment is surfaced; the rest are
                    // skipped by size (repair lives outside
                    // the decoder).
                    self.pos = block.data_end;
                    if self.main_seen {
                        if let Ok(sub) = parse_file_header(&block, &self.cur_path.clone()) {
                            if sub.name_bytes == b"CMT" {
                                self.capture_comment(&sub);
                            }
                        }
                    }
                }
                0x75 => {
                    // Old comment block: ADD_SIZE u32,
                    // UNP_SIZE u16, UNP_VER u8, METHOD u8,
                    // CRC u16 after the common header.
                    // Stored comments are surfaced;
                    // compressed ones use the old algorithm
                    // and are skipped.
                    self.pos = block.data_end;
                    self.capture_old_comment(&block);
                }
                0x7b => {
                    self.pos = block.data_end;
                    if block.flags & 0x0001 != 0 {
                        self.advance_volume()?;
                        continue;
                    }
                    self.finished = true;
                    return Ok(None);
                }
                _ => {
                    // Marker (0x72, only as the signature),
                    // old AV/subblock/recovery/sign blocks
                    // (0x76-0x79), and unknown types: skip
                    // by header + add-size.
                    self.pos = block.data_end;
                }
            }
        }
    }

    /// Resolve a split entry: consume end/main blocks and
    /// continuation file headers across volumes until the
    /// portion without split-after. Iteration resumes
    /// after the final portion's data.
    fn resolve_split(&mut self, entry: &mut Entry) -> io::Result<()> {
        while entry.split_after {
            if self.pos >= self.file_len {
                // Volume ended without an end block.
                self.advance_volume()?;
                continue;
            }
            let block = self.read_block()?;
            match block.btype {
                0x7b => {
                    self.pos = block.data_end;
                    if block.flags & 0x0001 != 0 {
                        self.advance_volume()?;
                    } else {
                        return Err(corrupt(
                            "split entry continues past final volume",
                        ));
                    }
                }
                0x73 => {
                    self.handle_main_header(&block)?;
                    self.pos = block.data_end;
                }
                0x74 => {
                    let portion = parse_file_header(&block, &self.cur_path.clone())?;
                    self.pos = block.data_end;
                    if !portion.split_before {
                        return Err(corrupt(
                            "expected split continuation, found new entry",
                        ));
                    }
                    if portion.name_bytes != entry.name_bytes {
                        return Err(corrupt("split continuation name mismatch"));
                    }
                    entry.packed_size += portion.packed_size;
                    entry.split_after = portion.split_after;
                    entry.portions.extend(portion.portions);
                }
                _ => {
                    self.pos = block.data_end;
                }
            }
        }
        Ok(())
    }

    /// Capture a CMT subblock's comment text. Decoding is
    /// best-effort and state-isolated: a comment that
    /// fails to decode never fails the archive listing.
    fn capture_comment(&mut self, sub: &Entry) {
        if sub.unpacked_size > MAX_COMMENT_SIZE || sub.is_encrypted {
            return;
        }
        let saved_state = self.state.clone();
        let saved_pending = self.pending.take();
        let saved_begun = self.extraction_begun;
        let mut data: Vec<u8> = Vec::new();
        let result = self.extract_to(sub, &mut data);
        self.state = saved_state;
        self.pending = saved_pending;
        self.extraction_begun = saved_begun;
        if result.is_ok() {
            self.comment = Some(String::from_utf8_lossy(&data).into_owned());
        }
    }

    fn capture_old_comment(&mut self, block: &Block) {
        let h = &block.header;
        if h.len() < 17 {
            return;
        }
        let method = h[14];
        if method != 0x30 || block.data_size > MAX_COMMENT_SIZE {
            return; // compressed old comment: skipped
        }
        let mut data = vec![0u8; block.data_size as usize];
        if self.read_exact_at(block.data_offset, &mut data).is_ok() {
            self.comment = Some(String::from_utf8_lossy(&data).into_owned());
        }
    }
}

impl Archive {
    pub fn extract_to(&mut self, entry: &Entry, out: &mut dyn Write) -> io::Result<u64> {
        self.extraction_begun = true;
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.portions.first().map(|x| (x.path.clone(), x.offset))
                == entry.portions.first().map(|x| (x.path.clone(), x.offset)))
        {
            self.pending = None;
        }
        if entry.is_dir {
            return Ok(0);
        }
        if entry.method > 0 && !matches!(entry.unp_ver, 29 | 36) {
            return Err(unsupported(&format!(
                "RAR {}.{} compression (UNP_VER {})",
                entry.unp_ver / 10,
                entry.unp_ver % 10,
                entry.unp_ver
            )));
        }
        if !entry.solid {
            self.state.reset();
        }
        self.state.window_cap = (entry.dictionary_size as usize).max(64 * 1024);
        // Resolve encryption before producing plaintext.
        // RAR4 has no password check value for file data:
        // a wrong password surfaces as a CRC failure (or
        // corrupt stream), matching the original's
        // behavior; header encryption detects it earlier.
        let keys = if entry.is_encrypted {
            if entry.unp_ver < 29 {
                return Err(unsupported("pre-AES proprietary cipher"));
            }
            let salt = entry
                .salt
                .ok_or_else(|| corrupt("encrypted entry without salt"))?;
            if entry.packed_size % 16 != 0 {
                return Err(corrupt("encrypted data is not block aligned"));
            }
            Some(self.keys_for(&salt)?)
        } else {
            None
        };
        let bounded = PortionReader::new(entry);
        let written = match &keys {
            Some((key, iv)) => {
                let mut reader =
                    CbcDecryptReader::new(bounded, key, iv, entry.packed_size);
                self.extract_entry_data(entry, &mut reader, out)?
            }
            None => {
                let mut reader = bounded;
                self.extract_entry_data(entry, &mut reader, out)?
            }
        };
        if entry.method == 0 && !entry.solid {
            self.state.reset();
        }
        Ok(written)
    }

    fn extract_entry_data(
        &mut self,
        entry: &Entry,
        reader: &mut dyn Read,
        out: &mut dyn Write,
    ) -> io::Result<u64> {
        if entry.method == 0 {
            self.extract_store(entry, reader, out)
        } else {
            self.extract_lz(entry, reader, out)
        }
    }

    fn extract_store(
        &mut self,
        entry: &Entry,
        reader: &mut dyn Read,
        out: &mut dyn Write,
    ) -> io::Result<u64> {
        if !entry.is_encrypted && entry.unpacked_size != entry.packed_size {
            return Err(corrupt("stored entry size mismatch"));
        }
        if entry.unpacked_size > entry.packed_size {
            return Err(corrupt("stored entry size mismatch"));
        }
        let mut remaining = entry.unpacked_size;
        let mut crc = Crc32::new();
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = reader.read(&mut buf[..want])?;
            if n == 0 {
                return Err(corrupt("truncated stored data"));
            }
            crc.update(&buf[..n]);
            if entry.solid {
                self.state.push_window(&buf[..n]);
            }
            out.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
        if entry.is_encrypted {
            let mut tail = Vec::new();
            reader.read_to_end(&mut tail)?;
            if tail.len() >= 16 || tail.iter().any(|&b| b != 0) {
                return Err(corrupt("encrypted padding is not zero"));
            }
        }
        if Some(crc.finish()) != entry.data_crc32 {
            return Err(bad(format!(
                "CRC failed for {} (checksum mismatch)",
                entry.name_lossy()
            )));
        }
        Ok(entry.unpacked_size)
    }

    /// Verify an entry without writing it out.
    pub fn test_entry(&mut self, entry: &Entry) -> io::Result<()> {
        let mut sink = io::sink();
        self.extract_to(entry, &mut sink)?;
        Ok(())
    }

    fn extract_lz(
        &mut self,
        entry: &Entry,
        reader: &mut dyn Read,
        out: &mut dyn Write,
    ) -> io::Result<u64> {
        let quota = entry.unpacked_size;
        let mut sink = Sink {
            out,
            crc: Crc32::new(),
            written: 0,
        };
        if quota > 0 {
            let mut br = BitStream::new(reader, entry.packed_size);
            let mut literals: Vec<u8> = Vec::with_capacity(4096);
            while sink.written + literals.len() as u64 <= quota {
                if sink.written + literals.len() as u64 == quota {
                    break;
                }
                // Block-type bit: 1 = PPMd block, 0 = LZ
                // block with fresh tables. ORACLE-CONFIRM
                // block framing. A PPMd block decodes to
                // the end of the entry (any following
                // blocks would need an end marker we do
                // not yet model; ORACLE-CONFIRM).
                if br.read_bit()? {
                    self.flush_literals(&mut literals, &mut sink)?;
                    self.decode_ppmd_block(
                        &mut br,
                        quota,
                        &mut literals,
                        &mut sink,
                    )?;
                    break;
                }
                let tables = parse_tables(&mut br, &mut self.state.old_lengths)?;
                self.decode_block(&tables, &mut br, quota, &mut literals, &mut sink)?;
            }
            self.flush_literals(&mut literals, &mut sink)?;
            if sink.written != quota {
                return Err(corrupt("decoded size does not match unpacked size"));
            }
        }
        if Some(sink.crc.finish()) != entry.data_crc32 {
            return Err(bad(format!(
                "CRC failed for {} (checksum mismatch)",
                entry.name_lossy()
            )));
        }
        self.state.trim_window();
        Ok(sink.written)
    }

    /// Decode one PPMd block to the entry quota.
    ///
    /// Block header layout as implemented (every field
    /// ORACLE-CONFIRM against original-created PPMd
    /// fixtures): one flags byte (bits 0-4 order, 0
    /// meaning 16; bit 5 escape character follows; bit 6
    /// reset model; bit 7 unused), one memory byte
    /// (cap = (byte + 1) MiB, clamped to 256 MiB), an
    /// optional escape-character byte (default 2), then
    /// byte alignment and the range-coded symbol stream.
    /// In the symbol stream the escape character quotes
    /// the next symbol: 0 = end of block, 1 = literal
    /// escape character. ORACLE-CONFIRM the whole
    /// convention, including whether the header is
    /// present on non-reset solid continuation blocks.
    fn decode_ppmd_block(
        &mut self,
        br: &mut BitStream,
        quota: u64,
        literals: &mut Vec<u8>,
        sink: &mut Sink,
    ) -> io::Result<()> {
        let flags = br.read(8)? as u8;
        let order_raw = flags & 0x1F;
        let order = if order_raw == 0 {
            PPMD_MAX_ORDER
        } else {
            (order_raw as usize).min(PPMD_MAX_ORDER)
        };
        let reset = flags & 0x40 != 0;
        let escape_present = flags & 0x20 != 0;
        let mem_byte = br.read(8)? as usize;
        let mem_cap = ((mem_byte + 1) << 20).min(256 << 20);
        let escape_char = if escape_present {
            br.read(8)? as u8
        } else {
            2
        };
        br.align_to_byte()?;
        if reset || self.state.ppmd.is_none() {
            self.state.ppmd = Some(PpmdModel::new(order, mem_cap, escape_char));
        } else if let Some(model) = &mut self.state.ppmd {
            model.escape_char = escape_char;
        }
        let mut model = self.state.ppmd.take().expect("model initialized");
        let result = (|| -> io::Result<()> {
            let mut rc = PpmdRangeDecoder::new(br)?;
            while sink.written + literals.len() as u64 < quota {
                let symbol = model.decode_symbol(br, &mut rc)?;
                let byte = if symbol == model.escape_char {
                    let next = model.decode_symbol(br, &mut rc)?;
                    match next {
                        0 => {
                            return Err(corrupt(
                                "PPMd end marker before unpacked size",
                            ))
                        }
                        1 => model.escape_char,
                        _ => {
                            return Err(corrupt(
                                "invalid PPMd escape sequence",
                            ))
                        }
                    }
                } else {
                    symbol
                };
                literals.push(byte);
                if literals.len() >= 64 * 1024 {
                    self.flush_literals(literals, sink)?;
                }
            }
            Ok(())
        })();
        self.state.ppmd = Some(model);
        result
    }

    fn decode_block(
        &mut self,
        tables: &Tables,
        br: &mut BitStream,
        quota: u64,
        literals: &mut Vec<u8>,
        sink: &mut Sink,
    ) -> io::Result<()> {
        loop {
            if sink.written + literals.len() as u64 >= quota {
                return Ok(());
            }
            let symbol = tables.main.decode(br)? as usize;
            match symbol {
                0..=255 => {
                    literals.push(symbol as u8);
                    if literals.len() >= 64 * 1024 {
                        self.flush_literals(literals, sink)?;
                    }
                }
                256 => {
                    self.flush_literals(literals, sink)?;
                    return Ok(());
                }
                257 => {
                    self.flush_literals(literals, sink)?;
                    return Err(vm_filter_unsupported(br));
                }
                258 => {
                    self.flush_literals(literals, sink)?;
                    let dist = self.state.old_dist[0];
                    let len = self.state.last_len;
                    if dist == 0 || len == 0 {
                        return Err(corrupt("repeat-last with no previous match"));
                    }
                    self.copy_match(dist, len, quota, sink)?;
                }
                259..=262 => {
                    self.flush_literals(literals, sink)?;
                    let index = symbol - 259;
                    let dist = self.state.old_dist[index];
                    if dist == 0 {
                        return Err(corrupt("repeat-distance with no such distance"));
                    }
                    let slot = tables.rep.decode(br)? as usize;
                    if slot >= REP_SYMBOLS {
                        return Err(corrupt("repeat length slot out of range"));
                    }
                    let (extra_bits, base) = length_slot_decode(slot);
                    let len = base + br.read(extra_bits)? as usize;
                    self.copy_match(dist, len, quota, sink)?;
                    self.state.old_dist.copy_within(0..index, 1);
                    self.state.old_dist[0] = dist;
                    self.state.last_len = len;
                }
                263..=298 => {
                    self.flush_literals(literals, sink)?;
                    let slot = symbol - 263;
                    let (extra_bits, base) = length_slot_decode(slot);
                    let encoder_len = base + br.read(extra_bits)? as usize;
                    let dslot = tables.dist.decode(br)? as usize;
                    if dslot >= DIST_SYMBOLS {
                        return Err(corrupt("distance slot out of range"));
                    }
                    let (dextra_bits, dbase) = distance_slot_decode(dslot);
                    // Large distances: high bits raw, low
                    // nibble Huffman-coded via LowDist.
                    // ORACLE-CONFIRM condition.
                    let dextra = if dextra_bits < 4 {
                        br.read(dextra_bits)? as usize
                    } else {
                        let high = br.read(dextra_bits - 4)? as usize;
                        let low = tables.lowdist.decode(br)? as usize;
                        if low >= LOWDIST_SYMBOLS {
                            return Err(corrupt("low-distance symbol out of range"));
                        }
                        (high << 4) | low
                    };
                    let dist = dbase + dextra;
                    let len = encoder_len + length_bonus(dist);
                    self.copy_match(dist, len, quota, sink)?;
                    self.state.old_dist = [
                        dist,
                        self.state.old_dist[0],
                        self.state.old_dist[1],
                        self.state.old_dist[2],
                    ];
                    self.state.last_len = len;
                }
                _ => return Err(corrupt("main symbol out of range")),
            }
        }
    }

    fn flush_literals(&mut self, literals: &mut Vec<u8>, sink: &mut Sink) -> io::Result<()> {
        if literals.is_empty() {
            return Ok(());
        }
        self.state.push_window(literals);
        sink.push(literals)?;
        literals.clear();
        Ok(())
    }

    fn copy_match(
        &mut self,
        dist: usize,
        len: usize,
        quota: u64,
        sink: &mut Sink,
    ) -> io::Result<()> {
        if dist == 0 || dist > self.state.window_cap.max(64 * 1024) {
            return Err(corrupt("match distance exceeds dictionary"));
        }
        if dist > self.state.window.len() {
            return Err(corrupt("match distance beyond decoded data"));
        }
        if sink.written + len as u64 > quota {
            return Err(corrupt("match exceeds unpacked size"));
        }
        let mut produced = 0usize;
        let mut buf = [0u8; 8192];
        while produced < len {
            let window_len = self.state.window.len();
            let start = window_len - dist;
            let run = (len - produced).min(dist).min(buf.len());
            buf[..run].copy_from_slice(&self.state.window[start..start + run]);
            self.state.push_window(&buf[..run]);
            sink.push(&buf[..run])?;
            produced += run;
        }
        Ok(())
    }
}

/// Output accounting for LZ decode: CRC + quota. Filter
/// segments do not exist in this batch's stream path (VM
/// filters are unsupported), so bytes are final on push.
struct Sink<'w> {
    out: &'w mut dyn Write,
    crc: Crc32,
    written: u64,
}

impl Sink<'_> {
    fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.crc.update(bytes);
        self.out.write_all(bytes)?;
        self.written += bytes.len() as u64;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustrar-rar4-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_block(btype: u8, flags: u16, extra: &[u8], data: &[u8]) -> Vec<u8> {
        let head_size = 7 + extra.len();
        let mut header = Vec::with_capacity(head_size);
        header.extend_from_slice(&[0, 0]);
        header.push(btype);
        header.extend_from_slice(&flags.to_le_bytes());
        header.extend_from_slice(&(head_size as u16).to_le_bytes());
        header.extend_from_slice(extra);
        let crc = crc32(&header[2..]) as u16;
        header[0..2].copy_from_slice(&crc.to_le_bytes());
        header.extend_from_slice(data);
        header
    }

    fn main_block(flags: u16) -> Vec<u8> {
        make_block(0x73, flags, &[0u8; 6], &[])
    }

    fn end_block(flags: u16) -> Vec<u8> {
        let mut extra = Vec::new();
        if flags & 0x0002 != 0 {
            extra.extend_from_slice(&[0u8; 4]);
        }
        if flags & 0x0004 != 0 {
            extra.extend_from_slice(&[0u8; 4]);
        }
        make_block(0x7b, flags, &extra, &[])
    }

    fn dos_time() -> u32 {
        ((2024 - 1980) << 25) | (1 << 21) | (15 << 16) | (12 << 11) | (30 << 5)
    }

    #[derive(Clone)]
    struct FileOpts {
        flags: u16,
        method: u8,
        unp_ver: u8,
        salt: Option<[u8; 8]>,
        unpacked: Option<u64>,
        crc: Option<u32>,
        raw_name: Option<Vec<u8>>,
        ext_time: Option<Vec<u8>>,
    }

    impl Default for FileOpts {
        fn default() -> Self {
            FileOpts {
                flags: 0x00c0, // dictionary 4 MiB
                method: 0x30,
                unp_ver: 29,
                salt: None,
                unpacked: None,
                crc: None,
                raw_name: None,
                ext_time: None,
            }
        }
    }

    fn file_block_typed(btype: u8, name: &str, data: &[u8], opts: &FileOpts) -> Vec<u8> {
        let raw_name = opts
            .raw_name
            .clone()
            .unwrap_or_else(|| name.as_bytes().to_vec());
        let unpacked = opts.unpacked.unwrap_or(data.len() as u64);
        let crc = opts.crc.unwrap_or_else(|| crc32(data));
        let mut flags = opts.flags | 0x8000;
        if opts.salt.is_some() {
            flags |= 0x0400;
        }
        if opts.ext_time.is_some() {
            flags |= 0x1000;
        }
        let mut extra = Vec::new();
        extra.extend_from_slice(&(data.len() as u32).to_le_bytes());
        extra.extend_from_slice(&(unpacked as u32).to_le_bytes());
        extra.push(2); // host: Windows
        extra.extend_from_slice(&crc.to_le_bytes());
        extra.extend_from_slice(&dos_time().to_le_bytes());
        extra.push(opts.unp_ver);
        extra.push(opts.method);
        extra.extend_from_slice(&(raw_name.len() as u16).to_le_bytes());
        extra.extend_from_slice(&0u32.to_le_bytes()); // attr
        if flags & 0x0100 != 0 {
            extra.extend_from_slice(&0u32.to_le_bytes());
            extra.extend_from_slice(&0u32.to_le_bytes());
        }
        extra.extend_from_slice(&raw_name);
        if let Some(salt) = &opts.salt {
            extra.extend_from_slice(salt);
        }
        if let Some(ext) = &opts.ext_time {
            extra.extend_from_slice(ext);
        }
        // ADD_SIZE is the first extra field slot after the
        // common header in the real layout: pack_size sits
        // where ADD_SIZE belongs, so `extra` as built is
        // exactly the header tail.
        make_block(btype, flags, &extra, data)
    }

    fn file_block(name: &str, data: &[u8], opts: &FileOpts) -> Vec<u8> {
        file_block_typed(0x74, name, data, opts)
    }

    fn archive_bytes(blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = SIGNATURE.to_vec();
        for b in blocks {
            out.extend_from_slice(b);
        }
        out
    }

    fn write_archive(dir: &Path, name: &str, blocks: &[Vec<u8>]) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, archive_bytes(blocks)).unwrap();
        path
    }

    fn extract_all(path: &Path, password: Option<String>) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut archive = Archive::open_with_password(path, password)?;
        let mut out = Vec::new();
        while let Some(entry) = archive.next_entry()? {
            let mut data = Vec::new();
            archive.extract_to(&entry, &mut data)?;
            out.push((entry.name_lossy(), data));
        }
        Ok(out)
    }

    #[test]
    fn store_roundtrip_listing_and_dir() {
        let dir = temp_dir("store");
        let path = write_archive(
            &dir,
            "a.rar",
            &[
                main_block(0),
                file_block("hello.txt", b"hello world", &FileOpts::default()),
                file_block(
                    "sub\\",
                    &[],
                    &FileOpts { flags: 0x00e0, crc: Some(0), ..Default::default() },
                ),
                end_block(0),
            ],
        );
        assert!(is_rar4(&path));
        let mut archive = Archive::open(&path).unwrap();
        let e1 = archive.next_entry().unwrap().unwrap();
        assert_eq!(e1.name_lossy(), "hello.txt");
        assert_eq!(e1.unpacked_size, 11);
        assert!(e1.mtime.is_some());
        let mut data = Vec::new();
        archive.extract_to(&e1, &mut data).unwrap();
        assert_eq!(data, b"hello world");
        let e2 = archive.next_entry().unwrap().unwrap();
        assert!(e2.is_dir);
        assert!(archive.next_entry().unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unicode_name_decoding() {
        // Direct decoder checks: copy run and correction.
        let mut raw = b"abcd".to_vec();
        raw.push(0);
        raw.extend_from_slice(&[0, 0xC0, 2]); // high=0, code3 run of 4
        assert_eq!(decode_unicode_name(&raw).unwrap(), b"abcd");
        let mut raw = b"abcd".to_vec();
        raw.push(0);
        raw.extend_from_slice(&[0, 0xC0, 0x80, 1]); // run of 2, +1 correction
        assert_eq!(decode_unicode_name(&raw).unwrap(), b"bc");

        // Archive-level: "café.txt" via high-byte code.
        let dir = temp_dir("unicode");
        let mut raw_name = b"caf?.txt".to_vec();
        raw_name.push(0);
        raw_name.extend_from_slice(&[0, 0x01, b'c', b'a', b'f', 0xE9, 0, b'.', b't', b'x', b't']);
        let path = write_archive(
            &dir,
            "u.rar",
            &[
                main_block(0),
                file_block(
                    "ignored",
                    b"x",
                    &FileOpts {
                        flags: 0x00c0 | 0x0200,
                        raw_name: Some(raw_name),
                        ..Default::default()
                    },
                ),
                end_block(0),
            ],
        );
        let files = extract_all(&path, None).unwrap();
        assert_eq!(files[0].0, "café.txt");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn comments_and_subblock_skip() {
        let dir = temp_dir("comment");
        let rr = file_block_typed(0x7a, "RR", &[7u8; 64], &FileOpts::default());
        let cmt = file_block_typed(0x7a, "CMT", b"archive comment here", &FileOpts::default());
        let path = write_archive(
            &dir,
            "c.rar",
            &[
                main_block(0x0002 | 0x0040),
                cmt,
                file_block("f.txt", b"data", &FileOpts::default()),
                rr,
                end_block(0),
            ],
        );
        let mut archive = Archive::open(&path).unwrap();
        assert!(archive.next_entry().unwrap().is_some());
        assert_eq!(archive.comment.as_deref(), Some("archive comment here"));
        assert!(archive.has_recovery_record());
        let _ = fs::remove_dir_all(&dir);

        // Old comment block, stored.
        let comment = b"old style comment";
        let mut extra = Vec::new();
        extra.extend_from_slice(&(comment.len() as u32).to_le_bytes()); // ADD_SIZE
        extra.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        extra.push(29);
        extra.push(0x30);
        extra.extend_from_slice(&(crc32(comment) as u16).to_le_bytes());
        let old = make_block(0x75, 0x8000, &extra, comment);
        let path = write_archive(
            &dir,
            "old.rar",
            &[
                main_block(0x0002),
                old,
                file_block("f.txt", b"data", &FileOpts::default()),
                end_block(0),
            ],
        );
        let mut archive = Archive::open(&path).unwrap();
        assert!(archive.next_entry().unwrap().is_some());
        assert_eq!(archive.comment.as_deref(), Some("old style comment"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_volumes_old_and_part_naming() {
        let dir = temp_dir("split");
        let full = b"0123456789";
        let opts1 = FileOpts {
            flags: 0x00c0 | 0x0002,
            unpacked: Some(10),
            crc: Some(crc32(full)),
            ..Default::default()
        };
        let opts2 = FileOpts {
            flags: 0x00c0 | 0x0001,
            unpacked: Some(10),
            crc: Some(crc32(full)),
            ..Default::default()
        };
        // Old naming.
        let first = write_archive(
            &dir,
            "set.rar",
            &[
                main_block(0x0001),
                file_block("big.bin", &full[..5], &opts1),
                end_block(0x0001),
            ],
        );
        write_archive(
            &dir,
            "set.r00",
            &[
                main_block(0x0001),
                file_block("big.bin", &full[5..], &opts2),
                end_block(0),
            ],
        );
        let files = extract_all(&first, None).unwrap();
        assert_eq!(files[0].1, full);
        // Opening the second volume directly errors.
        let err = extract_all(&dir.join("set.r00"), None).unwrap_err();
        assert!(err.to_string().contains("first volume"), "{err}");
        // Missing second volume names the expected file.
        fs::remove_file(dir.join("set.r00")).unwrap();
        let err = extract_all(&first, None).unwrap_err();
        assert!(err.to_string().contains("missing volume"), "{err}");
        assert!(err.to_string().contains("set.r00"), "{err}");

        // Part naming.
        let first = write_archive(
            &dir,
            "set.part1.rar",
            &[
                main_block(0x0111),
                file_block("big.bin", &full[..5], &opts1),
                end_block(0x0001),
            ],
        );
        write_archive(
            &dir,
            "set.part2.rar",
            &[
                main_block(0x0111),
                file_block("big.bin", &full[5..], &opts2),
                end_block(0),
            ],
        );
        let files = extract_all(&first, None).unwrap();
        assert_eq!(files[0].1, full);
        let _ = fs::remove_dir_all(&dir);
    }

    fn encrypt_cbc(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
        use aes::cipher::BlockEncrypt;
        let cipher = aes128_cipher(key);
        let mut prev = *iv;
        let mut out = Vec::new();
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            for i in 0..16 {
                block[i] ^= prev[i];
            }
            let mut ga = aes::cipher::generic_array::GenericArray::clone_from_slice(&block);
            cipher.encrypt_block(&mut ga);
            prev = ga.into();
            out.extend_from_slice(&prev);
        }
        out
    }

    #[test]
    fn encrypted_store_and_password_errors() {
        let dir = temp_dir("enc");
        let plain = b"secret data, handle with care!!";
        let salt = [3u8; 8];
        let (key, iv) = rar4_keys("hunter2", &salt);
        let cipher = encrypt_cbc(&key, &iv, plain);
        let path = write_archive(
            &dir,
            "e.rar",
            &[
                main_block(0),
                file_block(
                    "secret.txt",
                    &cipher,
                    &FileOpts {
                        flags: 0x00c0 | 0x0004,
                        salt: Some(salt),
                        unpacked: Some(plain.len() as u64),
                        crc: Some(crc32(plain)),
                        ..Default::default()
                    },
                ),
                end_block(0),
            ],
        );
        let files = extract_all(&path, Some("hunter2".to_string())).unwrap();
        assert_eq!(files[0].1, plain);
        assert!(extract_all(&path, Some("wrong".to_string())).is_err());
        let err = extract_all(&path, None).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn header_encryption() {
        let dir = temp_dir("hp");
        let file = file_block("hidden.txt", b"payload", &FileOpts::default());
        let head_size = u16le(&file, 5).unwrap() as usize;
        let (file_header, file_data) = file.split_at(head_size);
        let end = end_block(0);
        let salt1 = [9u8; 8];
        let salt2 = [4u8; 8];
        let (key1, iv1) = rar4_keys("pw", &salt1);
        let (key2, iv2) = rar4_keys("pw", &salt2);
        let mut bytes = SIGNATURE.to_vec();
        bytes.extend_from_slice(&main_block(0x0080));
        bytes.extend_from_slice(&salt1);
        bytes.extend_from_slice(&encrypt_cbc(&key1, &iv1, file_header));
        bytes.extend_from_slice(file_data);
        bytes.extend_from_slice(&salt2);
        bytes.extend_from_slice(&encrypt_cbc(&key2, &iv2, &end));
        let path = dir.join("hp.rar");
        fs::write(&path, &bytes).unwrap();

        let files = extract_all(&path, Some("pw".to_string())).unwrap();
        assert_eq!(files[0].0, "hidden.txt");
        assert_eq!(files[0].1, b"payload");
        let err = extract_all(&path, Some("nope".to_string())).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        let err = extract_all(&path, None).unwrap_err();
        assert!(err.to_string().contains("password required"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    struct BitWriter {
        bytes: Vec<u8>,
        cur: u32,
        count: u32,
    }

    impl BitWriter {
        fn new() -> Self {
            BitWriter { bytes: Vec::new(), cur: 0, count: 0 }
        }
        fn write(&mut self, value: u32, bits: u32) {
            for i in (0..bits).rev() {
                self.cur = (self.cur << 1) | ((value >> i) & 1);
                self.count += 1;
                if self.count == 8 {
                    self.bytes.push(self.cur as u8);
                    self.cur = 0;
                    self.count = 0;
                }
            }
        }
        fn finish(mut self) -> Vec<u8> {
            if self.count > 0 {
                self.bytes.push((self.cur << (8 - self.count)) as u8);
            }
            self.bytes
        }
    }

    fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
        let mut codes = vec![(0u32, 0u8); lengths.len()];
        let mut code = 0u32;
        let mut prev_len = 0u8;
        for len in 1..=15u8 {
            for (sym, &l) in lengths.iter().enumerate() {
                if l == len {
                    code <<= len - prev_len;
                    codes[sym] = (code, len);
                    code += 1;
                    prev_len = len;
                }
            }
        }
        codes
    }

    /// Emit a tables section mirroring the decoder's
    /// assumptions (reset bit, level nibbles, delta/RLE
    /// lengths). Level lengths: 0->2, 1/2/18/19->3.
    fn write_tables(bw: &mut BitWriter, lengths: &[u8; TABLE_SIZE], reset: bool) {
        bw.write(reset as u32, 1);
        let mut level_lengths = [0u8; LEVEL_SYMBOLS];
        level_lengths[0] = 2;
        level_lengths[1] = 3;
        level_lengths[2] = 3;
        level_lengths[18] = 3;
        level_lengths[19] = 3;
        for &l in &level_lengths {
            bw.write(l as u32, 4);
        }
        let codes = canonical_codes(&level_lengths);
        let mut emit = |bw: &mut BitWriter, sym: usize| {
            let (code, len) = codes[sym];
            bw.write(code, len as u32);
        };
        if !reset {
            // Delta zero for every length: unchanged table.
            for _ in 0..TABLE_SIZE {
                emit(bw, 0);
            }
            return;
        }
        let mut i = 0usize;
        while i < TABLE_SIZE {
            if lengths[i] == 0 {
                let mut run = 0usize;
                while i + run < TABLE_SIZE && lengths[i + run] == 0 {
                    run += 1;
                }
                let mut left = run;
                while left >= 11 {
                    let take = left.min(138);
                    emit(bw, 19);
                    bw.write((take - 11) as u32, 7);
                    left -= take;
                }
                if left >= 3 {
                    emit(bw, 18);
                    bw.write((left - 3) as u32, 3);
                    left = 0;
                }
                while left > 0 {
                    emit(bw, 0);
                    left -= 1;
                }
                i += run;
            } else {
                emit(bw, lengths[i] as usize);
                i += 1;
            }
        }
    }

    fn lz_entry_archive(dir: &Path, name: &str, packed: &[u8], plain: &[u8]) -> PathBuf {
        write_archive(
            dir,
            name,
            &[
                main_block(0),
                file_block(
                    "data.bin",
                    packed,
                    &FileOpts {
                        method: 0x33,
                        unpacked: Some(plain.len() as u64),
                        crc: Some(crc32(plain)),
                        ..Default::default()
                    },
                ),
                end_block(0),
            ],
        )
    }

    #[test]
    fn lz_literals_match_and_table_delta() {
        let dir = temp_dir("lz");
        let mut lengths = [0u8; TABLE_SIZE];
        lengths[65] = 2; // 'A'
        lengths[66] = 2; // 'B'
        lengths[256] = 2; // end of block
        lengths[263] = 2; // length slot 0 (len 2)
        lengths[MAIN_SYMBOLS] = 1; // dist slot 0 (dist 1)
        lengths[MAIN_SYMBOLS + 1] = 1; // dist slot 1 (dist 2)
        let main_codes = canonical_codes(&lengths[..MAIN_SYMBOLS]);
        let dist_codes = canonical_codes(&lengths[MAIN_SYMBOLS..MAIN_SYMBOLS + DIST_SYMBOLS]);
        let mut bw = BitWriter::new();
        // Block 1: A B match(len2,dist1) end -> "ABBB"
        bw.write(0, 1); // LZ block
        write_tables(&mut bw, &lengths, true);
        for sym in [65usize, 66, 263] {
            let (code, len) = main_codes[sym];
            bw.write(code, len as u32);
            if sym == 263 {
                let (dcode, dlen) = dist_codes[0];
                bw.write(dcode, dlen as u32);
            }
        }
        let (code, len) = main_codes[256];
        bw.write(code, len as u32);
        // Block 2: same tables via delta-zero lengths:
        // A match(len2,dist2) -> +"ABA"
        bw.write(0, 1);
        write_tables(&mut bw, &lengths, false);
        let (code, len) = main_codes[65];
        bw.write(code, len as u32);
        let (code, len) = main_codes[263];
        bw.write(code, len as u32);
        let (dcode, dlen) = dist_codes[1];
        bw.write(dcode, dlen as u32);
        let packed = bw.finish();
        let plain = b"ABBBABA";
        let path = lz_entry_archive(&dir, "lz.rar", &packed, plain);
        let files = extract_all(&path, None).unwrap();
        assert_eq!(files[0].1, plain);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn solid_chain_match_into_previous_entry() {
        let dir = temp_dir("solid");
        // Entry 2: match(len5, dist6) into "hello ".
        let mut lengths = [0u8; TABLE_SIZE];
        lengths[256] = 1;
        lengths[263 + 3] = 1; // length slot 3 -> len 5
        lengths[MAIN_SYMBOLS + 4] = 1; // dist slot 4, base 5, 1 extra bit
        let main_codes = canonical_codes(&lengths[..MAIN_SYMBOLS]);
        let dist_codes = canonical_codes(&lengths[MAIN_SYMBOLS..MAIN_SYMBOLS + DIST_SYMBOLS]);
        let mut bw = BitWriter::new();
        bw.write(0, 1);
        write_tables(&mut bw, &lengths, true);
        let (code, len) = main_codes[266];
        bw.write(code, len as u32);
        let (dcode, dlen) = dist_codes[4];
        bw.write(dcode, dlen as u32);
        bw.write(1, 1); // extra: dist 5+1=6
        let packed = bw.finish();
        let path = write_archive(
            &dir,
            "solid.rar",
            &[
                main_block(0x0008),
                file_block(
                    "one.txt",
                    b"hello ",
                    &FileOpts { flags: 0x00c0 | 0x0010, ..Default::default() },
                ),
                file_block(
                    "two.txt",
                    &packed,
                    &FileOpts {
                        flags: 0x00c0 | 0x0010,
                        method: 0x33,
                        unpacked: Some(5),
                        crc: Some(crc32(b"hello")),
                        ..Default::default()
                    },
                ),
                end_block(0),
            ],
        );
        let files = extract_all(&path, None).unwrap();
        assert_eq!(files[0].1, b"hello ");
        assert_eq!(files[1].1, b"hello");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Mirrored PPMd test encoder: builds a packed entry
    /// stream (block bit, header bytes, alignment, range
    /// bytes) exactly as `decode_ppmd_block` expects.
    /// Self-consistency only; ORACLE-CONFIRM against
    /// original-created PPMd fixtures.
    struct PpmdTestEncoder {
        model: PpmdModel,
    }

    impl PpmdTestEncoder {
        fn new(order: usize, escape_char: u8) -> PpmdTestEncoder {
            PpmdTestEncoder {
                model: PpmdModel::new(order, 16 << 20, escape_char),
            }
        }

        fn encode_entry(&mut self, plain: &[u8], reset: bool) -> Vec<u8> {
            if reset {
                self.model.restart();
            }
            let escape_char = self.model.escape_char;
            let mut enc = PpmdRangeEncoder::new();
            for &byte in plain {
                if byte == escape_char {
                    self.model.encode_symbol(&mut enc, escape_char);
                    self.model.encode_symbol(&mut enc, 1);
                } else {
                    self.model.encode_symbol(&mut enc, byte);
                }
            }
            let range_bytes = enc.finish();
            let mut bw = BitWriter::new();
            bw.write(1, 1); // PPMd block
            let flags = (self.model.max_order as u32)
                | 0x20
                | if reset { 0x40 } else { 0 };
            bw.write(flags, 8);
            bw.write(15, 8); // memory byte: 16 MiB cap
            bw.write(escape_char as u32, 8);
            let mut packed = bw.finish();
            packed.extend_from_slice(&range_bytes);
            packed
        }
    }

    #[test]
    fn ppmd_roundtrip_text_and_escape() {
        let dir = temp_dir("ppmd");
        // Repetitive text exercises contexts, escapes,
        // SEE and binary paths; embedded escape bytes
        // (2) exercise the quoting convention; a tail of
        // every byte value exercises the root context.
        let mut plain: Vec<u8> = Vec::new();
        for i in 0..60 {
            plain.extend_from_slice(
                format!("the quick brown fox {i} jumps over the lazy dog. ")
                    .as_bytes(),
            );
        }
        plain.extend_from_slice(&[2, 2, 0, 1, 2, 255, 2]);
        plain.extend(0..=255u8);
        let mut encoder = PpmdTestEncoder::new(8, 2);
        let packed = encoder.encode_entry(&plain, true);
        assert!(packed.len() < plain.len(), "PPMd should compress text");
        let path = lz_entry_archive(&dir, "ppmd.rar", &packed, &plain);
        let files = extract_all(&path, None).unwrap();
        assert_eq!(files[0].1, plain);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ppmd_solid_chain_and_reset() {
        let dir = temp_dir("ppmd-solid");
        let plain1 = b"solid ppmd context carries over, solid ppmd context "
            .repeat(20);
        let plain2 = b"carries over into the second entry, solid ppmd!"
            .repeat(20);
        let mut encoder = PpmdTestEncoder::new(8, 2);
        let packed1 = encoder.encode_entry(&plain1, true);
        // No reset: decoder model must persist (solid).
        let packed2 = encoder.encode_entry(&plain2, false);
        let solid = FileOpts {
            flags: 0x00c0 | 0x0010,
            method: 0x33,
            ..Default::default()
        };
        let path = write_archive(
            &dir,
            "solid-ppmd.rar",
            &[
                main_block(0x0008),
                file_block(
                    "one.txt",
                    &packed1,
                    &FileOpts {
                        unpacked: Some(plain1.len() as u64),
                        crc: Some(crc32(&plain1)),
                        ..solid.clone()
                    },
                ),
                file_block(
                    "two.txt",
                    &packed2,
                    &FileOpts {
                        unpacked: Some(plain2.len() as u64),
                        crc: Some(crc32(&plain2)),
                        ..solid
                    },
                ),
                end_block(0),
            ],
        );
        let files = extract_all(&path, None).unwrap();
        assert_eq!(files[0].1, plain1);
        assert_eq!(files[1].1, plain2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ppmd_truncated_header_errors() {
        let dir = temp_dir("ppmd-trunc");
        // PPMd block bit set, header bytes missing.
        let path = lz_entry_archive(&dir, "ppmd.rar", &[0x80], b"0123456789");
        assert!(extract_all(&path, None).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vm_and_old_generation_unsupported() {
        let dir = temp_dir("unsup");
        // VM filter symbol 257.
        let mut lengths = [0u8; TABLE_SIZE];
        lengths[65] = 1;
        lengths[256] = 2;
        lengths[257] = 2;
        let main_codes = canonical_codes(&lengths[..MAIN_SYMBOLS]);
        let mut bw = BitWriter::new();
        bw.write(0, 1);
        write_tables(&mut bw, &lengths, true);
        let (code, len) = main_codes[65];
        bw.write(code, len as u32);
        let (code, len) = main_codes[257];
        bw.write(code, len as u32);
        bw.write(0, 3); // filter program size 0
        let packed = bw.finish();
        let path = lz_entry_archive(&dir, "vm.rar", &packed, b"0123456789");
        let err = extract_all(&path, None).unwrap_err();
        assert!(err.to_string().contains("VM filter"), "{err}");

        // Pre-2.9 compressed generation: listing works,
        // extraction is an explicit unsupported error.
        let path = write_archive(
            &dir,
            "old.rar",
            &[
                main_block(0),
                file_block(
                    "f.bin",
                    &[1, 2, 3],
                    &FileOpts {
                        method: 0x33,
                        unp_ver: 20,
                        unpacked: Some(10),
                        crc: Some(0),
                        ..Default::default()
                    },
                ),
                end_block(0),
            ],
        );
        let mut archive = Archive::open(&path).unwrap();
        assert!(archive.next_entry().unwrap().is_some());
        let err = extract_all(&path, None).unwrap_err();
        assert!(err.to_string().contains("unsupported"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn filter_transforms() {
        assert_eq!(delta_decode(&[10, 20, 20, 20], 2), vec![10, 20, 30, 40]);
        assert_eq!(rgb_decode(&[50, 50, 236]), vec![100, 50, 30]);
        // E8 with a small positive address at offset 0:
        // stored value = addr + pos, decode subtracts pos.
        let mut data = vec![0xE8, 0, 0, 0, 0];
        data[1..5].copy_from_slice(&101u32.to_le_bytes());
        let out = e8_decode(&data, 0, false);
        assert_eq!(u32::from_le_bytes(out[1..5].try_into().unwrap()), 100);
        assert!(filter_decode(&[0], 0, FilterKind::Audio(2)).is_err());
        assert!(filter_decode(&[0], 0, FilterKind::Itanium).is_err());
    }

    #[test]
    fn ext_time_and_versioned_name() {
        // mtime remainder all-ones adds the odd second.
        let (mtime, consumed) = parse_ext_time(&[0x00, 0xB0, 0xFF, 0xFF, 0xFF], dos_time())
            .unwrap();
        assert_eq!(consumed, 5);
        assert_eq!(mtime, dos_to_unix(dos_time()).map(|t| t + 1));
        // ctime present: DOS u32 follows the flags.
        let mut field = vec![0x00, 0x08];
        field.extend_from_slice(&dos_time().to_le_bytes());
        let (_mtime, consumed) = parse_ext_time(&field, dos_time()).unwrap();
        assert_eq!(consumed, 6);

        let dir = temp_dir("ver");
        let path = write_archive(
            &dir,
            "v.rar",
            &[
                main_block(0),
                file_block(
                    "file.txt;3",
                    b"x",
                    &FileOpts { flags: 0x00c0 | 0x0800, ..Default::default() },
                ),
                end_block(0),
            ],
        );
        let files = extract_all(&path, None).unwrap();
        assert_eq!(files[0].0, "file.txt");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_and_truncated() {
        let dir = temp_dir("corrupt");
        let mut bytes = archive_bytes(&[
            main_block(0),
            file_block("f.txt", b"data", &FileOpts::default()),
            end_block(0),
        ]);
        bytes[20] ^= 0xFF; // inside main/file header area
        let path = dir.join("bad.rar");
        fs::write(&path, &bytes).unwrap();
        assert!(extract_all(&path, None).is_err());

        let bytes = archive_bytes(&[
            main_block(0),
            file_block("f.txt", b"data", &FileOpts::default()),
        ]);
        let path = dir.join("trunc.rar");
        fs::write(&path, &bytes[..bytes.len() - 2]).unwrap();
        assert!(extract_all(&path, None).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn kdf_deterministic_and_salt_sensitive() {
        let (k1, iv1) = rar4_keys("password", &[1u8; 8]);
        let (k2, iv2) = rar4_keys("password", &[1u8; 8]);
        assert_eq!(k1, k2);
        assert_eq!(iv1, iv2);
        let (k3, _) = rar4_keys("password", &[2u8; 8]);
        assert_ne!(k1, k3);
    }
}
