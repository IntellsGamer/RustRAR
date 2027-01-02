//! Native RAR5 service blocks: BLAKE2sp file hashes (`-htb`),
//! quick-open (`-qo`, service header `QO`) and the recovery record
//! (`-rr`, service header `RR`), plus the archive rebuild that
//! inserts/refreshes them.
//!
//! Format facts (published RAR5 layout, confirmed against
//! original-created fixture archives):
//! - Hash extra record (type 2): hash type vint 0 = BLAKE2sp, then
//!   the 32-byte digest of the unpacked data. With `-htb` the file
//!   header carries no CRC32 field (flag 0x0004 clear).
//! - Main header locator extra record (type 1): flags vint
//!   (0x0001 quick-open offset present, 0x0002 recovery offset
//!   present), then each offset as a vint holding the distance
//!   from the start of the main header to that service header.
//!   Writers reserve fixed-width vint slots and patch them once
//!   positions are known; 0 means "not stored".
//! - QO data: records of CRC32 + size vint + flags vint (0) +
//!   offset vint (distance back from the QO header start to the
//!   cached header) + header-size vint + the cached header bytes
//!   (the full header block, CRC included), in archive order.
//! - RR header: header flags 0x0007, file flags 0, unpacked size
//!   = data size, attributes 0, compression info 0 (two-byte vint
//!   `80 00`), name `RR`, one service-data extra record (type 7)
//!   holding the recovery percent as a vint. Main archive flag
//!   0x0008 is set and the locator points at it. It sits after the
//!   file blocks and QO, before the end header, and protects the
//!   P archive bytes before it (signature through QO).
//! - RR data: Reed-Solomon over GF(2^16) (polynomial 0x1100B,
//!   Cauchy coefficients inv((nd+i) xor j), the same field and
//!   coefficient form as RAR5 recovery volumes). Data sector
//!   count nd = min(200, max(1, ceil(P/1024))), sector size
//!   S = ceil(P/nd) rounded up to even, parity sector count
//!   np = max(1, floor(nd*percent/100)). Each parity sector is
//!   cut into pieces of at most 65536 bytes; every piece is one
//!   record: a header of H = 72 + 8*nd bytes (mark `{RB}`, CRC-64
//!   of the record from offset 12, sizes, piece offset, protected
//!   length, sector size, nd/np/index, one CRC-64 per data sector
//!   over that sector's bytes in the piece range, archive id)
//!   followed by the parity piece. CRC-64 is the XZ polynomial
//!   (reflected 0xC96C5795D7870F42); the record CRC is the usual
//!   init-ones/invert form, sector CRCs start from zero and are
//!   not inverted.
//! - Volumes and header encryption: QO/RR are per-volume
//!   service blocks. `rebuild` on one plain-header volume part
//!   regenerates them for that part only, with locator offsets
//!   measured inside that part and the volume/end-header flags
//!   preserved; it never invents offsets into other volumes
//!   (a QO block built for a pre-split single archive would
//!   carry stale positions, so creation refuses `-qo` with
//!   `-v` instead of carrying such a block into the set).
//!   Header-encrypted archives cannot be scanned or rebuilt
//!   here at all (no password/crypto in this module): creation
//!   encrypts the QO service data with the headers, remaps its
//!   cached offsets to the encrypted layout and rewrites the
//!   locator to match, and `rebuild` refuses with that reason
//!   rather than writing plain service data or a guessed
//!   locator offset into encrypted headers.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::{
    bad, check_cancel, crc32, read_exact_at, remove_staged_file_id,
    rename_preserving_mode, sibling_temp_file, stable_file_identity,
};

// ----------------------------------------------------------------
// BLAKE2s / BLAKE2sp (RFC 7693 parameters; sp = 8 parallel lanes)
// ----------------------------------------------------------------

const BLAKE2S_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

struct Blake2s {
    h: [u32; 8],
    buf: [u8; 64],
    buflen: usize,
    total: u64,
    last_node: bool,
}

impl Blake2s {
    /// BLAKE2sp node: digest 32, fanout 8, depth 2, leaf length 0,
    /// inner length 32, given node offset/depth.
    fn new_sp_node(node_offset: u32, node_depth: u32, last_node: bool) -> Self {
        let mut h = BLAKE2S_IV;
        // Parameter block words: digest/key/fanout/depth, leaf
        // length, node offset, node depth + inner length.
        h[0] ^= 0x0208_0020;
        h[2] ^= node_offset;
        h[3] ^= (node_depth << 16) | 0x2000_0000;
        Self { h, buf: [0; 64], buflen: 0, total: 0, last_node }
    }

    fn compress(&mut self, block: &[u8; 64], count: u64, last: bool) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&BLAKE2S_IV);
        v[12] ^= count as u32;
        v[13] ^= (count >> 32) as u32;
        if last {
            v[14] = !v[14];
            if self.last_node {
                v[15] = !v[15];
            }
        }
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }
        for round in &BLAKE2S_SIGMA {
            g(&mut v, 0, 4, 8, 12, m[round[0]], m[round[1]]);
            g(&mut v, 1, 5, 9, 13, m[round[2]], m[round[3]]);
            g(&mut v, 2, 6, 10, 14, m[round[4]], m[round[5]]);
            g(&mut v, 3, 7, 11, 15, m[round[6]], m[round[7]]);
            g(&mut v, 0, 5, 10, 15, m[round[8]], m[round[9]]);
            g(&mut v, 1, 6, 11, 12, m[round[10]], m[round[11]]);
            g(&mut v, 2, 7, 8, 13, m[round[12]], m[round[13]]);
            g(&mut v, 3, 4, 9, 14, m[round[14]], m[round[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buflen == 64 {
                let block = self.buf;
                self.total += 64;
                self.compress(&block, self.total, false);
                self.buflen = 0;
            }
            let want = (64 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + want].copy_from_slice(&data[..want]);
            self.buflen += want;
            data = &data[want..];
            if self.buflen == 64 && !data.is_empty() {
                let block = self.buf;
                self.total += 64;
                self.compress(&block, self.total, false);
                self.buflen = 0;
            }
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.total += self.buflen as u64;
        for b in &mut self.buf[self.buflen..] {
            *b = 0;
        }
        let block = self.buf;
        self.compress(&block, self.total, true);
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_le_bytes());
        }
        out
    }
}

/// Streaming BLAKE2sp: input is striped in 512-byte blocks, each
/// 64-byte slice feeding one of 8 leaf nodes; the root node hashes
/// the 8 leaf digests.
pub struct Blake2sp {
    lanes: Vec<Blake2s>,
    buf: [u8; 512],
    buflen: usize,
}

impl Blake2sp {
    pub fn new() -> Self {
        Self {
            lanes: (0..8).map(|i| Blake2s::new_sp_node(i, 0, i == 7)).collect(),
            buf: [0; 512],
            buflen: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let want = (512 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + want].copy_from_slice(&data[..want]);
            self.buflen += want;
            data = &data[want..];
            if self.buflen == 512 {
                self.flush_stripe(512);
            }
        }
    }

    fn flush_stripe(&mut self, len: usize) {
        for (i, lane) in self.lanes.iter_mut().enumerate() {
            let start = i * 64;
            if start < len {
                let end = (start + 64).min(len);
                // Copy out: lane borrow vs self.buf borrow.
                let mut slice = [0u8; 64];
                slice[..end - start].copy_from_slice(&self.buf[start..end]);
                lane.update(&slice[..end - start]);
            }
        }
        self.buflen = 0;
    }

    pub fn finalize(mut self) -> [u8; 32] {
        if self.buflen > 0 {
            let len = self.buflen;
            self.flush_stripe(len);
        }
        let mut root = Blake2s::new_sp_node(0, 1, true);
        for lane in self.lanes {
            root.update(&lane.finalize());
        }
        root.finalize()
    }
}

#[cfg(test)]
pub fn blake2sp(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2sp::new();
    h.update(data);
    h.finalize()
}

/// BLAKE2sp + size of a file, streamed. Honors cancellation and
/// the same source-open rules as the CRC path via the caller
/// handing us an already-open reader.
pub fn blake2sp_reader(reader: &mut impl Read) -> io::Result<([u8; 32], u64)> {
    let mut h = Blake2sp::new();
    let mut size = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        check_cancel()?;
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        size += n as u64;
    }
    Ok((h.finalize(), size))
}

/// BLAKE2sp of `len` bytes of `f` at `off`, streamed (volume
/// portion hashes).
pub fn blake2sp_range(f: &mut File, off: u64, len: u64) -> io::Result<[u8; 32]> {
    let mut h = Blake2sp::new();
    let mut pos = off;
    let mut buf = vec![0u8; 256 * 1024];
    while pos < off + len {
        check_cancel()?;
        let want = ((off + len - pos).min(buf.len() as u64)) as usize;
        read_exact_at(f, pos, &mut buf[..want])?;
        h.update(&buf[..want]);
        pos += want as u64;
    }
    Ok(h.finalize())
}

/// File-hash extra record (type 2, hash type 0) for the extra area.
pub fn hash_extra_record(digest: &[u8; 32]) -> Vec<u8> {
    let mut record = Vec::with_capacity(34);
    crate::write_vint(&mut record, 2);
    crate::write_vint(&mut record, 0); // BLAKE2sp
    record.extend_from_slice(digest);
    let mut extra = Vec::with_capacity(35);
    crate::write_vint(&mut extra, record.len() as u64);
    extra.extend_from_slice(&record);
    extra
}

// ----------------------------------------------------------------
// CRC-64/XZ
// ----------------------------------------------------------------

const CRC64_POLY: u64 = 0xC96C_5795_D787_0F42;

fn crc64_table() -> &'static [u64; 256] {
    static TABLE: std::sync::OnceLock<[u64; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0u64; 256];
        for (i, entry) in table.iter_mut().enumerate() {
            let mut crc = i as u64;
            for _ in 0..8 {
                crc = if crc & 1 != 0 { (crc >> 1) ^ CRC64_POLY } else { crc >> 1 };
            }
            *entry = crc;
        }
        table
    })
}

/// Raw CRC-64 state update (no init/final inversion applied here).
pub fn crc64_update(mut state: u64, data: &[u8]) -> u64 {
    let table = crc64_table();
    for &b in data {
        state = table[((state ^ b as u64) & 0xff) as usize] ^ (state >> 8);
    }
    state
}

/// Usual CRC-64/XZ: init all ones, final inversion.
pub fn crc64_xz(data: &[u8]) -> u64 {
    crc64_update(!0, data) ^ !0
}

/// Sector CRC form: start from zero, no final inversion.
pub fn crc64_sector(data: &[u8]) -> u64 {
    crc64_update(0, data)
}

// ----------------------------------------------------------------
// GF(2^16), polynomial 0x1100B (same field as RAR5 .rev)
// ----------------------------------------------------------------

pub fn gf16_mul(mut a: u16, mut b: u16) -> u16 {
    let mut r: u32 = 0;
    let mut aa = a as u32;
    while b != 0 {
        if b & 1 != 0 {
            r ^= aa;
        }
        aa <<= 1;
        if aa & 0x1_0000 != 0 {
            aa ^= 0x1_100b;
        }
        b >>= 1;
        let _ = &mut a;
    }
    r as u16
}

pub fn gf16_inv(a: u16) -> u16 {
    if a == 0 {
        return 0;
    }
    let mut result: u16 = 1;
    let mut base = a;
    let mut exp: u32 = 65534;
    while exp != 0 {
        if exp & 1 != 0 {
            result = gf16_mul(result, base);
        }
        base = gf16_mul(base, base);
        exp >>= 1;
    }
    result
}

/// Multiply-by-coefficient lookup: word = lo | hi<<8, so
/// coeff*word = lo_table[lo] ^ hi_table[hi].
struct CoeffTable {
    lo: [u16; 256],
    hi: [u16; 256],
}

impl CoeffTable {
    fn new(coeff: u16) -> Self {
        let mut lo = [0u16; 256];
        let mut hi = [0u16; 256];
        for i in 0..256 {
            lo[i] = gf16_mul(coeff, i as u16);
            hi[i] = gf16_mul(coeff, (i as u16) << 8);
        }
        Self { lo, hi }
    }
    #[inline]
    fn mul_word(&self, word: u16) -> u16 {
        self.lo[(word & 0xff) as usize] ^ self.hi[(word >> 8) as usize]
    }
}

fn coeff(nd: usize, parity_index: usize, data_index: usize) -> u16 {
    gf16_inv(((nd + parity_index) ^ data_index) as u16)
}

/// Coefficient tables cached by coefficient value: at -rr1000
/// there are thousands of parity sectors but only nd+np distinct
/// coefficient values, so building a table per (parity, data)
/// pair would dwarf the parity math itself.
#[derive(Default)]
struct CoeffCache {
    tables: std::collections::HashMap<u16, std::rc::Rc<CoeffTable>>,
}

impl CoeffCache {
    fn table(&mut self, coeff: u16) -> std::rc::Rc<CoeffTable> {
        self.tables
            .entry(coeff)
            .or_insert_with(|| std::rc::Rc::new(CoeffTable::new(coeff)))
            .clone()
    }
}

// ----------------------------------------------------------------
// Recovery record layout + writing
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RrLayout {
    pub protected: u64,
    pub nd: usize,
    pub sector_size: u64,
    pub np: usize,
    pub percent: u32,
}

impl RrLayout {
    pub fn new(protected: u64, percent: u32) -> io::Result<Self> {
        if protected == 0 {
            return Err(bad("cannot add a recovery record to an empty archive"));
        }
        if !(1..=1000).contains(&percent) {
            return Err(bad("recovery record percent must be 1-1000"));
        }
        let nd = (protected.div_ceil(1024) as usize).clamp(1, 200);
        let mut sector_size = protected.div_ceil(nd as u64);
        if sector_size % 2 != 0 {
            sector_size += 1;
        }
        let np = ((nd as u64 * percent as u64) / 100).max(1) as usize;
        if nd + np > 65535 {
            return Err(bad("recovery record too large (sector count over 65535)"));
        }
        Ok(Self { protected, nd, sector_size, np, percent })
    }

    pub fn header_size(&self) -> u64 {
        72 + 8 * self.nd as u64
    }

    pub fn pieces_per_sector(&self) -> u64 {
        self.sector_size.div_ceil(65536)
    }

    /// Total RR data-area size.
    pub fn data_len(&self) -> u64 {
        self.np as u64 * (self.sector_size + self.header_size() * self.pieces_per_sector())
    }

    fn last_sector_len(&self) -> u64 {
        self.protected - (self.nd as u64 - 1) * self.sector_size
    }
}

/// Read `buf.len()` bytes of the protected region at `pos`,
/// zero-padding past `protected` (the last data sector is taken
/// as zero bytes past P) and past EOF (truncated archive repair).
fn read_protected(f: &mut File, pos: u64, protected: u64, buf: &mut [u8]) -> io::Result<()> {
    buf.fill(0);
    if pos >= protected {
        return Ok(());
    }
    let want = ((protected - pos).min(buf.len() as u64)) as usize;
    f.seek(SeekFrom::Start(pos))?;
    let mut filled = 0;
    while filled < want {
        match f.read(&mut buf[filled..want])? {
            0 => break, // truncated: rest stays zero
            n => filled += n,
        }
    }
    Ok(())
}

/// Write the RR data area (records) for the first
/// `layout.protected` bytes of `src` to `out`.
pub fn write_rr_data(
    src: &mut File,
    layout: &RrLayout,
    archive_id: u64,
    out: &mut impl Write,
) -> io::Result<()> {
    let nd = layout.nd;
    let s = layout.sector_size;
    let h = layout.header_size();
    let pieces = layout.pieces_per_sector();
    let mut sector_buf = vec![0u8; 65536];
    let mut cache = CoeffCache::default();
    for i in 0..layout.np {
        // Coefficient tables for this parity sector, one per data
        // sector; reused across its pieces.
        let tables: Vec<std::rc::Rc<CoeffTable>> =
            (0..nd).map(|j| cache.table(coeff(nd, i, j))).collect();
        for piece in 0..pieces {
            check_cancel()?;
            let offset = piece * 65536;
            let piece_len = (s - offset).min(65536) as usize;
            let mut parity = vec![0u8; piece_len];
            let mut sector_crcs = Vec::with_capacity(nd * 8);
            for j in 0..nd {
                let start = j as u64 * s + offset;
                read_protected(src, start, layout.protected, &mut sector_buf[..piece_len])?;
                // Sector CRC over the sector's real bytes in this
                // piece range (last sector: only up to P).
                let real = if j + 1 == nd {
                    let last = layout.last_sector_len();
                    if offset >= last {
                        0
                    } else {
                        (last - offset).min(piece_len as u64) as usize
                    }
                } else {
                    piece_len
                };
                sector_crcs.extend_from_slice(&crc64_sector(&sector_buf[..real]).to_le_bytes());
                let table = &tables[j];
                for w in 0..piece_len / 2 {
                    let word = u16::from_le_bytes([
                        sector_buf[w * 2],
                        sector_buf[w * 2 + 1],
                    ]);
                    if word != 0 {
                        let v = table.mul_word(word);
                        parity[w * 2] ^= (v & 0xff) as u8;
                        parity[w * 2 + 1] ^= (v >> 8) as u8;
                    }
                }
            }
            let last_in_piece = {
                let last = layout.last_sector_len();
                if offset >= last {
                    0u32
                } else {
                    (last - offset).min(65536) as u32
                }
            };
            let mut record = Vec::with_capacity(h as usize + piece_len);
            record.extend_from_slice(b"{RB}");
            record.extend_from_slice(&[0u8; 8]); // record CRC, patched below
            record.extend_from_slice(&((h as usize + piece_len) as u32).to_le_bytes());
            record.extend_from_slice(&(h as u32).to_le_bytes());
            record.push(1);
            record.push(1);
            record.extend_from_slice(&offset.to_le_bytes());
            record.extend_from_slice(&last_in_piece.to_le_bytes());
            record.extend_from_slice(&layout.protected.to_le_bytes());
            record.extend_from_slice(&s.to_le_bytes());
            record.extend_from_slice(&(s + h * pieces).to_le_bytes());
            record.extend_from_slice(&(nd as u16).to_le_bytes());
            record.extend_from_slice(&(layout.np as u16).to_le_bytes());
            record.extend_from_slice(&(i as u16).to_le_bytes());
            record.extend_from_slice(&sector_crcs);
            record.extend_from_slice(&archive_id.to_le_bytes());
            debug_assert_eq!(record.len() as u64, h);
            record.extend_from_slice(&parity);
            let crc = crc64_xz(&record[12..]);
            record[4..12].copy_from_slice(&crc.to_le_bytes());
            out.write_all(&record)?;
        }
    }
    Ok(())
}

// ----------------------------------------------------------------
// RAR5 block scanning (plain headers only)
// ----------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Block {
    pub start: u64,
    pub header_end: u64,
    pub data_end: u64,
    pub htype: u64,
    #[allow(dead_code)] // kept for diagnostics/future service work
    pub hflags: u64,
    pub name: Option<String>,
    /// Extra-area bytes.
    pub extra: Vec<u8>,
    /// Header body after the common fields (type-specific fields,
    /// excluding extra area).
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct ServiceInfo {
    pub is_rar5: bool,
    pub header_encrypted: bool,
    pub main_flags: u64,
    pub volume: bool,
    pub volume_number: Option<u64>,
    /// Canonical quick-open only: exactly one QO block and
    /// exactly one locator record whose quick-open offset
    /// points at that block. A duplicate block, a duplicate
    /// locator, or a locator/QO mismatch is a hybrid, never
    /// reported as plain quick-open presence.
    pub qo_present: bool,
    pub qo_count: usize,
    pub locator_count: usize,
    /// Quick-open state is neither cleanly absent nor
    /// canonical (see `qo_present`): mutations must rebuild
    /// (canonicalizing to one block + one locator) or refuse,
    /// never splice/in-place edit around the hybrid.
    pub qo_hybrid: bool,
    pub qo_offset: u64, // locator value, 0 = not stored
    pub rr_percent: Option<u32>,
    pub rr_offset: u64,
    pub rr_count: usize,
    /// Recovery-record state is neither cleanly absent nor
    /// canonical: duplicate RR blocks, a locator pointing
    /// at no RR block, or an RR block the locator does not
    /// designate. Mutations canonicalize it by rebuilding;
    /// repair must not copy it verbatim and vouch for it.
    pub rr_hybrid: bool,
    /// Archive-comment blocks seen. More than one makes
    /// the comment ambiguous between readers that take the
    /// first and readers that take the last.
    pub cmt_count: usize,
    pub blake_entries: usize,
    /// The header walk broke before the end block (a
    /// damaged or truncated header): the counts above are
    /// what the walk could still see, and service state
    /// past the damage is unknown. A mutation must not
    /// read this as cleanly absent service state.
    pub damaged: bool,
    /// Service block names the walk could see, including
    /// names this build does not regenerate.
    pub service_names: Vec<String>,
}

pub struct Scan {
    pub blocks: Vec<Block>,
    pub main: Block,
    #[allow(dead_code)] // kept for diagnostics/future service work
    pub end: Option<Block>,
    pub trailing_start: u64,
    pub info: ServiceInfo,
}

fn vint(d: &[u8], pos: &mut usize) -> Option<u64> {
    crate::read_vint(d, pos)
}

/// Extra records as (type, body-after-type) pairs.
fn extra_records(extra: &[u8]) -> Vec<(u64, &[u8])> {
    extra_records_checked(extra).unwrap_or_default()
}

/// Extra records, or None when the area does not parse
/// exactly: a record size or type that runs past the area
/// can hide a locator behind the damage, so callers
/// judging service state must not read the surviving
/// prefix as the whole record set.
fn extra_records_checked(extra: &[u8]) -> Option<Vec<(u64, &[u8])>> {
    let mut out = Vec::new();
    let mut ep = 0usize;
    while ep < extra.len() {
        let rec_size = vint(extra, &mut ep)?;
        let rec_start = ep;
        let rec_end = rec_start.checked_add(rec_size as usize)?;
        if rec_end > extra.len() || rec_end <= rec_start {
            return None;
        }
        let mut rp = rec_start;
        let rec_type = vint(extra, &mut rp)?;
        if rp > rec_end {
            return None;
        }
        out.push((rec_type, &extra[rp..rec_end]));
        ep = rec_end;
    }
    Some(out)
}

/// Recovery percent from an RR header's extra area: the first
/// service-data record (type 7) is authoritative, so scan,
/// rebuild and repair all report the same percent even when a
/// header carries duplicate records.
fn rr_percent_of(extra: &[u8]) -> Option<u32> {
    for (rec_type, rec_body) in extra_records(extra) {
        if rec_type == 7 {
            let mut rp = 0usize;
            // Saturate, never wrap: an untrusted percent past
            // u32 range must stay visibly invalid (>1000) for
            // the range checks, not alias a small valid value.
            return vint(rec_body, &mut rp)
                .map(|pct| u32::try_from(pct).unwrap_or(u32::MAX));
        }
    }
    None
}

fn block_name(body: &[u8]) -> Option<String> {
    let mut fp = 0usize;
    let file_flags = vint(body, &mut fp)?;
    vint(body, &mut fp)?; // unpacked size
    vint(body, &mut fp)?; // attributes
    if file_flags & 0x0002 != 0 {
        fp += 4;
    }
    if file_flags & 0x0004 != 0 {
        fp += 4;
    }
    vint(body, &mut fp)?; // compression info
    vint(body, &mut fp)?; // host OS
    let name_len = vint(body, &mut fp)? as usize;
    let bytes = body.get(fp..fp.checked_add(name_len)?)?;
    Some(String::from_utf8_lossy(bytes).into_owned())
}

/// Scan a RAR5 archive's plain headers. Errors for non-RAR5,
/// header-encrypted, or structurally broken archives (callers
/// that only probe use `service_info`, which maps errors to a
/// plain "not usable" answer).
pub fn scan(path: &Path) -> io::Result<Scan> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    let mut sig = [0u8; 8];
    if file_len < 8 || f.read_exact(&mut sig).is_err() || &sig != b"Rar!\x1a\x07\x01\x00" {
        return Err(bad("not a RAR5 archive"));
    }
    let mut info = ServiceInfo { is_rar5: true, ..Default::default() };
    // Every RR service block as (start, percent from its first
    // service-data record). The reported percent is resolved
    // after the walk from the locator-designated block (or the
    // last one), matching repair: an earlier lookalike block
    // must not shadow the real record's percent.
    let mut rr_blocks: Vec<(u64, Option<u32>)> = Vec::new();
    let mut qo_starts: Vec<u64> = Vec::new();
    // A locator that does not parse exactly (missing or
    // zero promised offset, unknown flag bits, trailing
    // bytes, or a malformed main extra area that could
    // hide one) is damaged service state: a hybrid the
    // caller must rebuild or refuse around, never cleanly
    // absent quick-open/recovery.
    let mut locator_damaged = false;
    // Retained header budget: every block's body and extra
    // area are kept for the rebuild, so an archive of
    // millions of tiny headers would otherwise amplify a
    // small file into unbounded memory on a mere info
    // probe. Past the budget the scan refuses (fail
    // closed) instead of materializing more.
    let mut retained_bytes: u64 = 0;
    let mut retained_blocks: u64 = 0;
    let mut blocks = Vec::new();
    let mut main: Option<Block> = None;
    let mut end: Option<Block> = None;
    let mut pos = 8u64;
    loop {
        if pos >= file_len {
            break;
        }
        let mut prefix = [0u8; 14];
        let want = ((file_len - pos).min(14)) as usize;
        read_exact_at(&mut f, pos, &mut prefix[..want])
            .map_err(|_| bad("truncated RAR5 archive (bad block header)"))?;
        if want < 5 {
            return Err(bad("truncated RAR5 archive (bad block header)"));
        }
        let stored_crc = u32::from_le_bytes(prefix[..4].try_into().unwrap());
        let mut p = 4usize;
        let hsize = vint(&prefix[..want], &mut p)
            .ok_or_else(|| bad("corrupt RAR5 header size"))?;
        if hsize > 2 * 1024 * 1024 {
            return Err(bad("corrupt RAR5 archive (implausible header size)"));
        }
        let header_start = pos + p as u64;
        let header_end = header_start + hsize;
        if header_end > file_len {
            return Err(bad("truncated RAR5 archive (header past EOF)"));
        }
        let mut header = vec![0u8; hsize as usize];
        read_exact_at(&mut f, header_start, &mut header)?;
        let mut crc_input = prefix[4..p].to_vec();
        crc_input.extend_from_slice(&header);
        if crc32(&crc_input) != stored_crc {
            return Err(bad(&format!(
                "corrupt RAR5 header CRC at offset {pos}; repair the archive first"
            )));
        }
        let mut hp = 0usize;
        let htype = vint(&header, &mut hp).ok_or_else(|| bad("corrupt RAR5 header"))?;
        let hflags = vint(&header, &mut hp).ok_or_else(|| bad("corrupt RAR5 header"))?;
        let extra_size = if hflags & 0x0001 != 0 {
            vint(&header, &mut hp).ok_or_else(|| bad("corrupt RAR5 header"))? as usize
        } else {
            0
        };
        let data_size = if hflags & 0x0002 != 0 {
            vint(&header, &mut hp).ok_or_else(|| bad("corrupt RAR5 header"))?
        } else {
            0
        };
        if extra_size > header.len().saturating_sub(hp) {
            return Err(bad("corrupt RAR5 extra area"));
        }
        let data_end = header_end + data_size;
        if data_end > file_len {
            return Err(bad("truncated RAR5 archive (data past EOF)"));
        }
        // Charge before copying body/extra out of the
        // header, and charge per-block overhead (the Block
        // record, its allocations, the retained name) as
        // well as the bytes: counting bytes alone let
        // millions of tiny headers retain far more than
        // the budget through overhead alone.
        retained_blocks += 1;
        retained_bytes += (header.len() - hp) as u64 + 256;
        if retained_blocks > 2_000_000 || retained_bytes > 128 * 1024 * 1024 {
            return Err(bad(
                "RAR5 archive has too many or too large headers for a service scan",
            ));
        }
        let body_end = header.len() - extra_size;
        let body = header[hp..body_end].to_vec();
        let extra = header[body_end..].to_vec();
        let name = if htype == 2 || htype == 3 { block_name(&body) } else { None };
        let block = Block {
            start: pos,
            header_end,
            data_end,
            htype,
            hflags,
            name,
            extra,
            body,
        };
        match htype {
            4 => {
                return Err(bad(
                    "header-encrypted RAR5 archive (-hp): native quick-open/recovery service blocks need plain headers",
                ));
            }
            1 => {
                if main.is_some() {
                    return Err(bad("corrupt RAR5 archive (second main header)"));
                }
                let mut bp = 0usize;
                info.main_flags = vint(&block.body, &mut bp)
                    .ok_or_else(|| bad("corrupt RAR5 main header"))?;
                info.volume = info.main_flags & 0x0001 != 0;
                if info.main_flags & 0x0002 != 0 {
                    // The flag promises a volume-number field;
                    // without it the next field would be misread
                    // as the number, and a rebuild would write
                    // the flag back with no number at all.
                    info.volume_number = Some(vint(&block.body, &mut bp).ok_or_else(|| {
                        bad(
                            "corrupt RAR5 main header (volume-number flag set but no volume number)",
                        )
                    })?);
                }
                match extra_records_checked(&block.extra) {
                    None => locator_damaged = true,
                    Some(records) => {
                        for (rec_type, rec_body) in records {
                            if rec_type != 1 {
                                continue;
                            }
                            info.locator_count += 1;
                            // The first locator record is
                            // authoritative; duplicates make
                            // the state a hybrid (counted
                            // above) and must not silently
                            // override it.
                            if info.locator_count > 1 {
                                continue;
                            }
                            let mut rp = 0usize;
                            let parsed = (|| -> Option<(u64, u64)> {
                                let flags = vint(rec_body, &mut rp)?;
                                if flags & !0x0003 != 0 {
                                    return None;
                                }
                                let qo = if flags & 0x0001 != 0 {
                                    vint(rec_body, &mut rp)
                                        .filter(|offset| *offset > 0)?
                                } else {
                                    0
                                };
                                let rr = if flags & 0x0002 != 0 {
                                    vint(rec_body, &mut rp)
                                        .filter(|offset| *offset > 0)?
                                } else {
                                    0
                                };
                                if rp != rec_body.len() {
                                    return None;
                                }
                                Some((qo, rr))
                            })();
                            match parsed {
                                Some((qo, rr)) => {
                                    info.qo_offset = qo;
                                    info.rr_offset = rr;
                                }
                                None => locator_damaged = true,
                            }
                        }
                    }
                }
                main = Some(block);
            }
            5 => {
                // End flags promise a volume-number field when
                // 0x0002 is set, same as the main header. (An
                // empty end body stays tolerated here; repair
                // regenerates it rather than calling it intact.)
                let mut bp = 0usize;
                let end_flags = vint(&block.body, &mut bp).unwrap_or(0);
                if end_flags & 0x0002 != 0 && vint(&block.body, &mut bp).is_none() {
                    return Err(bad(
                        "corrupt RAR5 end header (volume-number flag set but no volume number)",
                    ));
                }
                end = Some(block);
                pos = data_end;
                break;
            }
            2 | 3 => {
                if block.htype == 3 {
                    if let Some(name) = &block.name {
                        info.service_names.push(name.clone());
                    }
                }
                if block.htype == 3 && block.name.as_deref() == Some("QO") {
                    info.qo_count += 1;
                    qo_starts.push(block.start);
                }
                if block.htype == 3 && block.name.as_deref() == Some("RR") {
                    rr_blocks.push((block.start, rr_percent_of(&block.extra)));
                }
                if block.htype == 3 && block.name.as_deref() == Some("CMT") {
                    info.cmt_count += 1;
                }
                if block.htype == 2
                    && extra_records(&block.extra).iter().any(|(t, _)| *t == 2)
                {
                    info.blake_entries += 1;
                }
                blocks.push(block);
            }
            _ => {
                // Unknown block type: keep it verbatim on rebuild
                // only when it asks to be skipped-if-unknown;
                // otherwise refuse rather than guess.
                if hflags & 0x0004 == 0 {
                    return Err(bad(&format!(
                        "RAR5 block type {htype} is not understood; cannot rebuild service blocks"
                    )));
                }
                blocks.push(block);
            }
        }
        if data_end <= pos {
            return Err(bad("corrupt RAR5 archive (block does not advance)"));
        }
        pos = data_end;
    }
    let main = main.ok_or_else(|| bad("corrupt RAR5 archive (no main header)"))?;
    // Canonical quick-open is exactly one QO block plus
    // exactly one locator record pointing at it. Cleanly
    // absent is no QO block and no quick-open locator offset
    // (a locator carrying only the recovery offset is fine).
    // Anything else is a hybrid.
    let qo_target = main.start.checked_add(info.qo_offset);
    info.qo_present = !locator_damaged
        && info.qo_count == 1
        && info.locator_count == 1
        && info.qo_offset > 0
        && qo_starts.first().copied() == qo_target;
    let qo_absent = !locator_damaged
        && info.qo_count == 0
        && info.qo_offset == 0
        && info.locator_count <= 1;
    info.qo_hybrid = !info.qo_present && !qo_absent;
    info.rr_count = rr_blocks.len();
    // A recovery block no locator designates is a hybrid
    // too, exactly like an undesignated quick-open block:
    // readers that trust the locator and readers that take
    // the block disagree about whether recovery exists.
    let rr_target = main.start.checked_add(info.rr_offset);
    info.rr_hybrid = locator_damaged
        || info.rr_count > 1
        || (info.rr_count == 1 && info.rr_offset == 0)
        || (info.rr_offset > 0
            && !rr_blocks
                .iter()
                .any(|(start, _)| Some(*start) == rr_target));
    if !rr_blocks.is_empty() {
        let chosen = if info.rr_offset > 0 {
            rr_blocks
                .iter()
                .find(|(start, _)| Some(*start) == rr_target)
                .or_else(|| rr_blocks.last())
        } else {
            rr_blocks.last()
        };
        info.rr_percent = Some(chosen.and_then(|(_, pct)| *pct).unwrap_or(0));
    }
    Ok(Scan { blocks, main, end, trailing_start: pos, info })
}

/// Tolerant service walk for a damaged archive: headers
/// whose CRC no longer matches still carry their type,
/// name, and locator fields in plain sight, and the walk
/// continues past them while the sizes stay plausible.
/// The result is marked damaged, with the hybrid verdicts
/// computed from whatever could be seen, so a duplicate
/// or misdesignated QO/RR/CMT state behind damage is
/// reported as the hybrid it is instead of vanishing
/// into a clean default a mutation would rebuild over.
fn partial_service_info(path: &Path) -> ServiceInfo {
    let mut info = ServiceInfo { is_rar5: true, damaged: true, ..Default::default() };
    let Ok(mut f) = File::open(path) else {
        return info;
    };
    let Ok(file_len) = f.metadata().map(|m| m.len()) else {
        return info;
    };
    let mut sig = [0u8; 8];
    if file_len < 8
        || f.read_exact(&mut sig).is_err()
        || &sig != b"Rar!\x1a\x07\x01\x00"
    {
        info.is_rar5 = false;
        return info;
    }
    let mut qo_starts: Vec<u64> = Vec::new();
    let mut rr_blocks: Vec<(u64, Option<u32>)> = Vec::new();
    let mut main_start: Option<u64> = None;
    let mut pos = 8u64;
    let mut steps = 0u64;
    while pos < file_len {
        steps += 1;
        if steps > 4_000_000 {
            break;
        }
        let mut prefix = [0u8; 14];
        let want = ((file_len - pos).min(14)) as usize;
        if want < 6 || read_exact_at(&mut f, pos, &mut prefix[..want]).is_err() {
            break;
        }
        let mut p = 4usize;
        let Some(hsize) = vint(&prefix[..want], &mut p) else {
            break;
        };
        if hsize == 0 || hsize > 2 * 1024 * 1024 {
            break;
        }
        let header_start = pos + p as u64;
        let Some(header_end) = header_start
            .checked_add(hsize)
            .filter(|end| *end <= file_len)
        else {
            break;
        };
        let mut header = vec![0u8; hsize as usize];
        if read_exact_at(&mut f, header_start, &mut header).is_err() {
            break;
        }
        // A damaged CRC is the damage being tolerated;
        // the fields below are read as claims, and every
        // size is still bounded before it is followed.
        let mut hp = 0usize;
        let (Some(htype), Some(hflags)) =
            (vint(&header, &mut hp), vint(&header, &mut hp))
        else {
            break;
        };
        let extra_size = if hflags & 0x0001 != 0 {
            match vint(&header, &mut hp) {
                Some(v) => v as usize,
                None => break,
            }
        } else {
            0
        };
        let data_size = if hflags & 0x0002 != 0 {
            match vint(&header, &mut hp) {
                Some(v) => v,
                None => break,
            }
        } else {
            0
        };
        if extra_size > header.len().saturating_sub(hp) {
            break;
        }
        let body = &header[hp..header.len() - extra_size];
        let extra = &header[header.len() - extra_size..];
        match htype {
            4 => {
                // An encryption header claim behind a
                // damaged CRC is not proven header
                // encryption; the strict verdict above
                // owns that flag. The walk can go no
                // further either way.
                break;
            }
            1 => {
                if main_start.is_some() {
                    break;
                }
                main_start = Some(pos);
                let mut bp = 0usize;
                if let Some(flags) = vint(body, &mut bp) {
                    info.main_flags = flags;
                    info.volume = flags & 0x0001 != 0;
                    if flags & 0x0002 != 0 {
                        info.volume_number = vint(body, &mut bp);
                    }
                }
                for (rec_type, rec_body) in extra_records(extra) {
                    if rec_type == 1 {
                        info.locator_count += 1;
                        if info.locator_count > 1 {
                            continue;
                        }
                        let mut rp = 0usize;
                        if let Some(flags) = vint(rec_body, &mut rp) {
                            if flags & 0x0001 != 0 {
                                info.qo_offset =
                                    vint(rec_body, &mut rp).unwrap_or(0);
                            }
                            if flags & 0x0002 != 0 {
                                info.rr_offset =
                                    vint(rec_body, &mut rp).unwrap_or(0);
                            }
                        }
                    }
                }
            }
            3 => {
                if let Some(name) = block_name(body) {
                    match name.as_str() {
                        "QO" => {
                            info.qo_count += 1;
                            qo_starts.push(pos);
                        }
                        "RR" => {
                            rr_blocks.push((pos, rr_percent_of(extra)));
                        }
                        "CMT" => info.cmt_count += 1,
                        _ => {}
                    }
                    info.service_names.push(name);
                }
            }
            5 => {
                // The end block was reached; the damage
                // that failed the strict scan is behind
                // the walk, and the counts are complete.
                info.damaged = true;
                break;
            }
            _ => {}
        }
        let Some(next) = header_end
            .checked_add(data_size)
            .filter(|next| *next > pos && *next <= file_len)
        else {
            break;
        };
        pos = next;
    }
    let main_start = main_start.unwrap_or(8);
    info.qo_present = info.qo_count == 1
        && info.locator_count == 1
        && info.qo_offset > 0
        && qo_starts.first() == Some(&(main_start + info.qo_offset));
    let qo_absent =
        info.qo_count == 0 && info.qo_offset == 0 && info.locator_count <= 1;
    info.qo_hybrid = !info.qo_present && !qo_absent;
    info.rr_count = rr_blocks.len();
    info.rr_hybrid = info.rr_count > 1
        || (info.rr_offset > 0
            && !rr_blocks
                .iter()
                .any(|(start, _)| *start == main_start + info.rr_offset));
    if !rr_blocks.is_empty() {
        let chosen = if info.rr_offset > 0 {
            rr_blocks
                .iter()
                .find(|(start, _)| *start == main_start + info.rr_offset)
                .or_else(|| rr_blocks.last())
        } else {
            rr_blocks.last()
        };
        info.rr_percent = Some(chosen.and_then(|(_, pct)| *pct).unwrap_or(0));
    }
    info
}

/// Best-effort service summary for info/display; never errors.
///
/// One operation asks for the summary many times (info,
/// volume checks, mutation planning, listing), and each
/// answer is a full header scan with its own retained
/// budget. Results are cached by file identity (stable
/// identity, size and timestamps), so repeated questions
/// about the same unchanged file cost one scan; any
/// replacement or edit changes the identity and rescans.
pub fn service_info(path: &Path) -> ServiceInfo {
    thread_local! {
        static CACHE: std::cell::RefCell<
            Vec<(crate::ArchiveIdentity, ServiceInfo)>,
        > = const { std::cell::RefCell::new(Vec::new()) };
    }
    let identity = crate::archive_identity(path)
        .ok()
        .filter(|id| id.stable.is_some());
    if let Some(id) = identity {
        let hit = CACHE.with(|cache| {
            cache
                .borrow()
                .iter()
                .find(|(cached, _)| *cached == id)
                .map(|(_, info)| info.clone())
        });
        if let Some(info) = hit {
            return info;
        }
    }
    let info = service_info_uncached(path);
    if let Some(id) = identity {
        // Cache only when the file did not change under
        // the scan, so a mixed read is never served later
        // as the summary of either version.
        if crate::archive_identity(path).ok() == Some(id) {
            CACHE.with(|cache| {
                let mut cache = cache.borrow_mut();
                cache.retain(|(cached, _)| *cached != id);
                if cache.len() >= 32 {
                    cache.remove(0);
                }
                cache.push((id, info.clone()));
            });
        }
    }
    info
}

fn service_info_uncached(path: &Path) -> ServiceInfo {
    // Header-encrypted archives still deserve the flag: scan()
    // errors on the encryption header, so probe the signature and
    // first block type directly.
    match scan(path) {
        Ok(s) => s.info,
        Err(_) => {
            let mut info = ServiceInfo::default();
            if let Ok(mut f) = File::open(path) {
                let mut sig = [0u8; 8];
                if f.read_exact(&mut sig).is_ok() && &sig == b"Rar!\x1a\x07\x01\x00" {
                    info.is_rar5 = true;
                    let mut prefix = [0u8; 14];
                    if let Ok(n) = f.read(&mut prefix) {
                        let mut p = 4usize;
                        if let Some(hsize) = vint(&prefix[..n], &mut p) {
                            // The encryption header is a fixed
                            // small record and carries its own
                            // CRC: a forged type byte behind a
                            // damaged CRC is not header
                            // encryption the decoder would accept.
                            if hsize > 0 && hsize <= 1024 {
                                let mut header = vec![0u8; hsize as usize];
                                if read_exact_at(
                                    &mut f,
                                    8 + p as u64,
                                    &mut header,
                                )
                                .is_ok()
                                {
                                    let mut crc_input =
                                        prefix[4..p].to_vec();
                                    crc_input.extend_from_slice(&header);
                                    // The whole fixed record
                                    // must be the shape the
                                    // decoder accepts: a forged
                                    // type byte with a valid CRC
                                    // but a damaged body is not
                                    // header encryption, and must
                                    // not steer callers into key
                                    // derivation or volume
                                    // verdicts it cannot support.
                                    let well_formed =
                                        crate::rar5_encryption_header_well_formed(
                                            &header,
                                        );
                                    if crc32(&crc_input)
                                        == u32::from_le_bytes(
                                            prefix[..4].try_into().unwrap(),
                                        )
                                        && well_formed
                                    {
                                        info.header_encrypted = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if info.is_rar5 && !info.header_encrypted {
                // A damaged archive still reports the
                // service state its headers carry,
                // hybrid verdicts included, marked
                // damaged instead of cleanly absent.
                return partial_service_info(path);
            }
            info
        }
    }
}

/// BLAKE2sp digests of file headers in archive order (None where
/// the entry uses CRC32), for listing display.
pub fn blake_hashes(path: &Path) -> Vec<Option<[u8; 32]>> {
    let Ok(s) = scan(path) else { return Vec::new() };
    s.blocks
        .iter()
        .filter(|b| b.htype == 2)
        .map(|b| {
            for (rec_type, rec_body) in extra_records(&b.extra) {
                if rec_type == 2 {
                    let mut rp = 0usize;
                    if vint(rec_body, &mut rp) == Some(0) && rec_body.len() >= rp + 32 {
                        let mut digest = [0u8; 32];
                        digest.copy_from_slice(&rec_body[rp..rp + 32]);
                        return Some(digest);
                    }
                }
            }
            None
        })
        .collect()
}

// ----------------------------------------------------------------
// Quick-open data
// ----------------------------------------------------------------

/// Build QO data caching `headers` ((archive position, header
/// block bytes) in archive order) for a QO header at `qo_pos`.
pub fn build_qo_data(headers: &[(u64, Vec<u8>)], qo_pos: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for (pos, header) in headers {
        let mut body = Vec::with_capacity(header.len() + 16);
        crate::write_vint(&mut body, 0); // flags
        crate::write_vint(&mut body, qo_pos.saturating_sub(*pos));
        crate::write_vint(&mut body, header.len() as u64);
        body.extend_from_slice(header);
        let mut size_field = Vec::new();
        crate::write_vint(&mut size_field, body.len() as u64);
        let mut crc_input = size_field.clone();
        crc_input.extend_from_slice(&body);
        out.extend_from_slice(&crc32(&crc_input).to_le_bytes());
        out.extend_from_slice(&size_field);
        out.extend_from_slice(&body);
    }
    out
}

/// Parse QO data; returns (archive position, header block bytes)
/// in archive order. Any structural or CRC problem yields None:
/// listing then falls back to walking the real headers, exactly
/// like a reader without quick-open.
pub fn parse_qo_data(data: &[u8], qo_pos: u64) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut last_pos: Option<u64> = None;
    // Copy budget: the cached headers duplicate the data
    // payload, so bound the total copied bytes and record
    // count to what a real archive's retained headers can
    // reach; past it the caller falls back to walking the
    // real headers.
    let mut copied = 0usize;
    while pos < data.len() {
        if data.len() - pos < 7 {
            return None;
        }
        let stored_crc = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        let mut p = pos + 4;
        let size = vint(data, &mut p)? as usize;
        let rec_end = p.checked_add(size)?;
        if rec_end > data.len() || size == 0 {
            return None;
        }
        if crc32(&data[pos + 4..rec_end]) != stored_crc {
            return None;
        }
        let mut rp = p;
        let _flags = vint(data, &mut rp)?;
        let offset = vint(data, &mut rp)?;
        let header_size = vint(data, &mut rp)? as usize;
        if header_size > 2 * 1024 * 1024 || rp + header_size != rec_end {
            return None;
        }
        copied = copied.checked_add(header_size)?;
        if copied > 160 * 1024 * 1024 || out.len() >= 2_000_000 {
            return None;
        }
        let header = data[rp..rec_end].to_vec();
        // Cached header must itself carry a valid header CRC.
        if header.len() < 5 {
            return None;
        }
        let hcrc = u32::from_le_bytes(header[..4].try_into().unwrap());
        if crc32(&header[4..]) != hcrc {
            return None;
        }
        let arc_pos = qo_pos.checked_sub(offset)?;
        if last_pos.is_some_and(|last| arc_pos <= last) {
            return None; // positions must increase in archive order
        }
        last_pos = Some(arc_pos);
        out.push((arc_pos, header));
        pos = rec_end;
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[derive(Clone, Debug)]
pub struct QoEntry {
    pub name: String,
    pub size: u64,
    pub packed: u64,
    pub is_dir: bool,
    pub mtime: i64,
    pub attr: u32,
    pub crc: Option<u32>,
    /// Stored CRC tweaked with the hash key (encryption
    /// record flag 0x0002): not a plain CRC.
    pub crc_tweaked: bool,
    pub blake2: Option<[u8; 32]>,
    pub link_target: Option<String>,
    pub hard_link: bool,
    pub ctime: i64,
    pub atime: i64,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

/// Decode one cached file header block into a listing entry.
/// Service headers return None (not listed).
fn decode_cached_header(header: &[u8]) -> Option<Option<QoEntry>> {
    let mut p = 4usize;
    let hsize = vint(header, &mut p)? as usize;
    if p + hsize != header.len() {
        return None;
    }
    let h = &header[p..];
    let mut hp = 0usize;
    let htype = vint(h, &mut hp)?;
    let hflags = vint(h, &mut hp)?;
    let extra_size = if hflags & 0x0001 != 0 { vint(h, &mut hp)? as usize } else { 0 };
    let data_size = if hflags & 0x0002 != 0 { vint(h, &mut hp)? } else { 0 };
    if extra_size > h.len().saturating_sub(hp) {
        return None;
    }
    let body = &h[hp..h.len() - extra_size];
    let extra = &h[h.len() - extra_size..];
    if htype != 2 {
        return Some(None);
    }
    let mut fp = 0usize;
    let file_flags = vint(body, &mut fp)?;
    let unpacked = vint(body, &mut fp)?;
    let attr = vint(body, &mut fp)? as u32;
    let mut mtime = 0i64;
    if file_flags & 0x0002 != 0 {
        mtime = u32::from_le_bytes(body.get(fp..fp + 4)?.try_into().unwrap()) as i64;
        fp += 4;
    }
    let mut crc = None;
    if file_flags & 0x0004 != 0 {
        crc = Some(u32::from_le_bytes(body.get(fp..fp + 4)?.try_into().unwrap()));
        fp += 4;
    }
    vint(body, &mut fp)?; // compression info
    vint(body, &mut fp)?; // host OS
    let name_len = vint(body, &mut fp)? as usize;
    let name_bytes = body.get(fp..fp.checked_add(name_len)?)?;
    let name = crate::decode_raw_name(name_bytes).replace('\\', "/");
    let mut entry = QoEntry {
        name,
        size: unpacked,
        packed: data_size,
        is_dir: file_flags & 0x0001 != 0,
        mtime,
        attr,
        crc,
        crc_tweaked: false,
        blake2: None,
        link_target: None,
        hard_link: false,
        ctime: 0,
        atime: 0,
        uid: None,
        gid: None,
    };
    for (rec_type, rec_body) in extra_records(extra) {
        let mut rp = 0usize;
        match rec_type {
            1 => {
                // Encryption record: version, then flags;
                // flag 0x0002 tweaks the stored checksums.
                if vint(rec_body, &mut rp) == Some(0) {
                    if let Some(flags) = vint(rec_body, &mut rp) {
                        entry.crc_tweaked = flags & 0x0002 != 0;
                    }
                }
            }
            2 => {
                if vint(rec_body, &mut rp) == Some(0) && rec_body.len() >= rp + 32 {
                    let mut digest = [0u8; 32];
                    digest.copy_from_slice(&rec_body[rp..rp + 32]);
                    entry.blake2 = Some(digest);
                    entry.crc = None;
                }
            }
            3 => {
                // Time record, in the flag layout this writer
                // emits and the metadata walk reads (bit3
                // Unix, bits 0/1/2 = m/c/a present), so QO
                // listing and header-walk listing agree.
                if let Some(flags) = vint(rec_body, &mut rp) {
                    let (unix, m_bit, c_bit, a_bit) = (flags & 0x08 != 0, 0x01, 0x02, 0x04);
                    let take = |bit: u64, rp: &mut usize| -> i64 {
                        if flags & bit == 0 {
                            return 0;
                        }
                        if unix {
                            match rec_body.get(*rp..*rp + 4) {
                                Some(b) => {
                                    *rp += 4;
                                    u32::from_le_bytes(b.try_into().unwrap()) as i64
                                }
                                None => 0,
                            }
                        } else {
                            match rec_body.get(*rp..*rp + 8) {
                                Some(b) => {
                                    *rp += 8;
                                    let raw = u64::from_le_bytes(b.try_into().unwrap());
                                    ((raw / 10_000_000).saturating_sub(11644473600)) as i64
                                }
                                None => 0,
                            }
                        }
                    };
                    let m = take(m_bit, &mut rp);
                    if m != 0 {
                        entry.mtime = m;
                    }
                    entry.ctime = take(c_bit, &mut rp);
                    entry.atime = take(a_bit, &mut rp);
                }
            }
            5 => {
                if let (Some(redir_type), Some(_flags), Some(len)) = (
                    vint(rec_body, &mut rp),
                    vint(rec_body, &mut rp),
                    vint(rec_body, &mut rp),
                ) {
                    if let Some(bytes) = rec_body.get(rp..rp + len as usize) {
                        entry.link_target = Some(crate::decode_raw_name(bytes));
                        entry.hard_link = redir_type == 4;
                    }
                }
            }
            6 => {
                // Owner record: flags, optional names, uid/gid.
                if let Some(flags) = vint(rec_body, &mut rp) {
                    let mut ok = true;
                    for bit in [0x01u64, 0x02] {
                        if flags & bit != 0 {
                            match vint(rec_body, &mut rp) {
                                Some(len) if rp + len as usize <= rec_body.len() => {
                                    rp += len as usize;
                                }
                                _ => ok = false,
                            }
                        }
                    }
                    if ok && flags & 0x04 != 0 {
                        entry.uid = vint(rec_body, &mut rp)
                            .and_then(|v| u32::try_from(v).ok());
                    }
                    if ok && flags & 0x08 != 0 {
                        entry.gid = vint(rec_body, &mut rp)
                            .and_then(|v| u32::try_from(v).ok());
                    }
                }
            }
            _ => {}
        }
    }
    Some(Some(entry))
}

/// Listing entries from the quick-open record, when the locator
/// points at a valid QO block. This mirrors the extraction
/// reader, which also trusts QO when the locator is present, so
/// listing and extraction cannot disagree about names.
pub fn qo_entries(path: &Path) -> Option<Vec<QoEntry>> {
    let s = scan(path).ok()?;
    // A volume part's QO caches only that part's headers, so
    // listing from it would silently truncate the set listing
    // to one part. Fall back to the header walk, which follows
    // the set across volumes.
    if s.info.volume || !s.info.qo_present {
        return None;
    }
    let qo_pos = s.main.start + s.info.qo_offset;
    let qo = s.blocks.iter().find(|b| {
        b.start == qo_pos && b.htype == 3 && b.name.as_deref() == Some("QO")
    })?;
    let data_len = qo.data_end - qo.header_end;
    // The cached headers are bounded by the scan's retained
    // budget (128 MiB of headers plus per-record framing),
    // so a larger QO payload cannot describe this archive;
    // fall back to the header walk instead of allocating
    // it whole.
    if data_len > 192 * 1024 * 1024 {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let mut data = vec![0u8; data_len as usize];
    read_exact_at(&mut f, qo.header_end, &mut data).ok()?;
    // Encrypted QO data (encryption extra record) is not decoded
    // here; fall back to the normal listing path.
    if extra_records(&qo.extra).iter().any(|(t, _)| *t == 1) {
        return None;
    }
    let cached = parse_qo_data(&data, qo_pos)?;
    // A subset or stale QO record must not produce a partial
    // or wrong listing: every file/service block in the scan
    // (except QO/RR themselves) must be cached at its true
    // position with byte-identical header bytes.
    // Exact set equality: a superset cache would list phantom
    // entries that are not in the archive. Only service blocks
    // named QO/RR are exempt; a regular file named QO or RR is
    // an entry like any other.
    let eligible: Vec<_> = s
        .blocks
        .iter()
        .filter(|b| {
            (b.htype == 2 || b.htype == 3)
                && !(b.htype == 3 && matches!(b.name.as_deref(), Some("QO") | Some("RR")))
        })
        .collect();
    if cached.len() != eligible.len() {
        return None;
    }
    // Both sequences are in archive order (cached positions
    // strictly increase, enforced while parsing; eligible
    // blocks are in scan order), so pairwise comparison is
    // the exact-set check in linear time. Searching the
    // cache per block would be quadratic in the block
    // count, which a forged archive can push to the scan
    // budget.
    for (b, (pos, header)) in eligible.iter().zip(cached.iter()) {
        if *pos != b.start {
            return None;
        }
        let mut actual = vec![0u8; (b.header_end - b.start) as usize];
        read_exact_at(&mut f, b.start, &mut actual).ok()?;
        if actual != *header {
            return None;
        }
    }
    let mut entries = Vec::new();
    for (_, header) in &cached {
        match decode_cached_header(header)? {
            Some(entry) => entries.push(entry),
            None => {}
        }
    }
    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

// ----------------------------------------------------------------
// Archive rebuild with QO / RR / comment / lock changes
// ----------------------------------------------------------------

#[derive(Default, Clone, Debug)]
pub struct ServicePlan {
    /// None = preserve existing QO presence, Some = set/remove.
    pub qo: Option<bool>,
    /// None = preserve existing RR, Some(None) = remove,
    /// Some(Some(pct)) = add/replace at pct percent.
    pub rr: Option<Option<u32>>,
    /// None = preserve comment, Some(None) = remove,
    /// Some(Some(text)) = set.
    pub comment: Option<Option<String>>,
    /// None = preserve lock flag, Some = set/clear.
    pub lock: Option<bool>,
}

#[derive(Debug, Default)]
pub struct ServiceOutcome {
    pub qo: bool,
    pub rr_percent: Option<u32>,
    pub rr_data_len: u64,
    pub protected_len: u64,
}

fn write_vint_padded(out: &mut Vec<u8>, mut val: u64, width: usize) {
    for i in 0..width {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if i + 1 < width {
            b |= 0x80;
        }
        out.push(b);
    }
    debug_assert_eq!(val, 0, "value does not fit reserved vint slot");
}

fn vint_width(val: u64) -> usize {
    let mut width = 1;
    let mut v = val >> 7;
    while v != 0 {
        width += 1;
        v >>= 7;
    }
    width
}

/// Service header block (type 3, stored data) in the form the
/// original writes for QO/RR: file flags 0, attributes 0,
/// compression info 0 as a two-byte vint, host OS Unix.
/// `extra` is the extra area (RR percent record), `hflags` the
/// common header flags (data area bit added here).
fn service_header(name: &str, data_len: u64, extra: &[u8], skip_if_unknown: bool) -> Vec<u8> {
    let mut body = Vec::new();
    crate::write_vint(&mut body, 0); // file flags
    crate::write_vint(&mut body, data_len); // unpacked size
    crate::write_vint(&mut body, 0); // attributes
    write_vint_padded(&mut body, 0, 2); // compression info: store
    crate::write_vint(&mut body, 1); // host OS: Unix
    crate::write_vint(&mut body, name.len() as u64);
    body.extend_from_slice(name.as_bytes());
    let hflags = 0x0002
        | if extra.is_empty() { 0 } else { 0x0001 }
        | if skip_if_unknown { 0x0004 } else { 0 };
    crate::rar5_block(3, hflags, Some(extra), Some(data_len), &body)
}

fn rr_header(percent: u32, data_len: u64) -> Vec<u8> {
    let mut record = Vec::new();
    crate::write_vint(&mut record, 7); // service data
    crate::write_vint(&mut record, percent as u64);
    let mut extra = Vec::new();
    crate::write_vint(&mut extra, record.len() as u64);
    extra.extend_from_slice(&record);
    service_header("RR", data_len, &extra, true)
}

fn main_header(
    archive_flags: u64,
    volume_number: Option<u64>,
    preserved_extra: &[u8],
    qo_slot: Option<(usize, u64)>, // (width, offset)
    rr_slot: Option<(usize, u64)>,
) -> Vec<u8> {
    let mut body = Vec::new();
    crate::write_vint(&mut body, archive_flags);
    if let Some(n) = volume_number {
        crate::write_vint(&mut body, n);
    }
    let mut extra = Vec::new();
    if qo_slot.is_some() || rr_slot.is_some() {
        let mut record = Vec::new();
        crate::write_vint(&mut record, 1); // locator
        let flags = (if qo_slot.is_some() { 0x0001 } else { 0 })
            | (if rr_slot.is_some() { 0x0002 } else { 0 });
        crate::write_vint(&mut record, flags);
        if let Some((width, offset)) = qo_slot {
            write_vint_padded(&mut record, offset, width);
        }
        if let Some((width, offset)) = rr_slot {
            write_vint_padded(&mut record, offset, width);
        }
        crate::write_vint(&mut extra, record.len() as u64);
        extra.extend_from_slice(&record);
    }
    extra.extend_from_slice(preserved_extra);
    let hflags = if extra.is_empty() { 0 } else { 0x0001 | 0x0004 };
    crate::rar5_block(1, hflags, Some(&extra), None, &body)
}

/// True when the bytes after the end header end with a RustRAR
/// signature/recovery trailer stack. Such a trailer covers the
/// exact pre-rebuild bytes, so copying it verbatim after a
/// rebuild that shifted blocks would ship a stale signature or
/// parity record under a success verdict.
fn has_trailing_trailer(path: &Path, trailing_start: u64, file_len: u64) -> bool {
    let Ok(mut f) = File::open(path) else { return false };
    let mut len = file_len;
    let mut found = false;
    for _ in 0..8 {
        if len <= trailing_start {
            break;
        }
        let mut stripped = false;
        if len >= 56 {
            let mut footer = [0u8; 56];
            if read_exact_at(&mut f, len - 56, &mut footer).is_ok()
                && &footer[..16] == b"RUSTAR-SIGN-001!"
            {
                let orig = u64::from_le_bytes(footer[16..24].try_into().unwrap());
                if orig >= trailing_start && orig + 56 == len {
                    len = orig;
                    stripped = true;
                    found = true;
                }
            }
        }
        if !stripped && len >= 64 {
            let mut footer = [0u8; 64];
            if read_exact_at(&mut f, len - 64, &mut footer).is_ok()
                && &footer[..16] == b"RUSTAR-RECOVERY!"
                && u32::from_le_bytes(footer[16..20].try_into().unwrap()) == 1
            {
                let orig = u64::from_le_bytes(footer[24..32].try_into().unwrap());
                let block_size =
                    u32::from_le_bytes(footer[32..36].try_into().unwrap()) as u64;
                let num_blocks =
                    u32::from_le_bytes(footer[36..40].try_into().unwrap()) as u64;
                let num_parity =
                    u32::from_le_bytes(footer[40..44].try_into().unwrap()) as u64;
                let trailer_len = num_parity
                    .saturating_mul(block_size)
                    .saturating_add(num_blocks.saturating_mul(4))
                    .saturating_add(64);
                if orig >= trailing_start && orig.saturating_add(trailer_len) == len {
                    len = orig;
                    stripped = true;
                    found = true;
                }
            }
        }
        if !stripped {
            break;
        }
    }
    found
}

/// True when `[start, file_len)` is exactly a signature/recovery
/// trailer stack (one or more layers, nothing else).
fn trailer_stack_ends_at(f: &mut File, start: u64, file_len: u64) -> bool {
    trailer_stack_inner_len(f, start, file_len) == Some(start)
}

/// Length under a trailer stack ending at `file_len`, when the
/// stack's innermost layer starts at or after `min_start`.
fn trailer_stack_inner_len(
    f: &mut File,
    min_start: u64,
    file_len: u64,
) -> Option<u64> {
    let start = min_start;
    let mut len = file_len;
    let mut layers = 0usize;
    while len > start && layers < 8 {
        let mut stripped = false;
        if len >= 56 {
            let mut footer = [0u8; 56];
            if read_exact_at(f, len - 56, &mut footer).is_ok()
                && &footer[..16] == b"RUSTAR-SIGN-001!"
            {
                let orig = u64::from_le_bytes(footer[16..24].try_into().unwrap());
                if orig >= start && orig + 56 == len {
                    len = orig;
                    stripped = true;
                }
            }
        }
        if !stripped && len >= 64 {
            let mut footer = [0u8; 64];
            if read_exact_at(f, len - 64, &mut footer).is_ok()
                && &footer[..16] == b"RUSTAR-RECOVERY!"
                && u32::from_le_bytes(footer[16..20].try_into().unwrap()) == 1
            {
                let orig = u64::from_le_bytes(footer[24..32].try_into().unwrap());
                let trailer_len = (u32::from_le_bytes(footer[40..44].try_into().unwrap())
                    as u64)
                    .saturating_mul(
                        u32::from_le_bytes(footer[32..36].try_into().unwrap()) as u64,
                    )
                    .saturating_add(
                        (u32::from_le_bytes(footer[36..40].try_into().unwrap()) as u64)
                            .saturating_mul(4),
                    )
                    .saturating_add(64);
                if orig >= start && orig.saturating_add(trailer_len) == len {
                    len = orig;
                    stripped = true;
                }
            }
        }
        if !stripped {
            break;
        }
        layers += 1;
    }
    if layers > 0 {
        Some(len)
    } else {
        None
    }
}

/// Rebuild a plain-header RAR5 archive applying `plan`, streaming
/// block data (never loading the archive). Existing QO/RR blocks
/// are dropped and regenerated as the plan dictates, so offsets
/// and parity always match the bytes actually written. A
/// signature/recovery trailer after the end header is refused:
/// it covers the pre-rebuild bytes and would go stale. Other
/// trailing bytes are copied verbatim.
///
/// A single volume part of a set is rebuilt as that part only:
/// QO caches this part's headers (split-portion headers as they
/// stand in this part), RR protects this part's bytes, locator
/// offsets are measured from this part's main header, and the
/// volume flags, volume number and end-header next-volume flag
/// are preserved, so the set stays a set. The part grows by the
/// service blocks added; no other part is touched, and recovery
/// volumes (.rev) covering the old part bytes no longer match
/// it, exactly as after any other edit of a part. Header-
/// encrypted archives are refused by `scan` (see module docs).
pub fn rebuild(path: &Path, plan: &ServicePlan) -> io::Result<ServiceOutcome> {
    let s = scan(path)?;
    if s.info.volume && s.end.is_none() {
        // Without the end header the next-volume flag is unknown;
        // writing a fresh end header would falsely terminate
        // the set at this part.
        return Err(bad(
            "volume part has no end header (truncated volume?); cannot rebuild service blocks without knowing whether the set continues",
        ));
    }
    if s.info.volume
        && s.end
            .as_ref()
            .is_some_and(|end| !valid_end_body(&end.body))
    {
        // An empty or malformed end body carries no trustworthy
        // next-volume flag; normalizing it to a plain end header
        // would silently truncate the set at this part.
        return Err(bad(
            "volume part has a corrupt end header; cannot rebuild service blocks without knowing whether the set continues",
        ));
    }
    {
        // The main body is exactly archive flags plus the
        // optional volume number. Trailing body bytes are
        // corrupt or from a newer format revision; rebuilding
        // would silently drop them.
        let mut bp = 0usize;
        let _ = vint(&s.main.body, &mut bp);
        if s.info.main_flags & 0x0002 != 0 {
            let _ = vint(&s.main.body, &mut bp);
        }
        if bp != s.main.body.len() {
            return Err(bad(
                "corrupt RAR5 main header (trailing body bytes); cannot rebuild service blocks",
            ));
        }
    }
    if has_trailing_trailer(path, s.trailing_start, fs::metadata(path)?.len()) {
        return Err(bad(
            "archive carries a signature/recovery trailer; rebuilding would invalidate it (remove the trailer first)",
        ));
    }
    // Duplicate comment blocks canonicalize to the last
    // one, the comment every reader here reports; earlier
    // copies are dropped like a replaced comment.
    let last_cmt_start = s
        .blocks
        .iter()
        .filter(|b| b.htype == 3 && b.name.as_deref() == Some("CMT"))
        .map(|b| b.start)
        .last();
    // QO/RR blocks are always dropped and regenerated here, and
    // a replaced comment likewise. If such a service block's
    // data is split across volumes, dropping this part's
    // portion would orphan the continuation portion standing
    // in the neighbouring part, so refuse instead.
    for b in &s.blocks {
        let name = b.name.as_deref();
        let regenerated = b.htype == 3
            && (name == Some("QO")
                || name == Some("RR")
                || (plan.comment.is_some() && name == Some("CMT"))
                || (name == Some("CMT") && Some(b.start) != last_cmt_start));
        if regenerated && b.hflags & 0x0018 != 0 {
            return Err(bad(&format!(
                "service block {} is split across volumes; cannot rebuild it from one volume part",
                name.unwrap_or("?")
            )));
        }
    }
    // Preserving quick-open canonicalizes a hybrid (duplicate
    // QO blocks / locator records, locator without a block,
    // block without a locator) to exactly one regenerated
    // block with one locator, atomically via the temp file
    // below; it never carries the hybrid forward.
    let want_qo = plan
        .qo
        .unwrap_or(s.info.qo_present || s.info.qo_hybrid);
    let want_rr: Option<u32> = match &plan.rr {
        None => match s.info.rr_percent {
            // An existing record whose percent is missing or
            // outside 1..=1000 is untrusted: refuse instead of
            // silently dropping the protection (or inventing a
            // percent). Explicit removal/replacement through
            // the plan remains available.
            Some(pct) if !(1..=1000).contains(&pct) => {
                return Err(bad(
                    "existing recovery record percent is invalid (must be 1-1000); refusing to rebuild and silently drop or invent protection (remove it with rr0 or replace it with rr<percent> first)",
                ));
            }
            other => other,
        },
        Some(inner) => *inner,
    };
    if let Some(pct) = want_rr {
        if !(1..=1000).contains(&pct) {
            return Err(bad("recovery record percent must be 1-1000"));
        }
    }
    // Blocks to copy: everything except old QO/RR, except the
    // old comment when the plan replaces/removes it, and
    // except duplicate comment copies before the last.
    let copied: Vec<&Block> = s
        .blocks
        .iter()
        .filter(|b| {
            let name = b.name.as_deref();
            if b.htype == 3 && (name == Some("QO") || name == Some("RR")) {
                return false;
            }
            if b.htype == 3 && name == Some("CMT") {
                if plan.comment.is_some() || Some(b.start) != last_cmt_start {
                    return false;
                }
            }
            true
        })
        .collect();
    let comment_block: Option<Vec<u8>> = match &plan.comment {
        Some(Some(text)) if !text.is_empty() => {
            Some(crate::rar5_service_header("CMT", text.as_bytes()))
        }
        _ => None,
    };
    // Main header fields to preserve.
    let mut archive_flags = s.info.main_flags & !0x0008; // protect bit re-derived
    if want_rr.is_some() {
        archive_flags |= 0x0008;
    }
    if let Some(lock) = plan.lock {
        if lock {
            archive_flags |= 0x0010;
        } else {
            archive_flags &= !0x0010;
        }
    }
    let volume_number = if s.info.main_flags & 0x0002 != 0 {
        let mut bp = 0usize;
        vint(&s.main.body, &mut bp);
        vint(&s.main.body, &mut bp)
    } else {
        None
    };
    if archive_flags & 0x0002 != 0 && volume_number.is_none() {
        // Writing the flag without its number field would
        // corrupt the main header (and every locator/QO offset
        // measured from it). `scan` already refuses this; keep
        // the refusal at the write site too.
        return Err(bad(
            "volume-number flag set but no volume number; cannot rebuild service blocks",
        ));
    }
    // Preserve non-locator main extra records (metadata) verbatim.
    let mut preserved_extra = Vec::new();
    {
        let mut ep = 0usize;
        while ep < s.main.extra.len() {
            let rec_start = ep;
            let Some(rec_size) = vint(&s.main.extra, &mut ep) else {
                return Err(bad(
                    "corrupt RAR5 main header extra area; cannot rebuild service blocks",
                ));
            };
            let rec_end = ep.saturating_add(rec_size as usize);
            if rec_size == 0 || rec_end > s.main.extra.len() {
                return Err(bad(
                    "corrupt RAR5 main header extra area; cannot rebuild service blocks",
                ));
            }
            let mut rp = ep;
            if vint(&s.main.extra, &mut rp) != Some(1) {
                preserved_extra.extend_from_slice(&s.main.extra[rec_start..rec_end]);
            }
            ep = rec_end;
        }
    }
    let copied_len: u64 = copied.iter().map(|b| b.data_end - b.start).sum::<u64>()
        + comment_block.as_ref().map_or(0, |b| b.len() as u64);
    // Fixed-point layout: main header size depends on locator slot
    // widths, QO data size on the QO position, RR size on the
    // protected length. Iterate widths (at least 4, as the
    // original reserves) until stable.
    let mut qo_width = 4usize;
    let mut rr_width = 4usize;
    let (main_len, qo_pos, qo_data, rr_pos, layout) = loop {
        let main = main_header(
            archive_flags,
            volume_number,
            &preserved_extra,
            want_qo.then_some((qo_width, 0)),
            want_rr.map(|_| (rr_width, 0)),
        );
        let main_len = main.len() as u64;
        let after_blocks = 8 + main_len + copied_len;
        // Header positions in the new archive, for QO caching.
        let mut cursor = 8 + main_len;
        let mut cached: Vec<(u64, Vec<u8>)> = Vec::new();
        if let Some(block) = &comment_block {
            if want_qo {
                // The comment data may be compressed, so the
                // header length comes from the block itself
                // (CRC + size vint + header), never from
                // subtracting the plain text length.
                let mut p = 4usize;
                let header_len = vint(block, &mut p)
                    .map(|hsize| p + hsize as usize)
                    .filter(|&n| n <= block.len())
                    .unwrap_or(block.len());
                cached.push((cursor, block[..header_len].to_vec()));
            }
            cursor += block.len() as u64;
        }
        // Copied header bytes are read from the source below when
        // actually building QO data; here only lengths matter for
        // the fixed point, but offsets inside QO records change
        // its size, so build it for real each iteration.
        let mut src = File::open(path)?;
        for b in &copied {
            if want_qo && (b.htype == 2 || b.htype == 3) {
                let mut header = vec![0u8; (b.header_end - b.start) as usize];
                read_exact_at(&mut src, b.start, &mut header)?;
                cached.push((cursor, header));
            }
            cursor += b.data_end - b.start;
        }
        debug_assert_eq!(cursor, after_blocks);
        let qo_pos = after_blocks;
        let qo_data = if want_qo { build_qo_data(&cached, qo_pos) } else { Vec::new() };
        let qo_block_len = if want_qo {
            service_header("QO", qo_data.len() as u64, &[], true).len() as u64
                + qo_data.len() as u64
        } else {
            0
        };
        let rr_pos = qo_pos + qo_block_len;
        let layout = match want_rr {
            Some(pct) => Some(RrLayout::new(rr_pos, pct)?),
            None => None,
        };
        let need_qo = if want_qo { vint_width(qo_pos - 8).max(4) } else { qo_width };
        let need_rr = if want_rr.is_some() {
            vint_width(rr_pos - 8).max(4)
        } else {
            rr_width
        };
        if need_qo == qo_width && need_rr == rr_width {
            break (main_len, qo_pos, qo_data, rr_pos, layout);
        }
        qo_width = need_qo;
        rr_width = need_rr;
    };
    let _ = main_len;
    let main = main_header(
        archive_flags,
        volume_number,
        &preserved_extra,
        want_qo.then_some((qo_width, qo_pos - 8)),
        want_rr.map(|_| (rr_width, rr_pos - 8)),
    );
    let file_len = fs::metadata(path)?.len();
    let (tmp, tmp_file) = sibling_temp_file(path)?;
    let tmp_id = stable_file_identity(&tmp);
    let result = (|| -> io::Result<ServiceOutcome> {
        let mut out = io::BufWriter::new(tmp_file);
        out.write_all(b"Rar!\x1a\x07\x01\x00")?;
        out.write_all(&main)?;
        if let Some(block) = &comment_block {
            out.write_all(block)?;
        }
        let mut src = File::open(path)?;
        for b in &copied {
            check_cancel()?;
            src.seek(SeekFrom::Start(b.start))?;
            crate::copy_cancel(&mut Read::by_ref(&mut src).take(b.data_end - b.start), &mut out)?;
        }
        if want_qo {
            out.write_all(&service_header("QO", qo_data.len() as u64, &[], true))?;
            out.write_all(&qo_data)?;
        }
        let mut outcome = ServiceOutcome {
            qo: want_qo,
            rr_percent: want_rr,
            rr_data_len: 0,
            protected_len: rr_pos,
        };
        if let (Some(pct), Some(layout)) = (want_rr, layout) {
            out.write_all(&rr_header(pct, layout.data_len()))?;
            out.flush()?;
            // Parity is computed over the bytes just written
            // (signature through QO), read back from the temp file.
            let mut written = File::open(&tmp)?;
            let mut id_bytes = [0u8; 8];
            getrandom::fill(&mut id_bytes).map_err(io::Error::other)?;
            let archive_id = u64::from_le_bytes(id_bytes);
            write_rr_data(&mut written, &layout, archive_id, &mut out)?;
            outcome.rr_data_len = layout.data_len();
        }
        // End header, body verbatim: its next-volume flag is
        // what keeps a rebuilt volume part part of its set
        // (clearing it would silently truncate the set here).
        // A single archive with no end header gets a plain one.
        let end_body = match &s.end {
            Some(end) if !end.body.is_empty() => end.body.clone(),
            _ => vec![0],
        };
        out.write_all(&crate::rar5_block(5, 0, None, None, &end_body))?;
        // Trailing bytes after the old end header, verbatim.
        if s.trailing_start < file_len {
            src.seek(SeekFrom::Start(s.trailing_start))?;
            crate::copy_cancel(
                &mut Read::by_ref(&mut src).take(file_len - s.trailing_start),
                &mut out,
            )?;
        }
        out.flush()?;
        Ok(outcome)
    })();
    match result {
        Ok(outcome) => {
            crate::rename_preserving_mode(&tmp, path)?;
            Ok(outcome)
        }
        Err(e) => {
            let _ = remove_staged_file_id(&tmp, tmp_id);
            Err(e)
        }
    }
}

// ----------------------------------------------------------------
// Recovery-record repair
// ----------------------------------------------------------------

#[derive(Debug)]
pub struct RepairOutcome {
    /// Piece ranges that had damaged data sectors rebuilt.
    pub repaired_ranges: usize,
    pub damaged_sectors: usize,
    /// Piece ranges with no surviving parity record: their data
    /// sectors could not be verified against sector CRCs.
    pub unverified_ranges: usize,
    /// Parity records dropped for failing their own CRC-64 (the
    /// flip was in the recovery record itself). The output's RR
    /// block is regenerated, never copied damaged, and callers
    /// must not call such a repair "intact".
    pub dropped_records: usize,
    pub percent: u32,
    /// True when `percent` was not read from a trusted RR
    /// header: it was validated against, or derived from, the
    /// surviving record geometry (the minimum percent that
    /// reproduces the parity count when the header value does
    /// not). Callers must not present a derived percent as the
    /// archive's original recovery percent.
    pub percent_derived: bool,
    /// Protected data sectors in the record geometry (nd).
    /// The percent is a creation-time size hint; these counts
    /// are the capability the record actually carries.
    pub protected_sectors: usize,
    /// Parity sectors in the record geometry (np): up to this
    /// many damaged data sectors per piece range rebuild.
    pub parity_sectors: usize,
}

struct RrRecord {
    parity_index: usize,
    offset: u64,
    piece_len: usize,
    sector_crcs: Vec<u64>,
    parity_pos: u64, // file position of the parity piece
    archive_id: u64,
}

/// Where the RR block is, as far as it can be trusted. When the
/// RR header itself is damaged, `block.header_end` is the first
/// parity record (found via the main-header locator plus the
/// record mark), `block.data_end` is the file end (the claimed
/// data size is untrusted), `percent` is a best-effort parse that
/// must be validated against the record geometry, and
/// `header_trusted` is false.
struct RrLocation {
    block: Block,
    percent: u32,
    header_trusted: bool,
}

/// True when the block header bytes at `block.start` carry a
/// valid header CRC32.
fn header_crc_ok(f: &mut File, block: &Block) -> bool {
    if block.header_end <= block.start || block.header_end - block.start > 2 * 1024 * 1024 {
        return false;
    }
    let mut hdr = vec![0u8; (block.header_end - block.start) as usize];
    read_exact_at(f, block.start, &mut hdr).is_ok()
        && hdr.len() >= 5
        && crc32(&hdr[4..]) == u32::from_le_bytes(hdr[..4].try_into().unwrap())
}

/// First `{RB}` record mark in `[from, bound)`, streamed.
fn find_record_mark(f: &mut File, from: u64, bound: u64) -> Option<u64> {
    if from >= bound {
        return None;
    }
    let mut pos = from;
    let mut carry: Vec<u8> = Vec::new();
    let mut carry_start = from;
    while pos < bound {
        let want = ((bound - pos).min(256 * 1024)) as usize;
        let mut buf = vec![0u8; want];
        read_exact_at(f, pos, &mut buf).ok()?;
        let mut window = carry;
        window.extend_from_slice(&buf);
        if let Some(i) = window.windows(4).position(|w| w == b"{RB}") {
            return Some(carry_start + i as u64);
        }
        let keep = window.len().min(3);
        carry = window[window.len() - keep..].to_vec();
        carry_start = pos + want as u64 - keep as u64;
        pos += want as u64;
    }
    None
}

/// True when a plausible first parity record starts at `at`:
/// mark present and geometry consistent with an RR block at
/// `rr_start`. Guards the mark search against a `{RB}` byte
/// sequence that happens to occur inside a damaged RR header.
fn record_plausible(f: &mut File, at: u64, rr_start: u64) -> bool {
    let mut head = [0u8; 72];
    if read_exact_at(f, at, &mut head).is_err() || &head[0..4] != b"{RB}" {
        return false;
    }
    let header_size = u32::from_le_bytes(head[16..20].try_into().unwrap()) as u64;
    let protected = u64::from_le_bytes(head[34..42].try_into().unwrap());
    let sector_size = u64::from_le_bytes(head[42..50].try_into().unwrap());
    let nd = u16::from_le_bytes(head[58..60].try_into().unwrap()) as u64;
    protected == rr_start
        && (1..=200).contains(&nd)
        && header_size == 72 + 8 * nd
        && sector_size > 0
}

/// Percent that reproduces this layout's parity count, plus
/// whether the parsed header percent was kept. A parsed percent
/// that already matches the geometry is kept (the flip was
/// elsewhere in the header); a fake or flipped percent that
/// does not match is replaced by the minimum percent that
/// reproduces np, never an invented centre value: the original
/// percent is ambiguous when several percents give the same np
/// (e.g. small archives), and the minimum is the honest lower
/// bound, flagged derived by the caller. When nd is 100 or 200
/// the match is unique, so a flipped percent byte is recovered
/// exactly.
fn percent_for_layout(layout: &RrLayout, parsed: u32) -> (u32, bool) {
    let matches = |p: u32| ((layout.nd as u64 * p as u64) / 100).max(1) as usize == layout.np;
    if (1..=1000).contains(&parsed) && matches(parsed) {
        return (parsed, true);
    }
    match (1..=1000).find(|&p| matches(p)) {
        Some(minimum) => (minimum, false),
        None => (
            (((layout.np as u64 * 100) / layout.nd.max(1) as u64).max(1) as u32).min(1000),
            false,
        ),
    }
}

/// End-header body shape: flags vint (0x0001 more volumes,
/// 0x0002 volume number present), the number when promised,
/// and nothing else.
fn valid_end_body(body: &[u8]) -> bool {
    let mut p = 0usize;
    let Some(flags) = vint(body, &mut p) else { return false };
    if flags & !0x0003 != 0 {
        return false;
    }
    if flags & 0x0002 != 0 && vint(body, &mut p).is_none() {
        return false;
    }
    p == body.len()
}

fn random_archive_id() -> u64 {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_ok() {
        u64::from_le_bytes(bytes)
    } else {
        0
    }
}

/// Append a regenerated RR block to `tmp`, whose first
/// `protected_len` bytes are the (repaired) protected region.
/// Only the RR block is regenerated, in place at its original
/// offset, with the original percent and archive id: the main
/// header, quick-open block and file blocks in the protected
/// region stay byte-verbatim, so their locator offsets remain
/// true and a RustRAR-created archive comes back byte-identical.
/// (Regenerating via a whole-archive rebuild instead rewrote the
/// main header/QO, randomized the archive id, and could not even
/// scan an output whose copied RR header was the damaged part.)
/// The original suffix at `suffix_start` (end header plus any
/// trailing bytes) is copied verbatim when it still starts with
/// a valid end header; otherwise a fresh end header is written.
fn append_regenerated_rr(
    tmp: &Path,
    src_path: &Path,
    protected_len: u64,
    layout: &RrLayout,
    percent: u32,
    archive_id: u64,
    suffix_start: u64,
    drop_trailer: bool,
) -> io::Result<()> {
    let src_len = fs::metadata(src_path)?.len();
    // Suffix handling: a valid end header (plus any trailing
    // bytes) copies verbatim. An end header whose CRC or type
    // byte is the flipped part still carries its body (the
    // next-volume flag / volume number a volume part needs to
    // stay part of its set), so a parseable body is rewritten
    // under a fresh CRC with the trailing bytes after it kept.
    // Anything else gets a plain end header.
    enum Suffix {
        Verbatim,
        FreshEnd(Vec<u8>, u64),
        PlainEnd,
    }
    let suffix = if suffix_start < src_len {
        let mut src = File::open(src_path)?;
        match read_block_at(&mut src, suffix_start, src_len) {
            Some(b)
                if b.htype == 5
                    && valid_end_body(&b.body)
                    && header_crc_ok(&mut src, &b) =>
            {
                Suffix::Verbatim
            }
            Some(b)
                if valid_end_body(&b.body)
                    && b.extra.is_empty()
                    && b.data_end == b.header_end
                    && b.header_end - suffix_start <= 64 =>
            {
                Suffix::FreshEnd(b.body.clone(), b.data_end)
            }
            _ => Suffix::PlainEnd,
        }
    } else {
        Suffix::PlainEnd
    };
    let mut out = fs::OpenOptions::new().write(true).open(tmp)?;
    out.set_len(protected_len)?;
    out.seek(SeekFrom::Start(protected_len))?;
    let mut out = io::BufWriter::new(out);
    out.write_all(&rr_header(percent, layout.data_len()))?;
    out.flush()?;
    // Parity over the protected bytes just verified in `tmp`.
    let mut written = File::open(tmp)?;
    write_rr_data(&mut written, layout, archive_id, &mut out)?;
    // Changed bytes invalidate a trailer after the end
    // header; a fresh end header changes bytes too.
    let copy_end = if drop_trailer || matches!(suffix, Suffix::FreshEnd(..)) {
        File::open(src_path)
            .ok()
            .and_then(|mut f| {
                trailer_stack_inner_len(&mut f, suffix_start, src_len)
            })
            .unwrap_or(src_len)
    } else {
        src_len
    };
    match suffix {
        Suffix::Verbatim => {
            let mut src = File::open(src_path)?;
            src.seek(SeekFrom::Start(suffix_start))?;
            crate::copy_cancel(
                &mut Read::by_ref(&mut src)
                    .take(copy_end.saturating_sub(suffix_start)),
                &mut out,
            )?;
        }
        Suffix::FreshEnd(end_body, trailing_start) => {
            out.write_all(&crate::rar5_block(5, 0, None, None, &end_body))?;
            if trailing_start < copy_end {
                let mut src = File::open(src_path)?;
                src.seek(SeekFrom::Start(trailing_start))?;
                crate::copy_cancel(
                    &mut Read::by_ref(&mut src).take(copy_end - trailing_start),
                    &mut out,
                )?;
            }
        }
        Suffix::PlainEnd => {
            // A volume part whose end header is beyond parsing
            // has an unknown next-volume flag; a plain end
            // header would silently truncate the set here.
            let volume = File::open(src_path)
                .ok()
                .and_then(|mut f| read_block_at(&mut f, 8, src_len))
                .is_some_and(|main| {
                    let mut bp = 0usize;
                    main.htype == 1
                        && vint(&main.body, &mut bp)
                            .is_some_and(|flags| flags & 0x0001 != 0)
                });
            if volume {
                return Err(bad(
                    "volume part end header is corrupt; repair cannot tell whether the set continues",
                ));
            }
            let mut end_body = Vec::new();
            crate::write_vint(&mut end_body, 0);
            out.write_all(&crate::rar5_block(5, 0, None, None, &end_body))?;
        }
    }
    out.flush()
}

/// Try to repair `path` from its native RR block, writing the
/// repaired archive to `out_path` (which must not be `path`).
/// Returns Ok(None) when there is no usable native RR (caller
/// falls back to salvage); Err when RR exists but damage exceeds
/// parity or the record is inconsistent.
pub fn repair_rr(path: &Path, out_path: &Path) -> io::Result<Option<RepairOutcome>> {
    // The scan itself may fail on the damage we are meant to fix
    // (bad header CRC, truncated data). Locate RR through the
    // locator when possible, else by scanning for the RR header
    // name pattern is unreliable; a failed scan with no locator
    // means salvage is the honest fallback.
    let location = match locate_rr(path) {
        Some(v) => v,
        None => return Ok(None),
    };
    let rr_block = location.block;
    let parsed_percent = location.percent;
    let header_trusted = location.header_trusted;
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if rr_block.header_end > file_len || rr_block.data_end <= rr_block.header_end {
        return Ok(None);
    }
    let records_start = rr_block.header_end;
    // A damaged RR header's claimed data size cannot bound the
    // record scan; the layout learned from surviving records
    // gives the true record area end instead.
    let bound = if header_trusted {
        rr_block.data_end.min(file_len)
    } else {
        file_len
    };
    // Parse records. Records whose own CRC-64 fails are dropped:
    // a partially damaged recovery record stays usable. A record
    // whose mark or size fields are the damaged part must not
    // hide the records after it, so implausible records resync
    // to the next record mark instead of ending the scan.
    let mut records: Vec<RrRecord> = Vec::new();
    let mut dropped_records = 0usize;
    let mut layout: Option<RrLayout> = None;
    let mut pos = records_start;
    while pos + 72 <= bound {
        if layout.is_some_and(|l| pos >= records_start + l.data_len()) {
            break;
        }
        let mut head = [0u8; 72];
        if read_exact_at(&mut f, pos, &mut head).is_err() {
            break;
        }
        if &head[0..4] != b"{RB}" {
            dropped_records += 1;
            match find_record_mark(&mut f, pos + 1, bound) {
                Some(next) => {
                    pos = next;
                    continue;
                }
                None => break,
            }
        }
        let record_size = u32::from_le_bytes(head[12..16].try_into().unwrap()) as u64;
        let header_size = u32::from_le_bytes(head[16..20].try_into().unwrap()) as u64;
        let nd = u16::from_le_bytes(head[58..60].try_into().unwrap()) as usize;
        let np = u16::from_le_bytes(head[60..62].try_into().unwrap()) as usize;
        let index = u16::from_le_bytes(head[62..64].try_into().unwrap()) as usize;
        let protected = u64::from_le_bytes(head[34..42].try_into().unwrap());
        let sector_size = u64::from_le_bytes(head[42..50].try_into().unwrap());
        let offset = u64::from_le_bytes(head[22..30].try_into().unwrap());
        let piece_len = record_size.wrapping_sub(header_size);
        if record_size < header_size
            || header_size < 72
            || pos + record_size > bound
            || nd == 0
            || nd > 200
            || np == 0
            || index >= np
            || header_size != 72 + 8 * nd as u64
            || sector_size == 0
            || offset >= sector_size
            || piece_len != (sector_size - offset).min(65536)
        {
            dropped_records += 1;
            match find_record_mark(&mut f, pos + 4, bound) {
                Some(next) => {
                    pos = next;
                    continue;
                }
                None => break,
            }
        }
        // Verify record CRC-64 over header tail + parity piece,
        // streamed.
        let stored_crc = u64::from_le_bytes(head[4..12].try_into().unwrap());
        let mut state = crc64_update(!0, &head[12..]);
        let mut rest = record_size - 72;
        let mut rpos = pos + 72;
        let mut buf = vec![0u8; 256 * 1024];
        let mut crc_ok = true;
        while rest > 0 {
            let want = (rest.min(buf.len() as u64)) as usize;
            if read_exact_at(&mut f, rpos, &mut buf[..want]).is_err() {
                crc_ok = false;
                break;
            }
            state = crc64_update(state, &buf[..want]);
            rpos += want as u64;
            rest -= want as u64;
        }
        if crc_ok && (state ^ !0) == stored_crc {
            let mut crc_bytes = vec![0u8; 8 * nd];
            read_exact_at(&mut f, pos + 64, &mut crc_bytes)?;
            let sector_crcs = crc_bytes
                .chunks_exact(8)
                .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                .collect();
            if protected == 0
                || (nd as u64 - 1) * sector_size >= protected
                || protected > nd as u64 * sector_size
            {
                return Err(bad(
                    "recovery record is inconsistent (sector geometry does not cover the protected length); cannot repair from it",
                ));
            }
            let mut id_bytes = [0u8; 8];
            read_exact_at(&mut f, pos + header_size - 8, &mut id_bytes)?;
            let this = RrLayout {
                protected,
                nd,
                sector_size,
                np,
                percent: parsed_percent,
            };
            match layout {
                None => layout = Some(this),
                Some(l) => {
                    if l.protected != protected
                        || l.nd != nd
                        || l.sector_size != sector_size
                        || l.np != np
                    {
                        return Err(bad(
                            "recovery record is inconsistent (mixed sector geometry); cannot repair from it",
                        ));
                    }
                }
            }
            let archive_id = u64::from_le_bytes(id_bytes);
            // Records must agree on archive identity and the
            // sector CRC table; a disagreeing record is dropped,
            // never trusted as sector truth.
            if records.iter().any(|r: &RrRecord| {
                r.archive_id != archive_id || r.sector_crcs != sector_crcs
            }) {
                dropped_records += 1;
            } else {
                records.push(RrRecord {
                    parity_index: index,
                    offset,
                    piece_len: (record_size - header_size) as usize,
                    sector_crcs,
                    parity_pos: pos + header_size,
                    archive_id,
                });
            }
        } else {
            dropped_records += 1;
        }
        pos += record_size;
    }
    if let Some(l) = layout {
        // Records the scan never reached (truncated tail, resync
        // past a damaged size field) are dropped too, even when
        // no individual record was seen failing.
        let expected = l.np * l.pieces_per_sector() as usize;
        let mut seen = std::collections::HashSet::new();
        for r in &records {
            seen.insert((r.parity_index, r.offset));
        }
        if seen.len() < expected {
            dropped_records = dropped_records.max(expected - seen.len());
        }
    }
    if !header_trusted {
        // The flip was in the RR header itself: the block must be
        // regenerated and the repair never reported "intact",
        // even when every parity record survived.
        dropped_records = dropped_records.max(1);
    }
    let Some(layout) = layout else {
        // Every parity record is damaged (e.g. the flip landed in
        // the recovery record of a small archive with one record).
        // If the protected bytes themselves still test clean, the
        // honest repair is a copy with a regenerated RR block,
        // not salvage-to-ZIP and not "intact clean copy" carrying
        // the damaged record. If they do not test clean, salvage.
        // This needs a trusted percent to derive the layout; with
        // the header damaged too there is nothing left to derive
        // it from, so salvage is the honest fallback.
        if !header_trusted
            || !(1..=1000).contains(&parsed_percent)
            || rr_block.start == 0
            || rr_block.start > file_len
        {
            return Ok(None);
        }
        let percent = parsed_percent;
        let layout = RrLayout::new(rr_block.start, percent)?;
        // The archive id still sits in the damaged first record's
        // header tail unless the flip landed in it; preserving it
        // keeps the regenerated block byte-identical.
        let archive_id = {
            let at = records_start + layout.header_size() - 8;
            let mut id_bytes = [0u8; 8];
            if at + 8 <= file_len && read_exact_at(&mut f, at, &mut id_bytes).is_ok() {
                u64::from_le_bytes(id_bytes)
            } else {
                random_archive_id()
            }
        };
        let (tmp, tmp_file) = sibling_temp_file(out_path)?;
        let tmp_id = stable_file_identity(&tmp);
        let write = (|| -> io::Result<()> {
            let mut out = io::BufWriter::new(tmp_file);
            let mut src = File::open(path)?;
            crate::copy_cancel(
                &mut Read::by_ref(&mut src).take(rr_block.start),
                &mut out,
            )?;
            let mut end_body = Vec::new();
            crate::write_vint(&mut end_body, 0);
            out.write_all(&crate::rar5_block(5, 0, None, None, &end_body))?;
            out.flush()
        })();
        if let Err(e) = write {
            let _ = remove_staged_file_id(&tmp, tmp_id);
            return Err(e);
        }
        if crate::test(&tmp).is_err() {
            let _ = remove_staged_file_id(&tmp, tmp_id);
            return Ok(None);
        }
        // Regenerate only the RR block over the verified
        // protected bytes (the placeholder end header written
        // for the test is truncated away first).
        let append = append_regenerated_rr(
            &tmp,
            path,
            rr_block.start,
            &layout,
            percent,
            archive_id,
            records_start + layout.data_len(),
            false,
        );
        if let Err(e) = append {
            let _ = remove_staged_file_id(&tmp, tmp_id);
            return Err(e);
        }
        rename_preserving_mode(&tmp, out_path)?;
        return Ok(Some(RepairOutcome {
            repaired_ranges: 1,
            damaged_sectors: 0,
            unverified_ranges: 0,
            dropped_records: dropped_records.max(1),
            percent,
            // Read from the trusted RR header; no surviving
            // record geometry exists to derive it from.
            percent_derived: false,
            protected_sectors: layout.nd,
            parity_sectors: layout.np,
        }));
    };
    if layout.protected != rr_block.start {
        // Protected region must end where the RR header starts;
        // anything else means the record belongs to other bytes
        // (e.g. archive was edited after protecting).
        return Err(bad(
            "recovery record does not match this archive (protected length differs); it was probably edited after protecting",
        ));
    }
    // Percent for the regenerated block: validated against the
    // surviving record geometry even when the header CRC is
    // intact, since a fake percent can carry a valid CRC while
    // disagreeing with the parity count actually present. A
    // percent that does not reproduce np is replaced by the
    // minimum that does, and the repair is never "intact".
    // The archive id comes from a surviving record. Both are
    // preserved so regeneration reproduces the original block
    // byte-exactly instead of minting a fresh one.
    let (percent, percent_kept) = percent_for_layout(&layout, parsed_percent);
    let percent_derived = !header_trusted || !percent_kept;
    if !percent_kept {
        dropped_records = dropped_records.max(1);
    }
    let archive_id = records
        .first()
        .map(|r| r.archive_id)
        .unwrap_or_else(random_archive_id);
    let suffix_start = records_start + layout.data_len();
    // The end header after the RR data is part of what repair
    // vouches for: a flipped end-header CRC/body (which also
    // fails the full scan, landing here through the locator)
    // must not be copied verbatim under an "intact" verdict.
    // It is regenerated instead, preserving a parseable end
    // body. A missing end header is likewise regenerated.
    let suffix_trusted = suffix_start < file_len
        && read_block_at(&mut f, suffix_start, file_len).is_some_and(|b| {
            b.htype == 5 && valid_end_body(&b.body) && header_crc_ok(&mut f, &b)
        });
    if !suffix_trusted {
        dropped_records = dropped_records.max(1);
    }
    if header_trusted && rr_block.data_end != suffix_start {
        // The RR header's claimed data size disagrees with the
        // record geometry: the header is fake or flipped, so
        // the block is regenerated, never copied as intact.
        dropped_records = dropped_records.max(1);
    }
    // Group records by piece offset; repair range by range.
    let mut offsets: Vec<u64> = records.iter().map(|r| r.offset).collect();
    offsets.sort_unstable();
    offsets.dedup();
    // Repaired protected bytes go to a temp file first; only a
    // fully repaired archive replaces the output.
    let (tmp, tmp_file) = sibling_temp_file(out_path)?;
    let tmp_id = stable_file_identity(&tmp);
    let result = (|| -> io::Result<RepairOutcome> {
        let mut out = io::BufWriter::new(tmp_file);
        // Start from a verbatim copy of the protected region
        // (zero-padded if truncated), then patch damaged ranges.
        let mut src = File::open(path)?;
        let mut remaining = layout.protected;
        let mut buf = vec![0u8; 256 * 1024];
        while remaining > 0 {
            let want = (remaining.min(buf.len() as u64)) as usize;
            let avail = file_len.saturating_sub(layout.protected - remaining);
            let read_want = (want as u64).min(avail) as usize;
            buf[..want].fill(0);
            if read_want > 0 {
                src.seek(SeekFrom::Start(layout.protected - remaining))?;
                src.read_exact(&mut buf[..read_want])?;
            }
            out.write_all(&buf[..want])?;
            remaining -= want as u64;
        }
        out.flush()?;
        drop(out);
        let mut repaired_ranges = 0usize;
        let mut damaged_sectors = 0usize;
        let expected_pieces = layout.sector_size.div_ceil(65536) as usize;
        let unverified_ranges = expected_pieces.saturating_sub(offsets.len());
        let mut cache = CoeffCache::default();
        let mut patch = fs::OpenOptions::new().read(true).write(true).open(&tmp)?;
        for &offset in &offsets {
            check_cancel()?;
            // One record per parity index (duplicates carry no
            // extra information and would singularize the matrix).
            let mut seen = std::collections::HashSet::new();
            let range_records: Vec<&RrRecord> = records
                .iter()
                .filter(|r| r.offset == offset && seen.insert(r.parity_index))
                .collect();
            let piece_len = range_records[0].piece_len;
            if range_records.iter().any(|r| r.piece_len != piece_len) {
                return Err(bad("recovery record is inconsistent (piece lengths differ)"));
            }
            // Load data sector slices and find the damaged ones by
            // sector CRC. A sector slice past EOF reads as zeros
            // and will mismatch unless it really was zeros.
            let mut slices: Vec<Vec<u8>> = Vec::with_capacity(layout.nd);
            let mut bad_sectors: Vec<usize> = Vec::new();
            for j in 0..layout.nd {
                let start = j as u64 * layout.sector_size + offset;
                let mut slice = vec![0u8; piece_len];
                read_protected(&mut src, start, layout.protected, &mut slice)?;
                let real = if j + 1 == layout.nd {
                    let last = layout.protected - (layout.nd as u64 - 1) * layout.sector_size;
                    if offset >= last {
                        0
                    } else {
                        (last - offset).min(piece_len as u64) as usize
                    }
                } else {
                    piece_len
                };
                // CRCs from any record of this range agree; use the
                // first record's table.
                if crc64_sector(&slice[..real]) != range_records[0].sector_crcs[j] {
                    bad_sectors.push(j);
                }
                slices.push(slice);
            }
            if bad_sectors.is_empty() {
                continue;
            }
            if bad_sectors.len() > range_records.len() {
                return Err(bad(&format!(
                    "damage exceeds the recovery record: {} damaged sector(s) in one range but only {} parity piece(s) survive",
                    bad_sectors.len(),
                    range_records.len()
                )));
            }
            // Solve for the damaged sectors. Cauchy submatrices are
            // nonsingular, so the first k parity rows suffice.
            let k = bad_sectors.len();
            let chosen = &range_records[..k];
            let mut matrix: Vec<Vec<u16>> = chosen
                .iter()
                .map(|r| {
                    bad_sectors
                        .iter()
                        .map(|&j| coeff(layout.nd, r.parity_index, j))
                        .collect()
                })
                .collect();
            let inverse = gf16_invert(&mut matrix).ok_or_else(|| {
                bad("recovery record parity matrix is singular; cannot repair")
            })?;
            // RHS per chosen parity row: parity piece XOR the good
            // sectors' contribution.
            let mut rhs: Vec<Vec<u8>> = Vec::with_capacity(k);
            for r in chosen {
                let mut piece = vec![0u8; piece_len];
                read_exact_at(&mut src, r.parity_pos, &mut piece)?;
                for j in 0..layout.nd {
                    if bad_sectors.contains(&j) {
                        continue;
                    }
                    let table = cache.table(coeff(layout.nd, r.parity_index, j));
                    xor_mul(&mut piece, &slices[j], &table);
                }
                rhs.push(piece);
            }
            // Rebuilt sector = sum over rows of inverse[row][col]
            // applied per word. Patch only real bytes (the last
            // sector may end inside this range).
            for (row, &j) in bad_sectors.iter().enumerate() {
                let mut rebuilt = vec![0u8; piece_len];
                for col in 0..k {
                    let table = cache.table(inverse[row][col]);
                    xor_mul(&mut rebuilt, &rhs[col], &table);
                }
                // Verify the rebuilt sector against its stored
                // CRC before patching: parity math that does not
                // reproduce the sector is an error, never a
                // silently "repaired" archive.
                let real = if j + 1 == layout.nd {
                    let last = layout.protected - (layout.nd as u64 - 1) * layout.sector_size;
                    if offset >= last {
                        0
                    } else {
                        (last - offset).min(piece_len as u64) as usize
                    }
                } else {
                    piece_len
                };
                if crc64_sector(&rebuilt[..real]) != range_records[0].sector_crcs[j] {
                    return Err(crate::bad_checksum(
                        "recovery record rebuilt a sector that fails its CRC; cannot repair",
                    ));
                }
                let start = j as u64 * layout.sector_size + offset;
                if start < layout.protected {
                    let write_len =
                        (piece_len as u64).min(layout.protected - start) as usize;
                    patch.seek(SeekFrom::Start(start))?;
                    patch.write_all(&rebuilt[..write_len])?;
                }
            }
            repaired_ranges += 1;
            damaged_sectors += k;
        }
        patch.flush()?;
        drop(patch);
        if dropped_records == 0
            && header_trusted
            && suffix_trusted
            && rr_block.data_end == suffix_start
        {
            // RR block intact: copy it and everything after it
            // (end header, trailing bytes) verbatim, so the
            // repaired archive keeps its exact recovery record.
            let mut out = fs::OpenOptions::new().append(true).open(&tmp)?;
            let mut src = File::open(path)?;
            // Repaired protected bytes invalidate a trailer
            // after the end header; do not carry it stale.
            let copy_end = if damaged_sectors > 0 || unverified_ranges > 0 {
                trailer_stack_inner_len(&mut src, suffix_start, file_len)
                    .unwrap_or(file_len)
            } else {
                file_len
            };
            src.seek(SeekFrom::Start(rr_block.start))?;
            crate::copy_cancel(
                &mut Read::by_ref(&mut src).take(copy_end - rr_block.start),
                &mut out,
            )?;
            out.flush()?;
        } else {
            // Damage was in the RR block itself: regenerate only
            // that block over the repaired protected bytes. The
            // damaged block is never copied into the output, so
            // there is no later rebuild that has to scan past it
            // (the old copy-then-rebuild flow failed exactly
            // there when the RR header was the damaged part, and
            // randomized the archive id when it did succeed).
            append_regenerated_rr(
                &tmp,
                path,
                layout.protected,
                &layout,
                percent,
                archive_id,
                suffix_start,
                damaged_sectors > 0
                    || dropped_records > 0
                    || unverified_ranges > 0,
            )?;
        }
        Ok(RepairOutcome {
            repaired_ranges,
            damaged_sectors,
            unverified_ranges,
            dropped_records,
            percent,
            percent_derived,
            protected_sectors: layout.nd,
            parity_sectors: layout.np,
        })
    })();
    match result {
        Ok(outcome) => {
            if outcome.unverified_ranges == 0 {
                if let Err(e) = crate::test(&tmp) {
                    let _ = remove_staged_file_id(&tmp, tmp_id);
                    return Err(bad(&format!(
                        "repaired archive still fails its test: {e}"
                    )));
                }
            } else if fs::symlink_metadata(out_path).is_ok() {
                // Unverified repair must not destroy a
                // pre-existing output.
                let _ = remove_staged_file_id(&tmp, tmp_id);
                return Err(bad(
                    "repair incomplete: some recovery-record ranges could not be verified; existing output left untouched",
                ));
            }
            rename_preserving_mode(&tmp, out_path)?;
            Ok(Some(outcome))
        }
        Err(e) => {
            let _ = remove_staged_file_id(&tmp, tmp_id);
            Err(e)
        }
    }
}

fn xor_mul(dst: &mut [u8], src: &[u8], table: &CoeffTable) {
    for w in 0..dst.len() / 2 {
        let word = u16::from_le_bytes([src[w * 2], src[w * 2 + 1]]);
        if word != 0 {
            let v = table.mul_word(word);
            dst[w * 2] ^= (v & 0xff) as u8;
            dst[w * 2 + 1] ^= (v >> 8) as u8;
        }
    }
}

/// Gauss-Jordan inverse over GF(2^16); None when singular.
fn gf16_invert(matrix: &mut [Vec<u16>]) -> Option<Vec<Vec<u16>>> {
    let n = matrix.len();
    let mut inv: Vec<Vec<u16>> = (0..n)
        .map(|i| (0..n).map(|j| if i == j { 1 } else { 0 }).collect())
        .collect();
    for col in 0..n {
        let pivot = (col..n).find(|&r| matrix[r][col] != 0)?;
        matrix.swap(col, pivot);
        inv.swap(col, pivot);
        let d = gf16_inv(matrix[col][col]);
        for j in 0..n {
            matrix[col][j] = gf16_mul(matrix[col][j], d);
            inv[col][j] = gf16_mul(inv[col][j], d);
        }
        for row in 0..n {
            if row != col && matrix[row][col] != 0 {
                let factor = matrix[row][col];
                for j in 0..n {
                    matrix[row][j] ^= gf16_mul(factor, matrix[col][j]);
                    inv[row][j] ^= gf16_mul(factor, inv[col][j]);
                }
            }
        }
    }
    Some(inv)
}

/// A parity record that passed full validation, with the RR
/// block geometry it implies.
struct RrCandidate {
    protected: u64,
    records_start: u64,
    /// The record area ends exactly where an end header (or
    /// EOF) stands: the block sits in the service-block
    /// position, not embedded inside file data.
    anchored: bool,
    /// The record area runs past EOF (truncated RR tail) and
    /// every record position from this record to EOF is
    /// record-shaped.
    truncated_sequence: bool,
}

/// Full validation of one parity record at `at`: exact
/// spec geometry derived from the protected length (nd, sector
/// size, header size, piece shape, totals), a parity count
/// some percent 1-1000 actually produces, the RR header gap
/// before the implied record area, and the record's own
/// CRC-64 over header tail + parity piece. A `{RB}` mark with
/// plausible-looking fields embedded in file data fails this;
/// only a genuine record passes.
fn validate_rr_record(f: &mut File, at: u64, file_len: u64) -> Option<RrCandidate> {
    if at + 72 > file_len {
        return None;
    }
    let mut head = [0u8; 72];
    read_exact_at(f, at, &mut head).ok()?;
    if &head[0..4] != b"{RB}" || head[20] != 1 || head[21] != 1 {
        return None;
    }
    let record_size = u32::from_le_bytes(head[12..16].try_into().unwrap()) as u64;
    let header_size = u32::from_le_bytes(head[16..20].try_into().unwrap()) as u64;
    let offset = u64::from_le_bytes(head[22..30].try_into().unwrap());
    let last_in_piece = u32::from_le_bytes(head[30..34].try_into().unwrap()) as u64;
    let protected = u64::from_le_bytes(head[34..42].try_into().unwrap());
    let sector_size = u64::from_le_bytes(head[42..50].try_into().unwrap());
    let sector_total = u64::from_le_bytes(head[50..58].try_into().unwrap());
    let nd = u16::from_le_bytes(head[58..60].try_into().unwrap()) as usize;
    let np = u16::from_le_bytes(head[60..62].try_into().unwrap()) as usize;
    let index = u16::from_le_bytes(head[62..64].try_into().unwrap()) as usize;
    if protected < 8 || protected >= at || nd == 0 || np == 0 || index >= np {
        return None;
    }
    // Geometry is a pure function of the protected length.
    let want_nd = (protected.div_ceil(1024) as usize).clamp(1, 200);
    let mut want_sector = protected.div_ceil(want_nd as u64);
    if want_sector % 2 != 0 {
        want_sector += 1;
    }
    if nd != want_nd || sector_size != want_sector {
        return None;
    }
    if !(1..=1000).any(|p| ((nd as u64 * p) / 100).max(1) as usize == np) {
        return None;
    }
    let pieces = sector_size.div_ceil(65536);
    let piece_index = offset / 65536;
    let piece_len = (sector_size - offset.min(sector_size)).min(65536);
    let last_len = protected - (nd as u64 - 1) * sector_size;
    let want_last = if offset >= last_len {
        0
    } else {
        (last_len - offset).min(65536)
    };
    if header_size != 72 + 8 * nd as u64
        || offset % 65536 != 0
        || offset >= sector_size
        || record_size != header_size + piece_len
        || sector_total != sector_size + header_size * pieces
        || last_in_piece != want_last
        || at + record_size > file_len
    {
        return None;
    }
    // Record CRC-64 over the header tail + parity piece,
    // streamed.
    let stored_crc = u64::from_le_bytes(head[4..12].try_into().unwrap());
    let mut state = crc64_update(!0, &head[12..]);
    let mut rest = record_size - 72;
    let mut rpos = at + 72;
    let mut buf = vec![0u8; 256 * 1024];
    while rest > 0 {
        let want = (rest.min(buf.len() as u64)) as usize;
        read_exact_at(f, rpos, &mut buf[..want]).ok()?;
        state = crc64_update(state, &buf[..want]);
        rpos += want as u64;
        rest -= want as u64;
    }
    if (state ^ !0) != stored_crc {
        return None;
    }
    // Implied record-area start: whole parity sectors before
    // this index, full pieces before this piece.
    let sector_span = sector_size.checked_add(header_size.checked_mul(pieces)?)?;
    let preceding = (index as u64)
        .checked_mul(sector_span)?
        .checked_add(piece_index.checked_mul(header_size + 65536)?)?;
    let records_start = at.checked_sub(preceding)?;
    let gap = records_start.checked_sub(protected)?;
    if !(16..=256).contains(&gap) {
        return None;
    }
    let data_end = records_start.checked_add((np as u64).checked_mul(sector_span)?)?;
    // The anchor must be a genuine end header: correct type,
    // valid body, valid header CRC, and nothing after it but
    // EOF or a trailer stack. An end-shaped block with a bad
    // CRC embedded in file data (followed by more data) is a
    // fake anchor and must not make an embedded record look
    // like the recovery record.
    let anchored = data_end <= file_len
        && (data_end == file_len
            || read_block_at(f, data_end, file_len).is_some_and(|b| {
                b.htype == 5
                    && valid_end_body(&b.body)
                    && b.extra.is_empty()
                    && b.data_end == b.header_end
                    && b.header_end - data_end <= 64
                    && header_crc_ok(f, &b)
                    && (b.data_end == file_len
                        || trailer_stack_ends_at(f, b.data_end, file_len))
            }));
    // Truncated tail: the record area runs past EOF, but every
    // record position from here to EOF must be record-shaped
    // (mark + geometry fields for its sequence slot). An
    // embedded fake claiming a huge parity count is followed
    // by file data, not records, and fails this.
    let truncated_sequence = if data_end > file_len {
        let mut pos = at;
        let mut seq = index as u64 * pieces + piece_index;
        let mut shaped = true;
        let mut steps = 0usize;
        while pos + 72 <= file_len {
            steps += 1;
            if steps > 200_000 {
                shaped = false;
                break;
            }
            let mut h = [0u8; 72];
            if read_exact_at(f, pos, &mut h).is_err()
                || &h[0..4] != b"{RB}"
                || u64::from_le_bytes(h[34..42].try_into().unwrap()) != protected
                || u64::from_le_bytes(h[42..50].try_into().unwrap()) != sector_size
                || u16::from_le_bytes(h[58..60].try_into().unwrap()) as usize != nd
                || u16::from_le_bytes(h[60..62].try_into().unwrap()) as usize != np
                || u16::from_le_bytes(h[62..64].try_into().unwrap()) as u64
                    != seq / pieces
                || u64::from_le_bytes(h[22..30].try_into().unwrap())
                    != (seq % pieces) * 65536
            {
                shaped = false;
                break;
            }
            let this_offset = (seq % pieces) * 65536;
            pos += header_size + (sector_size - this_offset).min(65536);
            seq += 1;
        }
        shaped && seq > index as u64 * pieces + piece_index
    } else {
        false
    };
    Some(RrCandidate { protected, records_start, anchored, truncated_sequence })
}

/// Fallback when the main-header locator itself is damaged
/// (dead locator): scan for parity records and fully validate
/// each candidate. Each record names the protected length,
/// which is exactly the RR block start, so the block is
/// recovered from the records instead of the locator. The
/// last anchored candidate before the end header wins: a fake
/// record embedded earlier in file data must not shadow the
/// real recovery record standing in service-block position,
/// and with no anchored (or truncated-sequence) candidate
/// there is no native RR at all.
/// True when walking block headers from the main header lands
/// exactly on `target`: the block stands in service position
/// in this archive, not embedded in file data or trailing
/// bytes. Header CRCs are not required (the locator damage
/// that brought us here may have flipped one), only sizes
/// that advance through the file.
fn walk_reaches(f: &mut File, file_len: u64, target: u64) -> bool {
    let mut pos = 8u64;
    for _ in 0..1_000_000 {
        if pos == target {
            return true;
        }
        if pos > target || pos >= file_len {
            return false;
        }
        let Some(block) = read_block_at(f, pos, file_len) else {
            return false;
        };
        if block.htype == 5 || block.data_end <= pos || block.data_end > file_len {
            return false;
        }
        pos = block.data_end;
    }
    false
}

fn locate_rr_by_records(f: &mut File, file_len: u64) -> Option<RrLocation> {
    let mut candidates: Vec<RrCandidate> = Vec::new();
    let mut pos = 8u64;
    let mut carry: Vec<u8> = Vec::new();
    let mut carry_start = pos;
    while pos < file_len {
        let want = ((file_len - pos).min(256 * 1024)) as usize;
        let mut buf = vec![0u8; want];
        read_exact_at(f, pos, &mut buf).ok()?;
        let mut window = carry;
        window.extend_from_slice(&buf);
        let mut i = 0usize;
        while i + 4 <= window.len() {
            let Some(rel) = window[i..].iter().position(|&b| b == b'{') else {
                break;
            };
            i += rel;
            if i + 4 > window.len() {
                break;
            }
            if &window[i..i + 4] == b"{RB}" {
                let at = carry_start + i as u64;
                if let Some(candidate) = validate_rr_record(f, at, file_len) {
                    if candidate.anchored || candidate.truncated_sequence {
                        // One entry per record area: later records
                        // of the same area validate identically.
                        if !candidates
                            .iter()
                            .any(|c| c.records_start == candidate.records_start)
                        {
                            candidates.push(candidate);
                        }
                    }
                }
            }
            i += 1;
        }
        let keep = window.len().min(3);
        carry = window[window.len() - keep..].to_vec();
        carry_start = pos + want as u64 - keep as u64;
        pos += want as u64;
    }
    // Prefer a candidate the block walk actually reaches (the
    // real service position) over a merely anchored one, and
    // anchored over truncated; within a class the last record
    // area wins.
    let rank = |c: &RrCandidate, reachable: bool| {
        (reachable, c.anchored, c.records_start)
    };
    let mut best: Option<(bool, RrCandidate)> = None;
    for candidate in candidates {
        let reachable = walk_reaches(f, file_len, candidate.protected);
        let replace = best.as_ref().is_none_or(|(best_reachable, best_candidate)| {
            rank(&candidate, reachable) >= rank(best_candidate, *best_reachable)
        });
        if replace {
            best = Some((reachable, candidate));
        }
    }
    let candidate = best.map(|(_, candidate)| candidate)?;
    Some(RrLocation {
        block: Block {
            start: candidate.protected,
            header_end: candidate.records_start,
            data_end: file_len,
            htype: 3,
            hflags: 0,
            name: Some("RR".to_string()),
            extra: Vec::new(),
            body: Vec::new(),
        },
        percent: 0,
        header_trusted: false,
    })
}

/// Locate the RR block: full scan first; when the scan fails on
/// damage, fall back to the main-header locator offset. The RR
/// header at that offset may itself be the damaged part (bad
/// CRC, flipped name/type/sizes/percent), so a header that does
/// not parse cleanly is not fatal: the parity records right
/// after it are found by their mark and the header is treated
/// as untrusted, to be regenerated rather than copied. A dead
/// locator falls back to the fully validated record scan.
fn locate_rr(path: &Path) -> Option<RrLocation> {
    if let Ok(s) = scan(path) {
        if s.info.qo_hybrid || s.info.rr_hybrid || s.info.cmt_count > 1 {
            // Repair copies the protected region verbatim, so
            // it cannot canonicalize a duplicate QO/locator,
            // duplicate/misdesignated RR, or duplicate CMT
            // hybrid sitting inside it, and must not vouch
            // for the result as intact. No native repair;
            // the caller falls back to salvage.
            return None;
        }
        // Prefer the locator-designated RR block: an extra/fake
        // RR service block must not shadow the real one, and the
        // percent comes from the chosen block itself.
        let locator_start = if s.info.rr_offset > 0 {
            Some(8 + s.info.rr_offset)
        } else {
            None
        };
        let end_block = s.end.clone();
        let blocks: Vec<Block> = s
            .blocks
            .into_iter()
            .filter(|b| b.htype == 3 && b.name.as_deref() == Some("RR"))
            .collect();
        // Without a locator, the real RR block is the last one
        // (it sits right before the end header); an earlier
        // lookalike must not shadow it.
        let chosen = locator_start
            .and_then(|start| blocks.iter().position(|b| b.start == start))
            .unwrap_or_else(|| blocks.len().saturating_sub(1));
        let Some(block) = blocks.into_iter().nth(chosen) else {
            return None;
        };
        let percent = rr_percent_of(&block.extra).unwrap_or(0);
        if !(1..=1000).contains(&percent) {
            // A scan-clean RR header with an impossible percent
            // is fake unless genuine records stand behind it;
            // without them this is not a native recovery
            // record, whatever the service block claims.
            let genuine = File::open(path).is_ok_and(|mut f| {
                let file_len = f.metadata().map_or(0, |m| m.len());
                validate_rr_record(&mut f, block.header_end, file_len).is_some_and(|c| {
                    c.protected == block.start
                        && c.records_start == block.header_end
                        && (c.anchored || c.truncated_sequence)
                })
            });
            if !genuine {
                let mut f = File::open(path).ok()?;
                let file_len = f.metadata().ok()?.len();
                return locate_rr_by_records(&mut f, file_len);
            }
        }
        // A flipped RR or end header CRC must not be
        // reported intact and copied verbatim: untrusted
        // headers are regenerated by the repair path.
        let header_trusted = (1..=1000).contains(&percent)
            && File::open(path).is_ok_and(|mut f| {
                header_crc_ok(&mut f, &block)
                    && end_block
                        .as_ref()
                        .is_none_or(|end| header_crc_ok(&mut f, end))
            });
        return Some(RrLocation { block, percent, header_trusted });
    }
    // Damaged archive: read signature + main header manually.
    let mut f = File::open(path).ok()?;
    let file_len = f.metadata().ok()?.len();
    let mut sig = [0u8; 8];
    f.read_exact(&mut sig).ok()?;
    if &sig != b"Rar!\x1a\x07\x01\x00" {
        return None;
    }
    let Some(main) = read_block_at(&mut f, 8, file_len) else {
        return locate_rr_by_records(&mut f, file_len);
    };
    if main.htype != 1 {
        return locate_rr_by_records(&mut f, file_len);
    }
    let mut rr_offset = 0u64;
    let mut locator_count = 0usize;
    for (rec_type, rec_body) in extra_records(&main.extra) {
        if rec_type == 1 {
            locator_count += 1;
            if locator_count > 1 {
                // Duplicate locator hybrid inside the
                // protected region: repair cannot canonicalize
                // it verbatim, so no native repair.
                return None;
            }
            let mut rp = 0usize;
            if let Some(flags) = vint(rec_body, &mut rp) {
                if flags & 0x0001 != 0 {
                    vint(rec_body, &mut rp);
                }
                if flags & 0x0002 != 0 {
                    rr_offset = vint(rec_body, &mut rp).unwrap_or(0);
                }
            }
        }
    }
    if rr_offset == 0 {
        return locate_rr_by_records(&mut f, file_len);
    }
    let rr_start = 8 + rr_offset;
    if rr_start >= file_len {
        return locate_rr_by_records(&mut f, file_len);
    }
    let parsed = read_block_at(&mut f, rr_start, file_len);
    let (percent, header_trusted, parsed_header_end, parsed_data_end) = match &parsed {
        Some(b) => {
            let percent = rr_percent_of(&b.extra).unwrap_or(0);
            let trusted = b.htype == 3
                && b.name.as_deref() == Some("RR")
                && (1..=1000).contains(&percent)
                && header_crc_ok(&mut f, b);
            (percent, trusted, b.header_end, b.data_end)
        }
        None => (0, false, rr_start, file_len),
    };
    // Records start right after the RR header. Prefer the parsed
    // header end when a record mark actually sits there (flips
    // in the CRC/name/percent/data-size leave it correct); when
    // the size fields themselves are damaged, search for the
    // first record mark near the locator offset instead. An RR
    // header is a few dozen bytes, so the search stays local.
    let records_start = if header_trusted || record_plausible(&mut f, parsed_header_end, rr_start)
    {
        // Trusted header: records start at its end even when the
        // first record's mark is the damaged part. Untrusted
        // header with a plausible record at the parsed end: the
        // size fields survived, only e.g. CRC/name/percent did
        // not.
        parsed_header_end
    } else {
        let bound = (rr_start + 256).min(file_len);
        let mut search_from = rr_start;
        loop {
            match find_record_mark(&mut f, search_from, bound) {
                Some(at) => {
                    if record_plausible(&mut f, at, rr_start) {
                        break at;
                    }
                    search_from = at + 1;
                }
                // Locator points nowhere usable (dead locator):
                // recover the block from the records themselves.
                None => return locate_rr_by_records(&mut f, file_len),
            }
        }
    };
    if !header_trusted {
        // The locator may be dead and pointing into file data
        // at a fake record mark, or the first record may be
        // damaged while later ones survive. Either way the
        // record at the claimed start must fully validate in
        // service-block position; otherwise recover the block
        // from the records themselves.
        let valid_here = validate_rr_record(&mut f, records_start, file_len).is_some_and(
            |c| {
                c.protected == rr_start
                    && c.records_start == records_start
                    && (c.anchored || c.truncated_sequence)
            },
        );
        if !valid_here {
            return locate_rr_by_records(&mut f, file_len);
        }
    }
    Some(RrLocation {
        block: Block {
            start: rr_start,
            header_end: records_start,
            data_end: if header_trusted { parsed_data_end } else { file_len },
            htype: 3,
            hflags: 0,
            name: Some("RR".to_string()),
            extra: Vec::new(),
            body: Vec::new(),
        },
        percent,
        header_trusted,
    })
}

fn read_block_at(f: &mut File, pos: u64, file_len: u64) -> Option<Block> {
    if pos + 5 > file_len {
        return None;
    }
    let mut prefix = [0u8; 14];
    let want = ((file_len - pos).min(14)) as usize;
    read_exact_at(f, pos, &mut prefix[..want]).ok()?;
    let mut p = 4usize;
    let hsize = vint(&prefix[..want], &mut p)?;
    if hsize > 2 * 1024 * 1024 {
        return None;
    }
    let header_start = pos + p as u64;
    let header_end = header_start.checked_add(hsize)?;
    if header_end > file_len {
        return None;
    }
    let mut header = vec![0u8; hsize as usize];
    read_exact_at(f, header_start, &mut header).ok()?;
    let mut hp = 0usize;
    let htype = vint(&header, &mut hp)?;
    let hflags = vint(&header, &mut hp)?;
    let extra_size = if hflags & 0x0001 != 0 { vint(&header, &mut hp)? as usize } else { 0 };
    let data_size = if hflags & 0x0002 != 0 { vint(&header, &mut hp)? } else { 0 };
    if extra_size > header.len().saturating_sub(hp) {
        return None;
    }
    let body_end = header.len() - extra_size;
    let body = header[hp..body_end].to_vec();
    let extra = header[body_end..].to_vec();
    let name = if htype == 2 || htype == 3 { block_name(&body) } else { None };
    Some(Block {
        start: pos,
        header_end,
        data_end: header_end + data_size,
        htype,
        hflags,
        name,
        extra,
        body,
    })
}

/// True when a native RR block can be located, including on a
/// damaged archive whose full header scan fails.
pub fn has_native_rr(path: &Path) -> bool {
    locate_rr(path).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(digest: &[u8; 32]) -> String {
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn blake2sp_vectors() {
        // Empty digest matches the documented BLAKE2sp value;
        // the rest cross-checked against an independent
        // BLAKE2s-parameter construction.
        assert_eq!(
            hex(&blake2sp(b"")),
            "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f"
        );
        assert_eq!(
            hex(&blake2sp(b"abc")),
            "70f75b58f1fecab821db43c88ad84edde5a52600616cd22517b7bb14d440a7d5"
        );
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            hex(&blake2sp(&data)),
            "611f1af6610cdaf674ec2c9178f6376ebe234ef50998a3be3f1fa698fb779274"
        );
        // Streaming in odd chunks equals one-shot.
        let mut h = Blake2sp::new();
        for chunk in data.chunks(37) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), blake2sp(&data));
        let stripe: Vec<u8> = (0..513u32).map(|i| ((i * 7) % 256) as u8).collect();
        assert_eq!(
            hex(&blake2sp(&stripe)),
            "65e380035328477cef671b0578ae23423a40a839ab75572845f12636a4b5b636"
        );
    }

    #[test]
    fn crc64_xz_check_value() {
        assert_eq!(crc64_xz(b"123456789"), 0x995D_C9BB_DF19_39FA);
        // Sector form: zero init, no inversion.
        assert_eq!(crc64_sector(b""), 0);
        assert_ne!(crc64_sector(b"123456789"), crc64_xz(b"123456789"));
    }

    #[test]
    fn rr_layout_spec_example() {
        // Published example: P=100149, 1% -> nd=98, S=1022, np=1,
        // one record of 1878 bytes (856 header + 1022 parity).
        let layout = RrLayout::new(100_149, 1).unwrap();
        assert_eq!((layout.nd, layout.sector_size, layout.np), (98, 1022, 1));
        assert_eq!(layout.header_size(), 856);
        assert_eq!(layout.data_len(), 1878);
        // Percent scaling and caps.
        assert_eq!(RrLayout::new(100_149, 100).unwrap().np, 98);
        assert_eq!(RrLayout::new(100_149, 1000).unwrap().np, 980);
        assert_eq!(RrLayout::new(10, 5).unwrap().nd, 1);
        assert!(RrLayout::new(0, 5).is_err());
        assert!(RrLayout::new(100, 0).is_err());
        assert!(RrLayout::new(100, 1001).is_err());
    }

    #[test]
    fn gf16_inverse_roundtrip() {
        for a in [1u16, 2, 3, 0x1234, 0x8000, 0xffff] {
            assert_eq!(gf16_mul(a, gf16_inv(a)), 1, "a={a:#x}");
        }
        assert_eq!(gf16_inv(0), 0);
    }

    fn synthetic_archive(dir: &Path, name: &str, payload: &[u8]) -> std::path::PathBuf {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        let mut main_body = Vec::new();
        crate::write_vint(&mut main_body, 0);
        bytes.extend_from_slice(&crate::rar5_block(1, 0, None, None, &main_body));
        let mut body = Vec::new();
        crate::write_vint(&mut body, 0x0004); // CRC present
        crate::write_vint(&mut body, payload.len() as u64);
        crate::write_vint(&mut body, 0o100644);
        body.extend_from_slice(&crc32(payload).to_le_bytes());
        crate::write_vint(&mut body, 0); // store
        crate::write_vint(&mut body, 1);
        crate::write_vint(&mut body, 8);
        body.extend_from_slice(b"data.bin");
        bytes.extend_from_slice(&crate::rar5_block(
            2,
            0x0002,
            None,
            Some(payload.len() as u64),
            &body,
        ));
        bytes.extend_from_slice(payload);
        let mut end_body = Vec::new();
        crate::write_vint(&mut end_body, 0);
        bytes.extend_from_slice(&crate::rar5_block(5, 0, None, None, &end_body));
        let path = dir.join(name);
        fs::write(&path, &bytes).unwrap();
        path
    }

    #[test]
    fn qo_and_rr_rebuild_repair_roundtrip() {
        let dir = crate::unique_temp_dir("rustrar-rar5-service-test").unwrap();
        let payload: Vec<u8> = (0..60_000u32).map(|i| ((i * 31 + i / 7) % 251) as u8).collect();
        let path = synthetic_archive(&dir, "a.rar", &payload);
        let outcome = rebuild(
            &path,
            &ServicePlan {
                qo: Some(true),
                rr: Some(Some(10)),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        assert!(outcome.qo);
        assert_eq!(outcome.rr_percent, Some(10));
        let info = service_info(&path);
        assert!(info.qo_present && info.qo_offset > 0, "{info:?}");
        assert_eq!(info.rr_percent, Some(10));
        assert!(info.rr_offset > info.qo_offset);
        assert!(info.main_flags & 0x0008 != 0, "protect flag set");
        // Listing comes from quick-open.
        let entries = qo_entries(&path).expect("qo entries");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "data.bin");
        assert_eq!(entries[0].size, payload.len() as u64);
        assert_eq!(entries[0].crc, Some(crc32(&payload)));
        let intact = fs::read(&path).unwrap();
        // Corrupt a 2000-byte span inside the file data: several
        // data sectors in one piece range, within 10% parity.
        let mut damaged = intact.clone();
        let start = damaged.len() / 3;
        for b in &mut damaged[start..start + 2000] {
            *b ^= 0xff;
        }
        fs::write(&path, &damaged).unwrap();
        let repaired = dir.join("fixed.rar");
        let outcome = repair_rr(&path, &repaired).unwrap().expect("rr repair");
        assert!(outcome.damaged_sectors > 0);
        // Capability is reported from the record geometry,
        // not as a bare percent.
        assert!(outcome.protected_sectors > 0, "{outcome:?}");
        assert!(outcome.parity_sectors > 0, "{outcome:?}");
        assert_eq!(fs::read(&repaired).unwrap(), intact);
        // Damage beyond parity is an error, not a silent salvage.
        let mut wrecked = intact.clone();
        let half = wrecked.len() / 2;
        for b in &mut wrecked[100..half] {
            *b ^= 0xa5;
        }
        fs::write(&path, &wrecked).unwrap();
        assert!(repair_rr(&path, &dir.join("nope.rar")).is_err());
        // Flip inside the recovery record itself: data sectors
        // verify, but the repair must report dropped records and
        // regenerate the RR block, never "intact clean copy"
        // carrying the damaged record.
        let mut parity_flip = intact.clone();
        let at = parity_flip.len() - 20;
        parity_flip[at] ^= 0xff;
        fs::write(&path, &parity_flip).unwrap();
        let repaired2 = dir.join("fixed2.rar");
        let outcome = repair_rr(&path, &repaired2).unwrap().expect("rr parity repair");
        assert!(outcome.dropped_records > 0, "{outcome:?}");
        assert_eq!(outcome.damaged_sectors, 0);
        assert_eq!(fs::read(&repaired2).unwrap(), intact);
        crate::test(&repaired2).unwrap();
        // The regenerated record now verifies fully intact.
        let repaired3 = dir.join("fixed3.rar");
        let outcome = repair_rr(&repaired2, &repaired3).unwrap().expect("rr re-repair");
        assert_eq!(outcome.dropped_records, 0);
        assert_eq!(outcome.damaged_sectors, 0);
        assert_eq!(outcome.unverified_ranges, 0);
        // Removing RR keeps QO; removing QO keeps nothing stale.
        fs::write(&path, &intact).unwrap();
        rebuild(
            &path,
            &ServicePlan { qo: None, rr: Some(None), comment: None, lock: None },
        )
        .unwrap();
        let info = service_info(&path);
        assert!(info.qo_present);
        assert_eq!(info.rr_percent, None);
        assert!(info.main_flags & 0x0008 == 0);
        assert!(qo_entries(&path).is_some());
        rebuild(
            &path,
            &ServicePlan { qo: Some(false), rr: None, comment: None, lock: None },
        )
        .unwrap();
        let info = service_info(&path);
        assert!(!info.qo_present && info.qo_offset == 0);
        assert!(qo_entries(&path).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn damaged_qo_falls_back_to_local_headers() {
        let dir = crate::unique_temp_dir("rustrar-qo-damaged-test").unwrap();
        let payload: Vec<u8> =
            (0..2_000u32).map(|i| ((i * 13 + i / 3) % 251) as u8).collect();
        let path = synthetic_archive(&dir, "a.rar", &payload);
        rebuild(
            &path,
            &ServicePlan {
                qo: Some(true),
                rr: Some(None),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        assert!(qo_entries(&path).is_some());
        // Flip a byte inside the QO data: the cache is
        // unusable, listing must fall back to the local
        // headers instead of failing or inventing entries.
        let s = scan(&path).unwrap();
        let qo = s
            .blocks
            .iter()
            .find(|b| b.htype == 3 && b.name.as_deref() == Some("QO"))
            .unwrap()
            .clone();
        let mut bytes = fs::read(&path).unwrap();
        bytes[qo.header_end as usize + 2] ^= 0xff;
        fs::write(&path, &bytes).unwrap();
        assert!(qo_entries(&path).is_none());
        let infos = crate::list_entry_infos(&path).unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].name, "data.bin");
        crate::test(&path).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rr_self_repair_every_rr_region_byte_identical() {
        // A flip inside the RR block itself (header or data) must
        // repair to the exact original archive: the protected
        // bytes, percent and archive id all survive somewhere in
        // the block, so regeneration has no excuse to differ.
        // nd=100 at 10% gives np=10 and a percent that is uniquely
        // derivable from the record geometry, which is what makes
        // even a flipped percent byte recoverable byte-exactly.
        let dir = crate::unique_temp_dir("rustrar-rr-self-repair-test").unwrap();
        let payload: Vec<u8> =
            (0..101_500u32).map(|i| ((i * 31 + i / 7) % 251) as u8).collect();
        let path = synthetic_archive(&dir, "a.rar", &payload);
        rebuild(
            &path,
            &ServicePlan {
                qo: Some(true),
                rr: Some(Some(10)),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        let intact = fs::read(&path).unwrap();
        let s = scan(&path).unwrap();
        let rr = s
            .blocks
            .iter()
            .find(|b| b.htype == 3 && b.name.as_deref() == Some("RR"))
            .unwrap();
        let (rr_start, records_start, rr_end) =
            (rr.start as usize, rr.header_end as usize, rr.data_end as usize);
        let nd = u16::from_le_bytes(
            intact[records_start + 58..records_start + 60].try_into().unwrap(),
        );
        assert_eq!(nd, 100);
        let name_at = intact[rr_start + 10..records_start]
            .windows(2)
            .position(|w| w == b"RR")
            .unwrap()
            + rr_start
            + 10;
        let mut offsets = vec![
            rr_start,              // RR header CRC
            rr_start + 4,          // RR header size
            rr_start + 5,          // RR header type
            rr_start + 6,          // RR header flags
            rr_start + 7,          // RR header extra size
            rr_start + 8,          // RR header data size
            name_at,               // RR name
            records_start - 1,     // recovery percent
            records_start,         // {RB} mark
            records_start + 4,     // record CRC-64
            records_start + 12,    // record size
            records_start + 16,    // record header size
            records_start + 22,    // piece offset
            records_start + 34,    // protected length
            records_start + 42,    // sector size
            records_start + 58,    // data sector count
            records_start + 60,    // parity sector count
            records_start + 62,    // parity index
            records_start + 64,    // sector CRCs
            records_start + 856,   // archive id (64 + 8*100 - 8)
            records_start + 872,   // parity piece (72 + 8*100)
            rr_end - 1,            // last parity byte
        ];
        offsets.sort_unstable();
        offsets.dedup();
        for at in offsets {
            let mut damaged = intact.clone();
            damaged[at] ^= 0xff;
            fs::write(&path, &damaged).unwrap();
            let repaired = dir.join("fixed.rar");
            let outcome = repair_rr(&path, &repaired)
                .unwrap()
                .unwrap_or_else(|| panic!("no RR repair for flip at {at}"));
            assert!(outcome.dropped_records > 0, "flip at {at}: {outcome:?}");
            assert_eq!(outcome.damaged_sectors, 0, "flip at {at}");
            assert_eq!(
                fs::read(&repaired).unwrap(),
                intact,
                "flip at {at} not byte-identical"
            );
            crate::test(&repaired).unwrap();
        }
        // Small archive with a single parity record: the whole
        // record is dropped, so repair must regenerate it from
        // the verified protected bytes (preserving the archive
        // id still sitting in the damaged record header).
        let payload: Vec<u8> =
            (0..2_000u32).map(|i| ((i * 17 + i / 5) % 251) as u8).collect();
        let path = synthetic_archive(&dir, "small.rar", &payload);
        rebuild(
            &path,
            &ServicePlan {
                qo: Some(false),
                rr: Some(Some(5)),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        let intact = fs::read(&path).unwrap();
        let s = scan(&path).unwrap();
        let rr = s
            .blocks
            .iter()
            .find(|b| b.htype == 3 && b.name.as_deref() == Some("RR"))
            .unwrap();
        let (rr_start, records_start, rr_end) =
            (rr.start as usize, rr.header_end as usize, rr.data_end as usize);
        for at in [rr_start, records_start, records_start + 80, rr_end - 1] {
            let mut damaged = intact.clone();
            damaged[at] ^= 0xff;
            fs::write(&path, &damaged).unwrap();
            let repaired = dir.join("small-fixed.rar");
            let outcome = repair_rr(&path, &repaired)
                .unwrap()
                .unwrap_or_else(|| panic!("no RR repair for small flip at {at}"));
            assert!(outcome.dropped_records > 0, "small flip at {at}: {outcome:?}");
            assert_eq!(outcome.damaged_sectors, 0, "small flip at {at}");
            assert_eq!(
                fs::read(&repaired).unwrap(),
                intact,
                "small flip at {at} not byte-identical"
            );
            crate::test(&repaired).unwrap();
        }
        // Percent-byte flip on a small archive: nd is small, so
        // several percents reproduce np and the original percent
        // is ambiguous. Everything else must recover exactly:
        // protected bytes, parity records and archive id are
        // byte-identical; only the RR header CRC + percent vint
        // may differ, and the chosen percent reproduces np.
        let mut damaged = intact.clone();
        damaged[records_start - 1] ^= 0xff;
        fs::write(&path, &damaged).unwrap();
        let repaired = dir.join("small-percent-fixed.rar");
        let outcome = repair_rr(&path, &repaired)
            .unwrap()
            .expect("no RR repair for percent flip");
        assert_eq!(outcome.damaged_sectors, 0);
        let fixed = fs::read(&repaired).unwrap();
        assert_eq!(fixed.len(), intact.len());
        assert_eq!(&fixed[..rr_start], &intact[..rr_start]);
        assert_eq!(&fixed[records_start..], &intact[records_start..]);
        let layout = RrLayout::new(rr_start as u64, outcome.percent).unwrap();
        let orig_layout = RrLayout::new(rr_start as u64, 5).unwrap();
        assert_eq!(layout.np, orig_layout.np);
        crate::test(&repaired).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    /// One plain-header volume part (second volume, file data
    /// continuing into the next volume, end header saying the
    /// set continues), as the native volume writer emits it.
    fn synthetic_volume_part(dir: &Path, name: &str, payload: &[u8]) -> std::path::PathBuf {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        let mut main_body = Vec::new();
        crate::write_vint(&mut main_body, 0x0001 | 0x0002); // volume + number present
        crate::write_vint(&mut main_body, 1); // second volume
        bytes.extend_from_slice(&crate::rar5_block(1, 0, None, None, &main_body));
        let mut body = Vec::new();
        crate::write_vint(&mut body, 0x0004); // CRC present
        crate::write_vint(&mut body, (payload.len() * 2) as u64); // full unpacked size
        crate::write_vint(&mut body, 0o100644);
        body.extend_from_slice(&crc32(payload).to_le_bytes());
        crate::write_vint(&mut body, 0); // store
        crate::write_vint(&mut body, 1);
        crate::write_vint(&mut body, 8);
        body.extend_from_slice(b"data.bin");
        // Data area present + continuing in next volume.
        bytes.extend_from_slice(&crate::rar5_block(
            2,
            0x0002 | 0x0010,
            None,
            Some(payload.len() as u64),
            &body,
        ));
        bytes.extend_from_slice(payload);
        let mut end_body = Vec::new();
        crate::write_vint(&mut end_body, 1); // next volume follows
        bytes.extend_from_slice(&crate::rar5_block(5, 0, None, None, &end_body));
        let path = dir.join(name);
        fs::write(&path, &bytes).unwrap();
        path
    }

    #[test]
    fn qo_rr_rebuild_on_volume_part_keeps_set_and_offsets() {
        let dir = crate::unique_temp_dir("rustrar-rar5-volume-qo-test").unwrap();
        let payload: Vec<u8> = (0..5_000u32).map(|i| ((i * 13 + i / 5) % 251) as u8).collect();
        let path = synthetic_volume_part(&dir, "set.part2.rar", &payload);
        let outcome = rebuild(
            &path,
            &ServicePlan {
                qo: Some(true),
                rr: Some(Some(10)),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        assert!(outcome.qo);
        assert_eq!(outcome.rr_percent, Some(10));
        let s = scan(&path).unwrap();
        // Still the second volume of a continuing set.
        assert!(s.info.volume, "{:?}", s.info);
        assert_eq!(s.info.main_flags & 0x0003, 0x0003);
        let mut bp = 0usize;
        vint(&s.main.body, &mut bp);
        assert_eq!(vint(&s.main.body, &mut bp), Some(1), "volume number kept");
        let end = s.end.as_ref().expect("end header");
        let mut ep = 0usize;
        assert_eq!(vint(&end.body, &mut ep), Some(1), "next-volume flag kept");
        // Locator offsets land exactly on the service headers
        // inside this part (main header starts at offset 8).
        let qo = s
            .blocks
            .iter()
            .find(|b| b.htype == 3 && b.name.as_deref() == Some("QO"))
            .expect("QO block");
        assert_eq!(8 + s.info.qo_offset, qo.start, "qo locator");
        let rr = s
            .blocks
            .iter()
            .find(|b| b.htype == 3 && b.name.as_deref() == Some("RR"))
            .expect("RR block");
        assert_eq!(8 + s.info.rr_offset, rr.start, "rr locator");
        // Cached-header offsets are positions in this part and
        // the cached bytes are the headers standing there.
        let raw = fs::read(&path).unwrap();
        let qo_data = &raw[qo.header_end as usize..qo.data_end as usize];
        let cached = parse_qo_data(qo_data, qo.start).expect("qo data parses");
        assert_eq!(cached.len(), 1);
        let (pos, header) = &cached[0];
        let file_block = s.blocks.iter().find(|b| b.htype == 2).unwrap();
        assert_eq!(*pos, file_block.start);
        assert_eq!(
            header.as_slice(),
            &raw[file_block.start as usize..file_block.header_end as usize]
        );
        // Listing must not short-circuit to this part's QO: it
        // would truncate the set listing to one part.
        assert!(qo_entries(&path).is_none());
        // Removing QO/RR keeps the set flags and drops locators.
        rebuild(
            &path,
            &ServicePlan {
                qo: Some(false),
                rr: Some(None),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        let s = scan(&path).unwrap();
        assert!(s.info.volume && !s.info.qo_present);
        assert_eq!(s.info.qo_offset, 0);
        assert_eq!(s.info.rr_percent, None);
        let end = s.end.as_ref().expect("end header");
        let mut ep = 0usize;
        assert_eq!(vint(&end.body, &mut ep), Some(1), "next-volume flag kept");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_service_block_rebuild_refused_untouched() {
        // A QO block whose data continues into the next volume
        // cannot be dropped/regenerated from this part alone:
        // the continuation portion in the next part would be
        // orphaned.
        let dir = crate::unique_temp_dir("rustrar-rar5-split-qo-test").unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        let mut main_body = Vec::new();
        crate::write_vint(&mut main_body, 0x0001); // volume, first part
        bytes.extend_from_slice(&crate::rar5_block(1, 0, None, None, &main_body));
        let mut body = Vec::new();
        crate::write_vint(&mut body, 0); // file flags
        crate::write_vint(&mut body, 4); // unpacked size
        crate::write_vint(&mut body, 0); // attributes
        crate::write_vint(&mut body, 0); // compression: store
        crate::write_vint(&mut body, 1); // host OS
        crate::write_vint(&mut body, 2);
        body.extend_from_slice(b"QO");
        bytes.extend_from_slice(&crate::rar5_block(
            3,
            0x0002 | 0x0004 | 0x0010, // data, skip-if-unknown, continues next volume
            None,
            Some(4),
            &body,
        ));
        bytes.extend_from_slice(&[1, 2, 3, 4]);
        let mut end_body = Vec::new();
        crate::write_vint(&mut end_body, 1);
        bytes.extend_from_slice(&crate::rar5_block(5, 0, None, None, &end_body));
        let path = dir.join("set.part1.rar");
        fs::write(&path, &bytes).unwrap();
        let err = rebuild(
            &path,
            &ServicePlan {
                qo: Some(true),
                rr: None,
                comment: None,
                lock: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("split across volumes"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), bytes, "archive untouched");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn header_encrypted_rebuild_refused_untouched() {
        let dir = crate::unique_temp_dir("rustrar-rar5-henc-qo-test").unwrap();
        // Signature + archive encryption header (type 4); the
        // encrypted headers after it are opaque without the
        // password, which this module never has.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        let mut body = Vec::new();
        crate::write_vint(&mut body, 0); // encryption version
        crate::write_vint(&mut body, 1); // flags: password check present
        body.push(15); // KDF count
        body.extend_from_slice(&[7u8; 16]); // salt
        body.extend_from_slice(&[9u8; 12]); // password check value
        bytes.extend_from_slice(&crate::rar5_block(4, 0, None, None, &body));
        bytes.extend_from_slice(&[0xabu8; 64]); // encrypted main header area
        let path = dir.join("enc.rar");
        fs::write(&path, &bytes).unwrap();
        let info = service_info(&path);
        assert!(info.is_rar5 && info.header_encrypted, "{info:?}");
        assert!(qo_entries(&path).is_none());
        let err = rebuild(
            &path,
            &ServicePlan {
                qo: Some(true),
                rr: None,
                comment: None,
                lock: None,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("header-encrypted"),
            "honest refusal reason: {err}"
        );
        assert_eq!(fs::read(&path).unwrap(), bytes, "archive untouched");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A single parity record with exact spec geometry and a
    /// valid record CRC-64, crafted to sit at `at` with the RR
    /// header gap ending there. Embedded in file data it is a
    /// fake: only its position (record area not ending at an
    /// end header) gives it away.
    fn fake_rr_record(at: u64, percent: u32) -> Vec<u8> {
        let protected = at - 30;
        let layout = RrLayout::new(protected, percent).unwrap();
        let h = layout.header_size();
        let piece = layout.sector_size.min(65536) as usize;
        let mut rec = vec![0u8; h as usize + piece];
        rec[0..4].copy_from_slice(b"{RB}");
        rec[12..16].copy_from_slice(&((h as usize + piece) as u32).to_le_bytes());
        rec[16..20].copy_from_slice(&(h as u32).to_le_bytes());
        rec[20] = 1;
        rec[21] = 1;
        let last_len = protected - (layout.nd as u64 - 1) * layout.sector_size;
        rec[30..34].copy_from_slice(&(last_len.min(65536) as u32).to_le_bytes());
        rec[34..42].copy_from_slice(&protected.to_le_bytes());
        rec[42..50].copy_from_slice(&layout.sector_size.to_le_bytes());
        rec[50..58].copy_from_slice(
            &(layout.sector_size + h * layout.pieces_per_sector()).to_le_bytes(),
        );
        rec[58..60].copy_from_slice(&(layout.nd as u16).to_le_bytes());
        rec[60..62].copy_from_slice(&(layout.np as u16).to_le_bytes());
        rec[h as usize - 8..h as usize]
            .copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        let crc = crc64_xz(&rec[12..]);
        rec[4..12].copy_from_slice(&crc.to_le_bytes());
        rec
    }

    fn payload_start(path: &Path) -> u64 {
        scan(path)
            .unwrap()
            .blocks
            .iter()
            .find(|b| b.htype == 2)
            .unwrap()
            .header_end
    }

    #[test]
    fn end_header_flip_regenerated_not_intact() {
        let dir = crate::unique_temp_dir("rustrar-rr-end-flip-test").unwrap();
        let payload: Vec<u8> =
            (0..2_000u32).map(|i| ((i * 17 + i / 5) % 251) as u8).collect();
        let path = synthetic_archive(&dir, "a.rar", &payload);
        rebuild(
            &path,
            &ServicePlan {
                qo: Some(false),
                rr: Some(Some(5)),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        let intact = fs::read(&path).unwrap();
        let end_start = scan(&path).unwrap().end.unwrap().start as usize;
        // Flip the end-header CRC, then its body byte, then
        // drop the end header entirely: none may come back
        // "intact" carrying the damaged/missing end header.
        for damaged in [
            {
                let mut d = intact.clone();
                d[end_start] ^= 0xff;
                d
            },
            {
                let mut d = intact.clone();
                let last = d.len() - 1;
                d[last] ^= 0xff;
                d
            },
            intact[..end_start].to_vec(),
        ] {
            fs::write(&path, &damaged).unwrap();
            let repaired = dir.join("fixed.rar");
            let outcome = repair_rr(&path, &repaired).unwrap().expect("rr repair");
            assert!(outcome.dropped_records > 0, "{outcome:?}");
            assert_eq!(outcome.damaged_sectors, 0);
            assert_eq!(outcome.percent, 5);
            assert!(!outcome.percent_derived);
            assert_eq!(fs::read(&repaired).unwrap(), intact);
            crate::test(&repaired).unwrap();
        }
        // An end body carrying a volume number survives a CRC
        // flip byte-exactly (body preserved under a fresh CRC,
        // not replaced by a plain terminating end header).
        let mut variant = intact[..end_start].to_vec();
        let mut end_body = Vec::new();
        crate::write_vint(&mut end_body, 0x0002);
        crate::write_vint(&mut end_body, 7);
        variant.extend_from_slice(&crate::rar5_block(5, 0, None, None, &end_body));
        let mut damaged = variant.clone();
        damaged[end_start] ^= 0xff;
        fs::write(&path, &damaged).unwrap();
        let repaired = dir.join("fixed-variant.rar");
        let outcome = repair_rr(&path, &repaired).unwrap().expect("rr repair");
        assert!(outcome.dropped_records > 0, "{outcome:?}");
        assert_eq!(fs::read(&repaired).unwrap(), variant);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dead_locator_prefers_real_rr_over_embedded_fake() {
        let dir = crate::unique_temp_dir("rustrar-rr-dead-locator-test").unwrap();
        // Payload with a fully valid fake record embedded early.
        let probe = synthetic_archive(&dir, "probe.rar", &vec![0u8; 101_500]);
        let start = payload_start(&probe);
        let mut payload: Vec<u8> =
            (0..101_500u32).map(|i| ((i * 31 + i / 7) % 251) as u8).collect();
        let fake_at = start + 1000;
        let fake = fake_rr_record(fake_at, 10);
        payload[1000..1000 + fake.len()].copy_from_slice(&fake);
        let path = synthetic_archive(&dir, "a.rar", &payload);
        assert_eq!(payload_start(&path), start);
        rebuild(
            &path,
            &ServicePlan {
                qo: Some(true),
                rr: Some(Some(10)),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        let intact = fs::read(&path).unwrap();
        // Kill the locator: zero the RR offset slot in the main
        // header, then flip the main header CRC so the full
        // scan fails and only the record scan can locate RR.
        let s = scan(&path).unwrap();
        let extra_start = (s.main.header_end - s.main.extra.len() as u64) as usize;
        let mut ep = 0usize;
        vint(&s.main.extra, &mut ep).unwrap(); // locator record size
        let mut rp = ep;
        assert_eq!(vint(&s.main.extra, &mut rp), Some(1));
        assert_eq!(vint(&s.main.extra, &mut rp), Some(0x0003));
        vint(&s.main.extra, &mut rp).unwrap(); // QO offset slot
        let rr_slot = extra_start + rp;
        let mut damaged = intact.clone();
        damaged[rr_slot..rr_slot + 4].fill(0);
        damaged[8] ^= 0xff; // main header CRC
        fs::write(&path, &damaged).unwrap();
        assert!(has_native_rr(&path));
        let repaired = dir.join("fixed.rar");
        let outcome = repair_rr(&path, &repaired).unwrap().expect("rr repair");
        assert!(outcome.dropped_records > 0, "{outcome:?}");
        assert_eq!(outcome.percent, 10);
        assert!(outcome.percent_derived);
        assert_eq!(fs::read(&repaired).unwrap(), intact);
        crate::test(&repaired).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_fake_record_is_not_native_rr() {
        let dir = crate::unique_temp_dir("rustrar-rr-fake-embedded-test").unwrap();
        for (payload_len, percent) in [(4_000usize, 10u32), (1_000, 1000)] {
            let probe =
                synthetic_archive(&dir, "probe.rar", &vec![0u8; payload_len]);
            let start = payload_start(&probe);
            let mut payload = vec![0u8; payload_len];
            let fake = fake_rr_record(start + 100, percent);
            payload[100..100 + fake.len()].copy_from_slice(&fake);
            let path = synthetic_archive(&dir, "fake.rar", &payload);
            assert!(!has_native_rr(&path), "intact fake-only archive");
            // Damage elsewhere so the full scan fails and the
            // record scan is what would have to find an RR.
            let mut damaged = fs::read(&path).unwrap();
            damaged[8] ^= 0xff; // main header CRC
            fs::write(&path, &damaged).unwrap();
            assert!(!has_native_rr(&path), "damaged fake-only archive");
            assert!(repair_rr(&path, &dir.join("fixed.rar")).unwrap().is_none());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fake_percent_minimum_and_derived_flag() {
        let dir = crate::unique_temp_dir("rustrar-rr-fake-percent-test").unwrap();
        let payload: Vec<u8> =
            (0..2_000u32).map(|i| ((i * 17 + i / 5) % 251) as u8).collect();
        let path = synthetic_archive(&dir, "a.rar", &payload);
        rebuild(
            &path,
            &ServicePlan {
                qo: Some(false),
                rr: Some(Some(5)),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        let intact = fs::read(&path).unwrap();
        let s = scan(&path).unwrap();
        let rr = s
            .blocks
            .iter()
            .find(|b| b.htype == 3 && b.name.as_deref() == Some("RR"))
            .unwrap();
        let (rr_start, records_start) = (rr.start as usize, rr.header_end as usize);
        // Intact: header percent reported as-is, not derived.
        let repaired = dir.join("fixed.rar");
        let outcome = repair_rr(&path, &repaired).unwrap().expect("rr repair");
        assert_eq!(outcome.percent, 5);
        assert!(!outcome.percent_derived);
        assert_eq!(outcome.dropped_records, 0);
        // Fake percent with a valid header CRC (100% claimed,
        // one parity sector present): minimum percent that
        // reproduces np, flagged derived, never intact.
        let fake_header = rr_header(100, rr.data_end - rr.header_end);
        assert_eq!(fake_header.len(), records_start - rr_start);
        let mut damaged = intact.clone();
        damaged[rr_start..records_start].copy_from_slice(&fake_header);
        fs::write(&path, &damaged).unwrap();
        let outcome = repair_rr(&path, &repaired).unwrap().expect("rr repair");
        assert_eq!(outcome.percent, 1, "{outcome:?}");
        assert!(outcome.percent_derived);
        assert!(outcome.dropped_records > 0, "{outcome:?}");
        assert_eq!(service_info(&repaired).rr_percent, Some(1));
        let fixed = fs::read(&repaired).unwrap();
        assert_eq!(&fixed[..rr_start], &intact[..rr_start]);
        assert_eq!(&fixed[records_start..], &intact[records_start..]);
        // Flipped percent byte: same minimum + derived verdict.
        let mut damaged = intact.clone();
        damaged[records_start - 1] ^= 0xff;
        fs::write(&path, &damaged).unwrap();
        let outcome = repair_rr(&path, &repaired).unwrap().expect("rr repair");
        assert_eq!(outcome.percent, 1, "{outcome:?}");
        assert!(outcome.percent_derived);
        assert!(outcome.dropped_records > 0, "{outcome:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn volume_number_flag_without_number_refused() {
        let dir = crate::unique_temp_dir("rustrar-volnum-missing-test").unwrap();
        // Main header: volume + number-present flags, but the
        // number field itself is missing.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        let mut main_body = Vec::new();
        crate::write_vint(&mut main_body, 0x0001 | 0x0002);
        bytes.extend_from_slice(&crate::rar5_block(1, 0, None, None, &main_body));
        let mut end_body = Vec::new();
        crate::write_vint(&mut end_body, 0);
        bytes.extend_from_slice(&crate::rar5_block(5, 0, None, None, &end_body));
        let path = dir.join("set.part1.rar");
        fs::write(&path, &bytes).unwrap();
        let err = scan(&path).err().expect("scan must refuse");
        assert!(err.to_string().contains("volume number"), "{err}");
        let err = rebuild(
            &path,
            &ServicePlan {
                qo: Some(true),
                rr: Some(Some(5)),
                comment: None,
                lock: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("volume number"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), bytes, "archive untouched");
        // End header: number-present flag, no number field.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        let mut main_body = Vec::new();
        crate::write_vint(&mut main_body, 0);
        bytes.extend_from_slice(&crate::rar5_block(1, 0, None, None, &main_body));
        let mut end_body = Vec::new();
        crate::write_vint(&mut end_body, 0x0002);
        bytes.extend_from_slice(&crate::rar5_block(5, 0, None, None, &end_body));
        fs::write(&path, &bytes).unwrap();
        let err = scan(&path).err().expect("scan must refuse");
        assert!(err.to_string().contains("volume number"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rebuild_refuses_trailer_and_corrupt_volume_end() {
        let dir = crate::unique_temp_dir("rustrar-rebuild-guard-test").unwrap();
        let path = synthetic_archive(&dir, "a.rar", b"hello trailer");
        // Signature trailer after the end header: a rebuild
        // would shift bytes under it and ship it stale.
        let mut bytes = fs::read(&path).unwrap();
        let orig = bytes.len() as u64;
        bytes.extend_from_slice(b"RUSTAR-SIGN-001!");
        bytes.extend_from_slice(&orig.to_le_bytes());
        bytes.extend_from_slice(&[7u8; 32]);
        fs::write(&path, &bytes).unwrap();
        let err = rebuild(
            &path,
            &ServicePlan {
                qo: Some(true),
                rr: None,
                comment: None,
                lock: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("trailer"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), bytes, "archive untouched");
        // Volume part with an empty end body: the next-volume
        // flag is unknown, normalizing would truncate the set.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        let mut main_body = Vec::new();
        crate::write_vint(&mut main_body, 0x0001);
        bytes.extend_from_slice(&crate::rar5_block(1, 0, None, None, &main_body));
        bytes.extend_from_slice(&crate::rar5_block(5, 0, None, None, &[]));
        let part = dir.join("set.part1.rar");
        fs::write(&part, &bytes).unwrap();
        let err = rebuild(
            &part,
            &ServicePlan {
                qo: Some(true),
                rr: None,
                comment: None,
                lock: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("end header"), "{err}");
        assert_eq!(fs::read(&part).unwrap(), bytes, "part untouched");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_rr_percent_first_record_wins_everywhere() {
        let dir = crate::unique_temp_dir("rustrar-rr-dup-percent-test").unwrap();
        let payload: Vec<u8> =
            (0..2_000u32).map(|i| ((i * 17 + i / 5) % 251) as u8).collect();
        let path = synthetic_archive(&dir, "a.rar", &payload);
        rebuild(
            &path,
            &ServicePlan {
                qo: Some(false),
                rr: Some(Some(10)),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        let intact = fs::read(&path).unwrap();
        let s = scan(&path).unwrap();
        let rr = s
            .blocks
            .iter()
            .find(|b| b.htype == 3 && b.name.as_deref() == Some("RR"))
            .unwrap();
        // RR header carrying two service-data records: 10 then
        // 99. Scan and repair must agree on the first.
        let mut extra = Vec::new();
        for pct in [10u64, 99] {
            let mut record = Vec::new();
            crate::write_vint(&mut record, 7);
            crate::write_vint(&mut record, pct);
            crate::write_vint(&mut extra, record.len() as u64);
            extra.extend_from_slice(&record);
        }
        let header = service_header("RR", rr.data_end - rr.header_end, &extra, true);
        let mut bytes = intact[..rr.start as usize].to_vec();
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&intact[rr.header_end as usize..]);
        fs::write(&path, &bytes).unwrap();
        assert_eq!(service_info(&path).rr_percent, Some(10));
        let repaired = dir.join("fixed.rar");
        let outcome = repair_rr(&path, &repaired).unwrap().expect("rr repair");
        assert_eq!(outcome.percent, 10, "{outcome:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_qo_and_locator_are_hybrid_then_canonicalized() {
        let dir = crate::unique_temp_dir("rustrar-qo-hybrid-test").unwrap();
        let payload: Vec<u8> =
            (0..2_000u32).map(|i| ((i * 13 + i / 3) % 251) as u8).collect();
        let path = synthetic_archive(&dir, "a.rar", &payload);
        rebuild(
            &path,
            &ServicePlan {
                qo: Some(true),
                rr: Some(None),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        let intact = fs::read(&path).unwrap();
        let s = scan(&path).unwrap();
        assert!(s.info.qo_present && !s.info.qo_hybrid, "{:?}", s.info);
        let qo = s
            .blocks
            .iter()
            .find(|b| b.htype == 3 && b.name.as_deref() == Some("QO"))
            .unwrap()
            .clone();
        let end_start = s.end.as_ref().unwrap().start as usize;
        // Duplicate QO block spliced before the end header:
        // a hybrid, never plain quick-open, and listing must
        // not trust it.
        let mut bytes = intact[..end_start].to_vec();
        bytes.extend_from_slice(&intact[qo.start as usize..qo.data_end as usize]);
        bytes.extend_from_slice(&intact[end_start..]);
        fs::write(&path, &bytes).unwrap();
        let info = service_info(&path);
        assert_eq!(info.qo_count, 2, "{info:?}");
        assert!(!info.qo_present && info.qo_hybrid, "{info:?}");
        assert!(qo_entries(&path).is_none());
        // A preserving rebuild canonicalizes to exactly one.
        rebuild(&path, &ServicePlan::default()).unwrap();
        let info = service_info(&path);
        assert_eq!(info.qo_count, 1, "{info:?}");
        assert_eq!(info.locator_count, 1, "{info:?}");
        assert!(info.qo_present && !info.qo_hybrid, "{info:?}");
        assert!(qo_entries(&path).is_some());
        // Duplicate locator record in the main header: also a
        // hybrid, canonicalized by the same rebuild.
        let intact = fs::read(&path).unwrap();
        let s = scan(&path).unwrap();
        let mut dup_locator = Vec::new();
        {
            let mut record = Vec::new();
            crate::write_vint(&mut record, 1);
            crate::write_vint(&mut record, 0x0001);
            write_vint_padded(&mut record, s.info.qo_offset, 4);
            crate::write_vint(&mut dup_locator, record.len() as u64);
            dup_locator.extend_from_slice(&record);
        }
        let old_main_len = (s.main.data_end - s.main.start) as usize;
        let main = main_header(
            s.info.main_flags,
            None,
            &dup_locator,
            Some((4, s.info.qo_offset)),
            None,
        );
        let delta = main.len() as i64 - old_main_len as i64;
        let main = main_header(
            s.info.main_flags,
            None,
            &dup_locator,
            Some((4, (s.info.qo_offset as i64 + delta) as u64)),
            None,
        );
        let mut bytes = intact[..8].to_vec();
        bytes.extend_from_slice(&main);
        bytes.extend_from_slice(&intact[8 + old_main_len..]);
        fs::write(&path, &bytes).unwrap();
        let info = service_info(&path);
        assert_eq!(info.locator_count, 2, "{info:?}");
        assert!(!info.qo_present && info.qo_hybrid, "{info:?}");
        rebuild(&path, &ServicePlan::default()).unwrap();
        let info = service_info(&path);
        assert_eq!(info.locator_count, 1, "{info:?}");
        assert!(info.qo_present && !info.qo_hybrid, "{info:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn damaged_locator_and_undesignated_rr_are_hybrid() {
        let dir = crate::unique_temp_dir("rustrar-locator-damaged-test").unwrap();
        let payload: Vec<u8> =
            (0..2_000u32).map(|i| ((i * 11 + i / 5) % 251) as u8).collect();
        let path = synthetic_archive(&dir, "a.rar", &payload);
        rebuild(
            &path,
            &ServicePlan {
                qo: Some(false),
                rr: Some(Some(10)),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        let intact = fs::read(&path).unwrap();
        let s = scan(&path).unwrap();
        assert!(!s.info.rr_hybrid, "{:?}", s.info);
        let old_main_len = (s.main.data_end - s.main.start) as usize;
        // The RR block remains but no locator designates
        // it: a hybrid, not canonical recovery state.
        let main = main_header(s.info.main_flags, None, &[], None, None);
        let mut bytes = intact[..8].to_vec();
        bytes.extend_from_slice(&main);
        bytes.extend_from_slice(&intact[8 + old_main_len..]);
        fs::write(&path, &bytes).unwrap();
        let info = service_info(&path);
        assert_eq!(info.rr_count, 1, "{info:?}");
        assert!(info.rr_hybrid, "{info:?}");
        // A locator promising a quick-open offset it does
        // not carry is damaged service state, never cleanly
        // absent quick-open.
        let mut damaged = Vec::new();
        let record = [1u8, 0x0001];
        crate::write_vint(&mut damaged, record.len() as u64);
        damaged.extend_from_slice(&record);
        let main = main_header(s.info.main_flags, None, &damaged, None, None);
        let mut bytes = intact[..8].to_vec();
        bytes.extend_from_slice(&main);
        bytes.extend_from_slice(&intact[8 + old_main_len..]);
        fs::write(&path, &bytes).unwrap();
        let info = service_info(&path);
        assert!(info.qo_hybrid && !info.qo_present, "{info:?}");
        assert!(info.rr_hybrid, "{info:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_rr_and_cmt_are_hybrid_then_canonicalized() {
        let dir = crate::unique_temp_dir("rustrar-rr-cmt-hybrid-test").unwrap();
        let payload: Vec<u8> =
            (0..2_000u32).map(|i| ((i * 17 + i / 7) % 251) as u8).collect();
        let path = synthetic_archive(&dir, "a.rar", &payload);
        rebuild(
            &path,
            &ServicePlan {
                qo: Some(false),
                rr: Some(Some(10)),
                comment: Some(Some("last comment".to_string())),
                lock: None,
            },
        )
        .unwrap();
        let intact = fs::read(&path).unwrap();
        let s = scan(&path).unwrap();
        assert_eq!(s.info.rr_count, 1, "{:?}", s.info);
        assert!(!s.info.rr_hybrid, "{:?}", s.info);
        assert_eq!(s.info.cmt_count, 1, "{:?}", s.info);
        let rr = s
            .blocks
            .iter()
            .find(|b| b.htype == 3 && b.name.as_deref() == Some("RR"))
            .unwrap()
            .clone();
        let end_start = s.end.as_ref().unwrap().start as usize;
        // Duplicate RR block and an earlier duplicate
        // comment spliced in: hybrids, never canonical
        // service state, and native repair must not vouch
        // for a verbatim copy of either.
        let mut bytes = intact[..end_start].to_vec();
        bytes.extend_from_slice(&intact[rr.start as usize..rr.data_end as usize]);
        bytes.extend_from_slice(&crate::rar5_service_header(
            "CMT",
            b"earlier comment",
        ));
        bytes.extend_from_slice(&intact[end_start..]);
        fs::write(&path, &bytes).unwrap();
        let info = service_info(&path);
        assert_eq!(info.rr_count, 2, "{info:?}");
        assert!(info.rr_hybrid, "{info:?}");
        assert_eq!(info.cmt_count, 2, "{info:?}");
        let repaired = dir.join("fixed.rar");
        assert!(repair_rr(&path, &repaired).unwrap().is_none());
        // A preserving rebuild canonicalizes both: one RR
        // at the same percent, and the last comment (the
        // spliced one is last in block order here, so it
        // is the surviving comment).
        rebuild(&path, &ServicePlan::default()).unwrap();
        let info = service_info(&path);
        assert_eq!(info.rr_count, 1, "{info:?}");
        assert!(!info.rr_hybrid, "{info:?}");
        assert_eq!(info.rr_percent, Some(10), "{info:?}");
        assert_eq!(info.cmt_count, 1, "{info:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_rr_percent_refuses_preserving_rebuild() {
        let dir = crate::unique_temp_dir("rustrar-rr-invalid-percent-test").unwrap();
        let payload: Vec<u8> =
            (0..2_000u32).map(|i| ((i * 19 + i / 5) % 251) as u8).collect();
        let path = synthetic_archive(&dir, "a.rar", &payload);
        rebuild(
            &path,
            &ServicePlan {
                qo: Some(false),
                rr: Some(Some(10)),
                comment: None,
                lock: None,
            },
        )
        .unwrap();
        let intact = fs::read(&path).unwrap();
        let s = scan(&path).unwrap();
        let rr = s
            .blocks
            .iter()
            .find(|b| b.htype == 3 && b.name.as_deref() == Some("RR"))
            .unwrap()
            .clone();
        // 0, past the cap, and a value that would wrap u32
        // into a valid-looking percent: all untrusted.
        for pct in [0u64, 1001, (1u64 << 32) + 5] {
            let mut extra = Vec::new();
            let mut record = Vec::new();
            crate::write_vint(&mut record, 7);
            crate::write_vint(&mut record, pct);
            crate::write_vint(&mut extra, record.len() as u64);
            extra.extend_from_slice(&record);
            let header =
                service_header("RR", rr.data_end - rr.header_end, &extra, true);
            let mut bytes = intact[..rr.start as usize].to_vec();
            bytes.extend_from_slice(&header);
            bytes.extend_from_slice(&intact[rr.header_end as usize..]);
            fs::write(&path, &bytes).unwrap();
            let reported = service_info(&path).rr_percent.unwrap();
            assert!(!(1..=1000).contains(&reported), "pct {pct} reported {reported}");
            // Preserving rebuild refuses and leaves the file
            // byte-identical; explicit removal still works.
            assert!(rebuild(&path, &ServicePlan::default()).is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes);
            rebuild(
                &path,
                &ServicePlan {
                    qo: None,
                    rr: Some(None),
                    comment: None,
                    lock: None,
                },
            )
            .unwrap();
            assert_eq!(service_info(&path).rr_percent, None);
            fs::write(&path, &intact).unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dead_locator_fake_end_anchor_is_not_native_rr() {
        let dir = crate::unique_temp_dir("rustrar-rr-fake-anchor-test").unwrap();
        let probe = synthetic_archive(&dir, "probe.rar", &vec![0u8; 8_000]);
        let start = payload_start(&probe);
        let fake = fake_rr_record(start + 100, 10);
        let mut payload = vec![0u8; 8_000];
        payload[100..100 + fake.len()].copy_from_slice(&fake);
        // End-shaped block right after the fake record area,
        // with a bad header CRC and more file data after it.
        let mut end_body = Vec::new();
        crate::write_vint(&mut end_body, 0);
        let mut fake_end = crate::rar5_block(5, 0, None, None, &end_body);
        fake_end[0] ^= 0xff;
        let at = 100 + fake.len();
        payload[at..at + fake_end.len()].copy_from_slice(&fake_end);
        let path = synthetic_archive(&dir, "fake.rar", &payload);
        let mut damaged = fs::read(&path).unwrap();
        damaged[8] ^= 0xff; // main header CRC: dead locator path
        fs::write(&path, &damaged).unwrap();
        assert!(!has_native_rr(&path));
        assert!(repair_rr(&path, &dir.join("fixed.rar")).unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn qo_data_rejects_tampering() {
        let header = crate::rar5_block(2, 0x0002, None, Some(0), &[0, 0, 0, 0, 1, 1, b'x']);
        let data = build_qo_data(&[(100, header)], 500);
        assert!(parse_qo_data(&data, 500).is_some());
        let mut bad = data.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(parse_qo_data(&bad, 500).is_none());
    }
}
