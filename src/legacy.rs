//! Unpack-only legacy archive formats: CAB, ARJ, LZH/LZ, UUE,
//! compress (.Z) and ISO 9660 (Joliet / Rock Ridge).
//!
//! These formats are read-only here, matching the original's
//! unpack-only support. Every parser is a real decoder,
//! including CAB Quantum and the old LZH methods -lh1-
//! (dynamic Huffman), -lh2- (dynamic Huffman + dynamic
//! position tree) and -lh3- (early static Huffman blocks);
//! a compression method we cannot decode is a clear error,
//! never a silent empty success. Also hosts the Deflate64
//! decoder (ZIP method 9), which is not a legacy container but
//! shares the Huffman machinery.
//!
//! Wiring status: dispatched by the application as
//! `Format::Legacy(kind)` — list/extract/test/info/hash and
//! entry copy route here from CLI and both GUIs. Unpack-only:
//! update/delete/rename refuse clearly. Deflate64 (ZIP method
//! 9) is dispatched separately in the ZIP paths.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Cab,
    Arj,
    Lzh,
    Uue,
    Z,
    Iso,
    Udf,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Cab => "CAB",
            Kind::Arj => "ARJ",
            Kind::Lzh => "LZH",
            Kind::Uue => "UUE",
            Kind::Z => "Z",
            Kind::Iso => "ISO",
            Kind::Udf => "UDF",
        }
    }
}

#[derive(Clone, Debug)]
pub struct LegacyEntry {
    pub name: String,
    pub size: u64,
    pub packed: Option<u64>,
    pub is_dir: bool,
    pub mtime: i64,
    pub crc: Option<u32>,
    pub mode: u32,
    pub link_target: Option<String>,
}

impl LegacyEntry {
    fn file(name: String, size: u64) -> Self {
        Self {
            name,
            size,
            packed: None,
            is_dir: false,
            mtime: 0,
            crc: None,
            mode: 0o100644,
            link_target: None,
        }
    }
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn corrupt(kind: Kind, what: &str) -> io::Error {
    let lower = what.to_ascii_lowercase();
    if (lower.contains("crc") || lower.contains("checksum")) && !lower.contains("header") {
        crate::bad_checksum(format!("corrupt {} archive: {what}", kind.label()))
    } else {
        crate::bad_archive(format!("corrupt {} archive: {what}", kind.label()))
    }
}

// ---- shared helpers ----

fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *slot = c;
    }
    table
}

struct Crc32 {
    state: u32,
    table: [u32; 256],
}

impl Crc32 {
    fn new() -> Self {
        Self { state: 0xFFFF_FFFF, table: crc32_table() }
    }
    fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.state = self.table[((self.state ^ b as u32) & 0xff) as usize] ^ (self.state >> 8);
        }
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

/// LHA CRC-16 (reflected polynomial 0xA001, init 0).
fn crc16_lha_update(mut crc: u16, data: &[u8]) -> u16 {
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xA001 } else { crc >> 1 };
        }
    }
    crc
}

fn civil_to_unix(y: i64, m: i64, d: i64, hh: i64, mm: i64, ss: i64) -> i64 {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return 0;
    }
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + hh * 3600 + mm * 60 + ss
}

fn dos_to_unix(time: u16, date: u16) -> i64 {
    if date == 0 {
        return 0;
    }
    civil_to_unix(
        ((date >> 9) & 0x7f) as i64 + 1980,
        ((date >> 5) & 0xf) as i64,
        (date & 0x1f) as i64,
        ((time >> 11) & 0x1f) as i64,
        ((time >> 5) & 0x3f) as i64,
        ((time & 0x1f) * 2) as i64,
    )
}

/// Decode an archive name: UTF-8 when valid, else Latin-1 (the
/// legacy 8-bit names in these formats never become U+FFFD soup).
fn decode_name(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    }
}

fn read_at(file: &mut File, pos: u64, buf: &mut [u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(pos))?;
    file.read_exact(buf)
}

fn u16le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}
fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Writer that discards `skip` bytes then forwards at most `take`
/// bytes (a file's slice of a CAB folder stream), counting all
/// bytes seen so truncation is detectable.
struct SkipTake<'a> {
    out: &'a mut dyn Write,
    skip: u64,
    take: u64,
    seen: u64,
    written: u64,
}

impl<'a> SkipTake<'a> {
    fn new(out: &'a mut dyn Write, skip: u64, take: u64) -> Self {
        Self { out, skip, take, seen: 0, written: 0 }
    }
}

impl Write for SkipTake<'_> {
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        let total = buf.len();
        self.seen += total as u64;
        if self.skip > 0 {
            let n = (self.skip.min(buf.len() as u64)) as usize;
            self.skip -= n as u64;
            buf = &buf[n..];
        }
        if !buf.is_empty() && self.written < self.take {
            let n = ((self.take - self.written).min(buf.len() as u64)) as usize;
            self.out.write_all(&buf[..n])?;
            self.written += n as u64;
        }
        Ok(total)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Canonical Huffman decoder (MSB-first codes), puff-style.
struct Huffman {
    counts: [u16; 17],
    symbols: Vec<u16>,
    single: Option<u16>,
}

impl Huffman {
    fn from_lengths(lengths: &[u8]) -> io::Result<Self> {
        let mut counts = [0u16; 17];
        for &l in lengths {
            if l > 16 {
                return Err(bad("Huffman code length over 16"));
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        // Over-subscription check (incomplete trees are tolerated:
        // LZH/LZX encoders emit them).
        let mut left: i32 = 1;
        for len in 1..17 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(bad("over-subscribed Huffman tree"));
            }
        }
        let mut offsets = [0u16; 17];
        for len in 1..16 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0u16; lengths.iter().filter(|&&l| l != 0).count()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offsets[l as usize] as usize] = sym as u16;
                offsets[l as usize] += 1;
            }
        }
        Ok(Self { counts, symbols, single: None })
    }

    /// LZH "n == 0" tree: one symbol, decoded consuming no bits.
    fn single(sym: u16) -> Self {
        Self { counts: [0; 17], symbols: Vec::new(), single: Some(sym) }
    }

    fn decode(&self, next_bit: &mut dyn FnMut() -> io::Result<u32>) -> io::Result<u16> {
        if let Some(sym) = self.single {
            return Ok(sym);
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..17 {
            code = (code << 1) | next_bit()? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(bad("invalid Huffman code"))
    }
}

/// MSB-first bit reader over a byte stream (LZH).
struct BitReaderMsb<R: Read> {
    inner: R,
    buf: u32,
    bits: u32,
    eof: bool,
    bytes_read: u64,
}

impl<R: Read> BitReaderMsb<R> {
    fn new(inner: R) -> Self {
        Self { inner, buf: 0, bits: 0, eof: false, bytes_read: 0 }
    }
    /// Bytes the decoded stream actually occupies, rounded
    /// up to the byte holding its last bit. Bytes past
    /// this inside a declared compressed size are not
    /// part of the stream, however the size field counts
    /// them.
    fn consumed_ceil(&self) -> u64 {
        if self.eof {
            return self.bytes_read;
        }
        (self.bytes_read * 8 - self.bits as u64).div_ceil(8)
    }
    fn getbits(&mut self, n: u32) -> io::Result<u32> {
        while self.bits < n {
            let mut b = [0u8; 1];
            match self.inner.read(&mut b)? {
                0 => {
                    self.eof = true;
                    // Zero padding past EOF, like the original
                    // decoders; callers verify output size/CRC.
                    self.buf <<= 8;
                    self.bits += 8;
                }
                _ => {
                    self.bytes_read += 1;
                    self.buf = (self.buf << 8) | b[0] as u32;
                    self.bits += 8;
                }
            }
        }
        self.bits -= n;
        let value = (self.buf >> self.bits) & ((1u32 << n) - 1);
        // Drop the consumed bits: leaving them in buf makes
        // the next refill shift them back into the window.
        self.buf &= (1u32 << self.bits) - 1;
        Ok(value)
    }
    fn getbit(&mut self) -> io::Result<u32> {
        self.getbits(1)
    }
}

/// LZX bit reader: bits are consumed MSB-first from 16-bit
/// little-endian words. The compressed bytes are pulled from
/// `inner` as they are needed, so a folder of any size decodes
/// in bounded memory; `stream_len` is the declared compressed
/// size the pull is measured against. Bytes past the end read
/// as zero, like the original decoder; the caller bounds the
/// overrun through the expected output size and `exhausted`.
struct BitReaderLzx<R: Read> {
    inner: R,
    stream_len: u64,
    /// Logical byte position, counting bytes already loaded
    /// into the bit buffer and zero padding loaded past the
    /// end of the stream.
    pos: u64,
    buf: u32,
    bits: u32,
    /// First pull error, surfaced by the caller at the next
    /// check point; bit reads themselves stay infallible.
    error: Option<io::Error>,
}

impl<R: Read> BitReaderLzx<R> {
    fn new(inner: R, stream_len: u64) -> Self {
        Self { inner, stream_len, pos: 0, buf: 0, bits: 0, error: None }
    }
    fn take_error(&mut self) -> io::Result<()> {
        match self.error.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    /// One stream byte at the logical position, zero past the
    /// declared end. Advances the position by one.
    fn next_byte(&mut self) -> u8 {
        let at = self.pos;
        self.pos += 1;
        if at >= self.stream_len || self.error.is_some() {
            return 0;
        }
        let mut b = [0u8; 1];
        match self.inner.read(&mut b) {
            Ok(1) => b[0],
            Ok(_) => {
                self.error =
                    Some(corrupt(Kind::Cab, "truncated LZX stream"));
                0
            }
            Err(e) => {
                self.error = Some(e);
                0
            }
        }
    }
    fn fill(&mut self) {
        while self.bits <= 16 {
            let lo = self.next_byte() as u32;
            let hi = self.next_byte() as u32;
            self.buf |= (lo | (hi << 8)) << (16 - self.bits);
            self.bits += 16;
        }
    }
    fn read(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.fill();
        let v = self.buf >> (32 - n);
        self.buf <<= n;
        self.bits -= n;
        v
    }
    /// Discard bits up to the next 16-bit boundary (uncompressed
    /// LZX blocks are byte aligned this way). A whole buffered
    /// word stays buffered: it belongs to the raw data, and
    /// `read_raw` drains it first, in original byte order.
    fn align16(&mut self) {
        let drop = self.bits % 16;
        self.buf <<= drop;
        self.bits -= drop;
        debug_assert!(self.bits == 0 || self.bits == 16);
    }
    /// Read raw bytes after `align16`. An odd length consumes
    /// one pad byte past the data; that byte is returned so
    /// the caller can judge its content.
    fn read_raw(&mut self, out: &mut [u8]) -> io::Result<Option<u8>> {
        debug_assert!(self.bits == 0 || self.bits == 16);
        if self.pos - (self.bits / 8) as u64 + out.len() as u64
            > self.stream_len
        {
            return Err(bad("truncated LZX uncompressed block"));
        }
        let mut done = 0;
        if self.bits == 16 {
            // The buffered word in original byte order:
            // low byte first, then high byte.
            let word = self.buf >> 16;
            self.buf = 0;
            self.bits = 0;
            if done < out.len() {
                out[done] = (word & 0xff) as u8;
                done += 1;
            }
            if done < out.len() {
                out[done] = (word >> 8) as u8;
                done += 1;
            } else if out.len() % 2 == 1 {
                // The high byte is the odd length's pad byte.
                self.take_error()?;
                return Ok(Some((word >> 8) as u8));
            }
        }
        while done < out.len() {
            out[done] = self.next_byte();
            done += 1;
        }
        self.take_error()?;
        if out.len() % 2 == 1 {
            // Padded to an even boundary; a pad position past
            // the declared stream carries no byte to judge.
            let pad_at = self.pos;
            let pad = self.next_byte();
            self.take_error()?;
            return Ok((pad_at < self.stream_len).then_some(pad));
        }
        Ok(None)
    }
    fn exhausted(&self) -> bool {
        self.pos >= self.stream_len + 2 && self.bits == 0
    }
    /// Bytes the decoded stream occupies, rounded up to the
    /// byte holding its last bit.
    fn consumed_ceil(&self) -> u64 {
        let loaded_bits = self.pos.min(self.stream_len) * 8;
        let consumed_bits = loaded_bits.saturating_sub(self.bits as u64);
        consumed_bits.div_ceil(8).min(self.stream_len)
    }
    /// True when a buffered bit past the consumed length is
    /// set: nonzero content the stream never accounted for.
    /// Bits inside the last consumed byte are alignment
    /// padding and do not count.
    fn buffered_trailing_nonzero(&self) -> bool {
        let loaded_bits = self.pos.min(self.stream_len) * 8;
        let consumed_bits = loaded_bits.saturating_sub(self.bits as u64);
        let skip = self.consumed_ceil() * 8 - consumed_bits;
        if skip >= self.bits as u64 {
            return false;
        }
        // The buffered bits sit at the top of `buf`; drop the
        // `skip` padding bits and test what remains.
        (self.buf << skip) != 0
    }
    /// Drain the rest of the stream, pulling every remaining
    /// byte through the source (so per-block checksums in the
    /// source still validate). With `strict`, any nonzero
    /// byte past the consumed length is an error.
    fn drain_rest(&mut self, strict: bool) -> io::Result<()> {
        if strict && self.buffered_trailing_nonzero() {
            return Err(corrupt(
                Kind::Cab,
                "LZX folder carries data past the compressed stream",
            ));
        }
        // Bytes already loaded into the bit buffer were
        // judged above; the rest is still in the source.
        let mut remaining = self.stream_len.saturating_sub(self.pos);
        let mut chunk = [0u8; 8192];
        while remaining > 0 {
            let want = remaining.min(chunk.len() as u64) as usize;
            let n = self.inner.read(&mut chunk[..want])?;
            if n == 0 {
                return Err(corrupt(Kind::Cab, "truncated LZX stream"));
            }
            if strict && chunk[..n].iter().any(|b| *b != 0) {
                return Err(corrupt(
                    Kind::Cab,
                    "LZX folder carries data past the compressed stream",
                ));
            }
            remaining -= n as u64;
        }
        Ok(())
    }
}

// ---- Deflate64 (ZIP method 9, "enhanced deflate") ----
//
// Like RFC 1951 deflate, with a 64 KiB window: distance codes
// 30 and 31 exist (bases 32769 and 49153, 14 extra bits, max
// distance 65536), length code 284 covers 227..=258 (5 extra
// bits) and length code 285 is followed by 16 extra bits with
// length = 3 + extra (max match 65538). Block framing, stored
// blocks, fixed trees and the dynamic header are unchanged.

struct BitReaderLsb<R: Read> {
    inner: R,
    buf: u32,
    cnt: u32,
    bytes_read: u64,
}

impl<R: Read> BitReaderLsb<R> {
    fn new(inner: R) -> Self {
        Self { inner, buf: 0, cnt: 0, bytes_read: 0 }
    }
    /// Bytes the decoded stream occupies, rounded up to
    /// the byte holding its last bit.
    fn consumed_ceil(&self) -> u64 {
        (self.bytes_read * 8 - self.cnt as u64).div_ceil(8)
    }
    fn bits(&mut self, n: u32) -> io::Result<u32> {
        while self.cnt < n {
            let mut b = [0u8; 1];
            if self.inner.read(&mut b)? == 0 {
                return Err(bad("truncated Deflate64 stream"));
            }
            self.bytes_read += 1;
            self.buf |= (b[0] as u32) << self.cnt;
            self.cnt += 8;
        }
        let v = if n == 32 { self.buf } else { self.buf & ((1u32 << n) - 1) };
        self.buf >>= n;
        self.cnt -= n;
        Ok(v)
    }
    fn align_byte(&mut self) {
        let drop = self.cnt % 8;
        self.buf >>= drop;
        self.cnt -= drop;
    }
    /// Read bytes at a byte boundary (stored block payload),
    /// draining buffered whole bytes first.
    fn read_aligned(&mut self, out: &mut [u8]) -> io::Result<usize> {
        debug_assert_eq!(self.cnt % 8, 0);
        let mut done = 0;
        while done < out.len() && self.cnt >= 8 {
            out[done] = (self.buf & 0xff) as u8;
            self.buf >>= 8;
            self.cnt -= 8;
            done += 1;
        }
        if done < out.len() {
            let n = self.inner.read(&mut out[done..])?;
            self.bytes_read += n as u64;
            done += n;
        }
        Ok(done)
    }
}

/// Canonical Huffman decoder for deflate-family streams. Codes
/// are read bit by bit, most-significant bit first, matching
/// how they are packed into the LSB-first stream.
struct DeflateHuffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
    /// Exactly one coded symbol: its code must be all zero
    /// bits (the one-distance-code case).
    single: Option<(u16, u8)>,
}

impl DeflateHuffman {
    fn from_lengths(lengths: &[u8]) -> io::Result<Self> {
        let mut counts = [0u16; 16];
        let mut nonzero = 0usize;
        let mut last = (0u16, 0u8);
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 15 {
                return Err(bad("Deflate64 Huffman code length over 15"));
            }
            counts[l as usize] += 1;
            if l != 0 {
                nonzero += 1;
                last = (sym as u16, l);
            }
        }
        counts[0] = 0;
        // Over-subscription is corrupt; incompleteness is
        // tolerated (encoders emit it for the distance tree).
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(bad("over-subscribed Deflate64 Huffman tree"));
            }
        }
        if nonzero == 1 {
            return Ok(Self { counts, symbols: Vec::new(), single: Some(last) });
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0u16; nonzero];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offsets[l as usize] as usize] = sym as u16;
                offsets[l as usize] += 1;
            }
        }
        Ok(Self { counts, symbols, single: None })
    }

    fn decode<R: Read>(&self, br: &mut BitReaderLsb<R>) -> io::Result<u16> {
        if let Some((sym, len)) = self.single {
            if br.bits(len as u32)? != 0 {
                return Err(bad("invalid Deflate64 Huffman code"));
            }
            return Ok(sym);
        }
        if self.symbols.is_empty() {
            return Err(bad("Deflate64 stream uses a missing Huffman tree"));
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code = (code << 1) | br.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(bad("invalid Deflate64 Huffman code"))
    }
}

const DEFLATE64_LEN_BASE: [u32; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 3,
];
const DEFLATE64_LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16,
];
const DEFLATE64_DIST_BASE: [u32; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153,
];
const DEFLATE64_DIST_EXTRA: [u32; 32] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14,
];

enum Deflate64State {
    Header,
    Stored(u32),
    Compressed { lit: DeflateHuffman, dist: DeflateHuffman },
    Done,
}

/// Streaming Deflate64 decoder (ZIP compression method 9).
/// Memory is bounded: a 64 KiB window plus one pending match
/// (at most 65538 bytes).
pub struct Deflate64Decoder<R: Read> {
    /// True: Deflate64 length/distance extensions. False:
    /// plain RFC 1951 deflate with a preset window (MSZIP).
    enhanced: bool,
    br: BitReaderLsb<R>,
    window: Vec<u8>,
    wpos: usize,
    produced: u64,
    pending: Vec<u8>,
    pending_pos: usize,
    state: Deflate64State,
    final_block: bool,
    failed: Option<String>,
}

impl<R: Read> Deflate64Decoder<R> {
    pub fn new(inner: R) -> Self {
        Self {
            enhanced: true,
            br: BitReaderLsb::new(inner),
            window: vec![0u8; 65536],
            wpos: 0,
            produced: 0,
            pending: Vec::new(),
            pending_pos: 0,
            state: Deflate64State::Header,
            final_block: false,
            failed: None,
        }
    }

    /// Plain deflate with a preset dictionary (CAB MSZIP
    /// blocks carry the previous 32 KiB as history). The
    /// bundled flate2 backend has no set_dictionary, and this
    /// decoder already has the window machinery.
    pub(crate) fn plain_with_history(inner: R, history: &[u8]) -> Self {
        let mut dec = Self::new(inner);
        dec.enhanced = false;
        let tail = &history[history.len().saturating_sub(65536)..];
        dec.window[..tail.len()].copy_from_slice(tail);
        dec.wpos = tail.len() & 0xFFFF;
        dec.produced = tail.len() as u64;
        dec
    }

    /// Bytes the stream occupies once it has decoded to
    /// its end, rounded up to the byte holding its last
    /// bit.
    fn consumed_ceil(&self) -> u64 {
        self.br.consumed_ceil()
    }

    fn push_byte(&mut self, b: u8) {
        self.window[self.wpos] = b;
        self.wpos = (self.wpos + 1) & 0xFFFF;
        self.pending.push(b);
        self.produced += 1;
    }

    fn dynamic_trees(&mut self) -> io::Result<(DeflateHuffman, DeflateHuffman)> {
        let hlit = self.br.bits(5)? as usize + 257;
        if hlit > 286 {
            return Err(bad("corrupt Deflate64 dynamic header (HLIT)"));
        }
        let hdist = self.br.bits(5)? as usize + 1;
        let hclen = self.br.bits(4)? as usize + 4;
        const ORDER: [usize; 19] = [
            16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
        ];
        let mut clen = [0u8; 19];
        for &idx in &ORDER[..hclen] {
            clen[idx] = self.br.bits(3)? as u8;
        }
        let ctree = DeflateHuffman::from_lengths(&clen)?;
        let total = hlit + hdist;
        let mut lengths = vec![0u8; total];
        let mut i = 0usize;
        while i < total {
            let sym = ctree.decode(&mut self.br)?;
            match sym {
                0..=15 => {
                    lengths[i] = sym as u8;
                    i += 1;
                }
                16 => {
                    if i == 0 {
                        return Err(bad("corrupt Deflate64 dynamic header (repeat)"));
                    }
                    let prev = lengths[i - 1];
                    let rep = 3 + self.br.bits(2)? as usize;
                    if i + rep > total {
                        return Err(bad("corrupt Deflate64 dynamic header (overflow)"));
                    }
                    lengths[i..i + rep].fill(prev);
                    i += rep;
                }
                17 => {
                    let rep = 3 + self.br.bits(3)? as usize;
                    if i + rep > total {
                        return Err(bad("corrupt Deflate64 dynamic header (overflow)"));
                    }
                    i += rep;
                }
                18 => {
                    let rep = 11 + self.br.bits(7)? as usize;
                    if i + rep > total {
                        return Err(bad("corrupt Deflate64 dynamic header (overflow)"));
                    }
                    i += rep;
                }
                _ => return Err(bad("corrupt Deflate64 dynamic header (symbol)")),
            }
        }
        if lengths[256] == 0 {
            return Err(bad("corrupt Deflate64 dynamic header (no end code)"));
        }
        let lit = DeflateHuffman::from_lengths(&lengths[..hlit])?;
        let dist = DeflateHuffman::from_lengths(&lengths[hlit..])?;
        Ok((lit, dist))
    }

    /// Decode until `pending` holds output, the stream ends,
    /// or an error occurs.
    fn fill(&mut self) -> io::Result<()> {
        loop {
            match &mut self.state {
                Deflate64State::Done => return Ok(()),
                Deflate64State::Header => {
                    self.final_block = self.br.bits(1)? != 0;
                    match self.br.bits(2)? {
                        0 => {
                            self.br.align_byte();
                            let len = self.br.bits(16)?;
                            let nlen = self.br.bits(16)?;
                            if len != (!nlen & 0xFFFF) {
                                return Err(bad("corrupt Deflate64 stored block length"));
                            }
                            self.state = Deflate64State::Stored(len);
                        }
                        1 => {
                            let mut lit_len = [0u8; 288];
                            lit_len[..144].fill(8);
                            lit_len[144..256].fill(9);
                            lit_len[256..280].fill(7);
                            lit_len[280..].fill(8);
                            let lit = DeflateHuffman::from_lengths(&lit_len)?;
                            let dist = DeflateHuffman::from_lengths(&[5u8; 32])?;
                            self.state = Deflate64State::Compressed { lit, dist };
                        }
                        2 => {
                            let (lit, dist) = self.dynamic_trees()?;
                            self.state = Deflate64State::Compressed { lit, dist };
                        }
                        _ => return Err(bad("corrupt Deflate64 block type")),
                    }
                }
                Deflate64State::Stored(remaining) => {
                    if *remaining == 0 {
                        self.state = if self.final_block {
                            Deflate64State::Done
                        } else {
                            Deflate64State::Header
                        };
                        continue;
                    }
                    let want = (*remaining).min(8192) as usize;
                    let start = self.pending.len();
                    self.pending.resize(start + want, 0);
                    let n = self.br.read_aligned(&mut self.pending[start..])?;
                    self.pending.truncate(start + n);
                    if n == 0 {
                        return Err(bad("truncated Deflate64 stored block"));
                    }
                    for i in start..start + n {
                        let b = self.pending[i];
                        self.window[self.wpos] = b;
                        self.wpos = (self.wpos + 1) & 0xFFFF;
                    }
                    self.produced += n as u64;
                    if let Deflate64State::Stored(remaining) = &mut self.state {
                        *remaining -= n as u32;
                    }
                    return Ok(());
                }
                Deflate64State::Compressed { .. } => {
                    // Take the trees out to satisfy the borrow
                    // checker while mutating the window.
                    let state = std::mem::replace(&mut self.state, Deflate64State::Header);
                    let Deflate64State::Compressed { lit, dist } = state else {
                        unreachable!()
                    };
                    let result = self.decode_symbol(&lit, &dist);
                    match result {
                        Ok(true) => {
                            // End of block.
                            self.state = if self.final_block {
                                Deflate64State::Done
                            } else {
                                Deflate64State::Header
                            };
                            if self.pending.is_empty() {
                                continue;
                            }
                            return Ok(());
                        }
                        Ok(false) => {
                            self.state = Deflate64State::Compressed { lit, dist };
                            return Ok(());
                        }
                        Err(e) => {
                            self.state = Deflate64State::Done;
                            return Err(e);
                        }
                    }
                }
            }
        }
    }

    /// Decode one literal or match. Returns true at end of block.
    fn decode_symbol(
        &mut self,
        lit: &DeflateHuffman,
        dist_tree: &DeflateHuffman,
    ) -> io::Result<bool> {
        let sym = lit.decode(&mut self.br)?;
        if sym < 256 {
            self.push_byte(sym as u8);
            return Ok(false);
        }
        if sym == 256 {
            return Ok(true);
        }
        if sym > 285 {
            return Err(bad("corrupt Deflate64 length symbol"));
        }
        let idx = (sym - 257) as usize;
        let length = if self.enhanced {
            DEFLATE64_LEN_BASE[idx] + self.br.bits(DEFLATE64_LEN_EXTRA[idx])?
        } else if sym == 285 {
            258
        } else {
            DEFLATE64_LEN_BASE[idx] + self.br.bits(DEFLATE64_LEN_EXTRA[idx])?
        };
        let dsym = dist_tree.decode(&mut self.br)?;
        if dsym > if self.enhanced { 31 } else { 29 } {
            return Err(bad("corrupt Deflate64 distance symbol"));
        }
        let dist = DEFLATE64_DIST_BASE[dsym as usize]
            + self.br.bits(DEFLATE64_DIST_EXTRA[dsym as usize])?;
        if dist as u64 > self.produced.min(65536) {
            return Err(bad("corrupt Deflate64 distance too far back"));
        }
        for _ in 0..length {
            let b = self.window[(self.wpos + 65536 - dist as usize) & 0xFFFF];
            self.push_byte(b);
        }
        Ok(false)
    }
}

impl<R: Read> Read for Deflate64Decoder<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if let Some(msg) = &self.failed {
            return Err(bad(msg.clone()));
        }
        if self.pending_pos >= self.pending.len() {
            self.pending.clear();
            self.pending_pos = 0;
            if let Err(e) = self.fill() {
                self.failed = Some(e.to_string());
                return Err(e);
            }
            if self.pending.is_empty() {
                return Ok(0);
            }
        }
        let n = (self.pending.len() - self.pending_pos).min(out.len());
        out[..n].copy_from_slice(&self.pending[self.pending_pos..self.pending_pos + n]);
        self.pending_pos += n;
        Ok(n)
    }
}

// ---- content sniffing ----

fn is_lzh_method(m: &[u8]) -> bool {
    m.len() == 5
        && m[0] == b'-'
        && m[4] == b'-'
        && matches!(
            &m[1..4],
            b"lh0" | b"lh1" | b"lh2" | b"lh3" | b"lh4" | b"lh5" | b"lh6" | b"lh7" | b"lhd"
                | b"lzs" | b"lz4" | b"lz5" | b"lhx" | b"pm0" | b"pm1" | b"pm2"
        )
}

/// Sniff a legacy format from content first, extension second.
/// `head` is the first bytes of the file (up to 8). Returns None
/// when nothing matches; a matched-but-corrupt file is reported
/// by the parser, not hidden here.
pub fn sniff(path: &Path, head: &[u8]) -> Option<Kind> {
    if head.starts_with(b"MSCF") {
        return Some(Kind::Cab);
    }
    if head.len() >= 3 && head[0] == 0x1f && head[1] == 0x9d {
        let maxbits = head[2] & 0x1f;
        if (9..=16).contains(&maxbits) {
            return Some(Kind::Z);
        }
    }
    if head.len() >= 7 && is_lzh_method(&head[2..7]) {
        return Some(Kind::Lzh);
    }
    if head.starts_with(&[0x60, 0xea]) {
        return Some(Kind::Arj);
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    let ext = name.rsplit('.').next().unwrap_or("");
    // UDF: volume recognition sequence (BEA01/NSR02/NSR03)
    // at sector 16+. A hybrid ISO/UDF image keeps the ISO
    // 9660 tree (existing behaviour); UDF-only images and
    // .udf files route to the UDF reader.
    if ext == "udf" || (is_udf(path) && !is_iso(path)) {
        return Some(Kind::Udf);
    }
    // ISO 9660: 'CD001' at sector 16 + 1.
    if ext == "iso" || ext == "img" || is_iso(path) {
        if is_iso(path) {
            return Some(Kind::Iso);
        }
        if ext == "iso" {
            return Some(Kind::Iso); // parser reports the damage
        }
    }
    if matches!(ext, "arj" | "a01") && arj_offset(path).is_some() {
        return Some(Kind::Arj); // self-extracting prefix
    }
    if uue_begin_offset(path, if matches!(ext, "uue" | "uu") { 1 << 20 } else { 1 << 16 })
        .is_some()
    {
        return Some(Kind::Uue);
    }
    match ext {
        "cab" => Some(Kind::Cab),
        "arj" | "a01" => Some(Kind::Arj),
        "lzh" | "lha" | "lzs" | "lz" => Some(Kind::Lzh),
        "uue" | "uu" => Some(Kind::Uue),
        "z" => Some(Kind::Z),
        _ => None,
    }
}

/// Volume recognition descriptors in the sector 16 area:
/// the identifiers present, in sector order. The sequence
/// area is scanned whole rather than stopping at the
/// first descriptor that does not fit one expected order:
/// a hybrid image interleaves ISO 9660 descriptors with
/// the UDF recognition sequence, and the sequence may sit
/// behind a longer ISO descriptor run or a terminator.
/// Stopping early would miss the UDF tree of such an
/// image and let a whole-image operation drop it.
/// One volume descriptor at a sector start: its type
/// byte and identifier, when the sector carries a
/// descriptor claim at all.
fn descriptor_at(file: &mut File, sector: u64) -> Option<(u8, [u8; 5])> {
    let mut buf = [0u8; 7];
    read_at(file, sector * 2048, &mut buf).ok()?;
    if buf[6] != 1 {
        return None;
    }
    let id: [u8; 5] = buf[1..6].try_into().unwrap();
    let known = match &id {
        b"CD001" => matches!(buf[0], 0 | 1 | 2 | 3 | 255),
        b"BEA01" | b"NSR02" | b"NSR03" | b"TEA01" | b"BOOT2" | b"CDW02" => {
            buf[0] == 0
        }
        _ => false,
    };
    known.then_some((buf[0], id))
}

/// The contiguous descriptor sequence from sector 16:
/// every descriptor sector until the first sector that
/// carries no descriptor claim, terminators included.
/// A fixed sector cap would miss a second tree behind
/// a longer descriptor run; scanning into the data
/// area would judge file data as descriptors. The
/// sequence is bounded, and a sequence past the bound
/// is unjudged: callers fail closed on the flag.
fn descriptor_sequence(path: &Path) -> (Vec<(u64, u8, [u8; 5])>, bool) {
    let mut sequence = Vec::new();
    let Ok(mut file) = File::open(path) else {
        return (sequence, false);
    };
    let mut sector = 16u64;
    loop {
        let Some((kind, id)) = descriptor_at(&mut file, sector) else {
            return (sequence, false);
        };
        if sequence.len() >= 8192 {
            return (sequence, true);
        }
        sequence.push((sector, kind, id));
        sector += 1;
    }
}

fn recognition_ids(path: &Path) -> Vec<[u8; 5]> {
    let (sequence, unjudged) = descriptor_sequence(path);
    let mut ids: Vec<[u8; 5]> =
        sequence.into_iter().map(|(_, _, id)| id).collect();
    if unjudged {
        // A recognition sequence past the scan bound
        // may carry the claim the scan could not reach.
        ids.push(*b"NSR03");
    }
    ids
}

fn is_udf(path: &Path) -> bool {
    // A UDF recognition sequence: BEA01 opens it, an NSR
    // descriptor names the format, TEA01 closes it. The
    // three must appear in that order somewhere in the
    // recognition area; other descriptors (ISO 9660,
    // boot) may interleave. An NSR identifier alone, or
    // one at a forged descriptor version, is not a UDF
    // image: accepting it would route an ISO (or a
    // crafted file) to the UDF reader and hide its tree.
    let ids = recognition_ids(path);
    let mut stage = 0;
    for id in &ids {
        match (stage, id) {
            (0, b"BEA01") => stage = 1,
            (1, b"NSR02") | (1, b"NSR03") => stage = 2,
            (2, b"TEA01") => return true,
            _ => {}
        }
    }
    // A sequence whose closing descriptor was truncated
    // or overwritten still began as UDF; the parser
    // judges the rest of the image.
    stage == 2
}

/// True when any UDF recognition claim is present, even
/// a partial one: an NSR descriptor without its BEA01
/// opener, a BEA01/TEA01 pair with the NSR descriptor
/// damaged, or an anchor volume descriptor pointer at
/// sector 256. Used to detect an alternate tree, where
/// a partial claim must count: rebuilding over the
/// image would drop whatever tree the claim describes.
fn udf_claim(path: &Path) -> bool {
    let ids = recognition_ids(path);
    if ids
        .iter()
        .any(|id| matches!(id, b"NSR02" | b"NSR03"))
    {
        return true;
    }
    if ids.iter().any(|id| id == b"BEA01")
        && ids.iter().any(|id| id == b"TEA01")
    {
        return true;
    }
    // Anchor volume descriptor pointer: tag 2 with a
    // valid tag checksum at sector 256.
    if let Ok(mut f) = File::open(path) {
        let mut desc = vec![0u8; 2048];
        if read_at(&mut f, 256 * 2048, &mut desc).is_ok()
            && udf_tag(&desc) == 2
            && udf_tag_checksum_ok(&desc)
        {
            return true;
        }
    }
    false
}

fn is_iso(path: &Path) -> bool {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut buf = [0u8; 7];
    read_at(&mut f, 32768, &mut buf).is_ok()
        && matches!(buf[0], 0 | 1 | 2 | 3 | 255)
        && &buf[1..6] == b"CD001"
        && buf[6] == 1
}

/// True when the archive parses whole. Salvage uses
/// this to tell a plain legacy archive from a damaged
/// one whose encryption state cannot be proven.
pub fn parses(path: &Path, kind: Kind) -> bool {
    parse(path, kind).is_ok()
}

/// True when a legacy archive carries password-garbled
/// entries. Only ARJ has such a form among the legacy
/// containers; other kinds report false. The header walk
/// tolerates damage: a header whose CRC no longer matches
/// still carries its garble flag in plain sight, and a
/// walk that breaks on a damaged header must not report
/// the archive as plain when an earlier or later header
/// says otherwise. Salvage relies on this to keep a
/// rebuilt copy encrypted.
pub fn has_encrypted_entries(path: &Path, kind: Kind) -> bool {
    if kind != Kind::Arj {
        return false;
    }
    if parse(path, kind).is_ok_and(|entries| {
        entries.iter().any(|entry| match &entry.data {
            DataRef::Arj { pieces, .. } => pieces.iter().any(|piece| piece.garbled),
            _ => false,
        })
    }) {
        return true;
    }
    // Tolerant walk over this file's headers alone (a
    // volume set is judged by the part in hand; the
    // strict parse above already covered a whole set).
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(file_len) = file.metadata().map(|m| m.len()) else {
        return false;
    };
    let Some(mut pos) = arj_offset(path) else {
        return false;
    };
    loop {
        let mut magic = [0u8; 4];
        if read_at(&mut file, pos, &mut magic).is_err()
            || magic[0] != 0x60
            || magic[1] != 0xea
        {
            return false;
        }
        let basic_size = u16le(&magic[2..4]) as u64;
        if basic_size == 0 {
            return false; // end marker
        }
        if basic_size < 30 || pos + 4 + basic_size + 4 > file_len {
            return false;
        }
        let mut basic = vec![0u8; basic_size as usize];
        if read_at(&mut file, pos + 4, &mut basic).is_err() {
            return false;
        }
        let flags = basic[4];
        // The main header (file type 2) carries volume
        // flags in the same byte; only entry headers
        // carry the garble flag. A later volume part
        // starts with an entry header, not a main header.
        let garbled = basic[6] != 2 && flags & 0x01 != 0;
        let comp_size = u32le(&basic[12..16]) as u64;
        let mut data_pos = pos + 4 + basic_size + 4;
        // Extended headers: size, data, CRC; zero ends.
        loop {
            let mut ext = [0u8; 2];
            if read_at(&mut file, data_pos, &mut ext).is_err() {
                return garbled;
            }
            let ext_size = u16le(&ext) as u64;
            data_pos += 2;
            if ext_size == 0 {
                break;
            }
            data_pos += ext_size + 4;
            if data_pos > file_len {
                return garbled;
            }
        }
        if garbled {
            return true;
        }
        let next = data_pos + comp_size;
        if next <= pos || next > file_len {
            return false;
        }
        pos = next;
    }
}

/// The offset where the archive itself ends inside the
/// file, when the format can prove it: the declared
/// cabinet size, the ARJ end marker, the LZH terminator,
/// the last UUE terminator line, the ISO volume space.
/// None when the end cannot be proven (a damaged header
/// walk, a UDF image whose described structures do not
/// bound the file, a .Z stream, which carries no
/// terminator or checksum that could separate appended
/// bytes from more stream). Bytes past a proven end are
/// appended data a rewrite would drop.
pub fn archive_end(path: &Path, kind: Kind) -> Option<u64> {
    match kind {
        Kind::Cab => {
            let one = cab_parse_one(path).ok()?;
            (one.declared_size >= 36).then_some(one.declared_size)
        }
        Kind::Arj => arj_parse_one(path).ok().map(|one| one.end),
        Kind::Lzh => lzh_parse_with_end(path).ok().map(|(_, end, _)| end),
        Kind::Uue => uue_parse_with_end(path).ok().map(|(_, end, _)| end),
        Kind::Z => None,
        Kind::Iso => iso_archive_end(path),
        Kind::Udf => udf_archive_end(path),
    }
}

/// True when the file is exactly one plain legacy
/// archive: it parses, its proven end is the file end,
/// and nothing wraps or precedes it (no stub in front of
/// an ARJ payload, no mail text around a UUE entry, no
/// cabinet/volume neighbours it belongs to, no alternate
/// directory tree a rebuild would omit). Anything else
/// is data a whole-file replacement would destroy
/// beyond the entries it carries over.
/// Every existing file extraction of this archive may
/// read: the cabinet chain and the ARJ volume set, not
/// only the named file. A snapshot that digests only
/// the named file cannot prove the neighbour bytes the
/// extraction actually consumed. Bounded by the same
/// chain limits the parsers enforce; a chain past them
/// yields what was walked and the parse itself refuses.
pub fn set_files(path: &Path, kind: Kind) -> Vec<std::path::PathBuf> {
    match kind {
        Kind::Cab => {
            let Ok(mut first) = cab_parse_one(path) else {
                return vec![path.to_path_buf()];
            };
            let mut guard = 0;
            while let Some(prev_name) = first.prev.clone() {
                guard += 1;
                if guard > 256 {
                    break;
                }
                match cab_sibling(&first.path, &prev_name) {
                    Some(prev_path) if prev_path != first.path => {
                        match cab_parse_one(&prev_path) {
                            Ok(prev) => first = prev,
                            Err(_) => break,
                        }
                    }
                    _ => break,
                }
            }
            let mut files = vec![first.path.clone()];
            let mut last = first;
            loop {
                let Some(next_name) = last.next.clone() else { break };
                if files.len() > 256 {
                    break;
                }
                match cab_sibling(&last.path, &next_name) {
                    Some(next_path) if !files.contains(&next_path) => {
                        match cab_parse_one(&next_path) {
                            Ok(next) => {
                                files.push(next_path);
                                last = next;
                            }
                            Err(_) => break,
                        }
                    }
                    _ => break,
                }
            }
            files
        }
        Kind::Arj => {
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let lower = name.to_lowercase();
            let first_path = if lower.len() > 4
                && lower.as_bytes()[lower.len() - 4] == b'.'
                && lower.as_bytes()[lower.len() - 3] == b'a'
                && lower[lower.len() - 2..]
                    .chars()
                    .all(|c| c.is_ascii_digit())
            {
                let stem = &name[..name.len() - 4];
                let upper = name.chars().any(|c| c.is_ascii_uppercase())
                    && !name.chars().any(|c| c.is_ascii_lowercase());
                let candidate = path.with_file_name(format!(
                    "{stem}.{}",
                    if upper { "ARJ" } else { "arj" }
                ));
                if candidate.is_file() {
                    candidate
                } else {
                    path.to_path_buf()
                }
            } else {
                path.to_path_buf()
            };
            let mut files = vec![first_path.clone()];
            loop {
                if files.len() > 100 {
                    break;
                }
                let last = files.last().unwrap().clone();
                let continues = arj_parse_one(&last).is_ok_and(|one| {
                    one.main_volume
                        || one.entries.iter().any(|(_, f)| f & 0x04 != 0)
                });
                if !continues {
                    break;
                }
                let next = arj_volume_name(&first_path, files.len());
                if !next.is_file() || files.contains(&next) {
                    break;
                }
                files.push(next);
            }
            files
        }
        _ => vec![path.to_path_buf()],
    }
}

/// True when every compressed stream in the archive
/// decodes whole and accounts for its declared
/// compressed size: no nonzero bytes sit past a
/// stream's end inside the size its header declares.
/// Structural tiling alone cannot see those bytes, and
/// a rebuild over the archive would drop them with a
/// success exit, so they make the archive not plain
/// exactly like a gap between structures. A garbled
/// ARJ entry without the password cannot be judged
/// here and does not decide the verdict; callers
/// holding the password pass it and get the judged
/// answer. Only the trailing-data verdict decides
/// here: an entry that does not decode at all (an
/// unsupported method, a CRC mismatch) already fails
/// extraction and salvage on its own, and its
/// structural plainness is the tiling verdict's to
/// give.
pub fn compressed_content_clean(
    path: &Path,
    kind: Kind,
    password: Option<&str>,
) -> bool {
    if !matches!(kind, Kind::Cab | Kind::Arj | Kind::Lzh) {
        return true;
    }
    let Ok(entries) = parse(path, kind) else {
        return false;
    };
    if kind == Kind::Cab {
        // Decode each folder once, however many entries
        // share it.
        let mut seen: Vec<String> = Vec::new();
        for entry in &entries {
            let DataRef::Cab { folder, missing, .. } = &entry.data else {
                return false;
            };
            let Some(folder) = folder else {
                let _ = missing;
                return false;
            };
            let key = format!(
                "{}:{:?}",
                folder.compression,
                folder
                    .segments
                    .iter()
                    .map(|s| format!(
                        "{}:{}:{}",
                        s.path.display(),
                        s.data_offset,
                        s.blocks
                    ))
                    .collect::<Vec<_>>()
            );
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            let Ok((span, _)) = cab_folder_totals(folder) else {
                return false;
            };
            if let Err(e) = cab_copy(folder, 0, span, &mut io::sink(), true) {
                if is_trailing_data_error(&e) {
                    return false;
                }
            }
        }
        return true;
    }
    for entry in &entries {
        if kind == Kind::Arj
            && password.is_none()
            && matches!(&entry.data, DataRef::Arj { pieces, .. }
                if pieces.iter().any(|piece| piece.garbled))
        {
            continue;
        }
        let result = match kind {
            Kind::Arj => arj_copy(entry, &mut io::sink(), password, true),
            Kind::Lzh => lzh_copy(path, entry, &mut io::sink(), true),
            _ => unreachable!(),
        };
        if let Err(e) = result {
            if is_trailing_data_error(&e) {
                return false;
            }
        }
    }
    true
}

/// True for the strict-decode errors that name bytes
/// past a stream's end inside its declared size, as
/// opposed to a stream that simply does not decode.
fn is_trailing_data_error(error: &io::Error) -> bool {
    let message = error.to_string();
    message.contains("past the compressed stream")
        || message.contains("past the deflate stream")
        || message.contains("past its declared size")
        || message.contains("behind a zero-size block")
        || message.contains("pad byte carries data")
}

pub fn plain_archive(path: &Path, kind: Kind) -> bool {
    let Ok(file_len) = std::fs::metadata(path).map(|m| m.len()) else {
        return false;
    };
    if archive_end(path, kind) != Some(file_len) {
        return false;
    }
    match kind {
        Kind::Cab => {
            parse(path, kind).is_ok()
                && cab_parse_one(path).is_ok_and(|one| {
                    one.prev.is_none()
                        && one.next.is_none()
                        && one.i_cabinet == 0
                        && cab_tiles(path, &one)
                })
                && compressed_content_clean(path, kind, None)
        }
        Kind::Arj => {
            parse(path, kind).is_ok()
                && arj_parse_one(path).is_ok_and(|one| {
                    one.offset == 0
                        && one.end_marker
                        && one.plain_ok
                        && !one.main_volume
                        && one
                            .entries
                            .iter()
                            .all(|(_, flags)| flags & 0x0c == 0)
                })
                && compressed_content_clean(path, kind, None)
        }
        Kind::Lzh => {
            lzh_parse_with_end(path)
                .is_ok_and(|(_, end, tiled)| tiled && end == file_len)
                && compressed_content_clean(path, kind, None)
        }
        Kind::Uue => uue_parse_with_end(path)
            .is_ok_and(|(_, end, tiled)| tiled && end == file_len),
        Kind::Z => false,
        Kind::Iso | Kind::Udf => {
            alternate_tree(path, kind).is_none()
                && image_parse_accounted(path, kind).is_ok_and(|image| {
                    image.plain_ok
                        && ranges_tile_file(path, &image.ranges, file_len)
                })
        }
    }
}

/// True when every nonzero byte of the file sits in an
/// accounted range: a descriptor, a directory, or an
/// entry extent the reader carries. A nonzero sector
/// no structure references (a second tree, a deleted
/// entry, data in a gap or the system area) is content
/// a rebuild would drop, however cleanly the listed
/// tree parses. Zero ranges are alignment.
fn ranges_tile_file(path: &Path, ranges: &[(u64, u64)], file_len: u64) -> bool {
    let mut sorted: Vec<(u64, u64)> = ranges
        .iter()
        .filter(|(start, len)| *len > 0 && *start < file_len)
        .map(|(start, len)| (*start, start.saturating_add(*len).min(file_len)))
        .collect();
    if ranges
        .iter()
        .any(|(start, len)| start.checked_add(*len).is_none_or(|end| end > file_len))
    {
        return false;
    }
    sorted.sort_unstable();
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut accounted_end = 0u64;
    for (start, end) in sorted {
        if start > accounted_end
            && range_has_nonzero(&mut file, accounted_end, start)
        {
            return false;
        }
        accounted_end = accounted_end.max(end);
    }
    accounted_end >= file_len
        || !range_has_nonzero(&mut file, accounted_end, file_len)
}

/// One parsed disk image with the byte ranges its
/// structures and entries account for, and whether
/// every structure is one the entry list carries
/// whole (no deleted entry, extended attribute area,
/// or unknown system-use content beside the entries).
struct ImageParse {
    entries: Vec<Parsed>,
    ranges: Vec<(u64, u64)>,
    plain_ok: bool,
}

fn image_parse_accounted(path: &Path, kind: Kind) -> io::Result<ImageParse> {
    match kind {
        Kind::Iso => iso_parse_accounted(path),
        Kind::Udf => udf_parse_accounted(path),
        _ => Err(bad("not a disk image")),
    }
}

fn range_has_nonzero(file: &mut File, start: u64, end: u64) -> bool {
    let mut at = start;
    let mut buf = vec![0u8; 256 * 1024];
    while at < end {
        let want = ((end - at) as usize).min(buf.len());
        if read_at(file, at, &mut buf[..want]).is_err() {
            return true;
        }
        if buf[..want].iter().any(|b| *b != 0) {
            return true;
        }
        at += want as u64;
    }
    false
}

/// True when a cabinet's structures tile the file with
/// no unaccounted range: header fields in their only
/// legal form, the file table immediately after the
/// folder table, folder data immediately after the file
/// table, folders and their data blocks back to back,
/// ending exactly at the declared cabinet size, and
/// every entry inside its folder's uncompressed span.
/// A gap between structures is bytes no entry accounts
/// for; a rebuild would drop them, so such a cabinet
/// is not plain however cleanly it lists.
fn cab_tiles(path: &Path, one: &CabOne) -> bool {
    if !one.header_form_ok
        || one.coff_files != one.header_end
        || one.declared_size < one.file_table_end
    {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    // Reserve areas hold no entry data: nonzero bytes
    // there are content a rebuild drops. The header
    // reserve sits behind the reserve-size fields, a
    // folder reserve behind each folder entry, and a
    // data reserve behind each block header.
    if range_has_nonzero(&mut file, 40, 40 + one.header_reserve) {
        return false;
    }
    for index in 0..one.folders.len() {
        let at = one.folder_table_start
            + index as u64 * (8 + one.folder_reserve as u64)
            + 8;
        if range_has_nonzero(&mut file, at, at + one.folder_reserve as u64) {
            return false;
        }
    }
    let mut pos = one.file_table_end;
    let mut total_blocks: u64 = 0;
    let mut folder_spans: Vec<u64> = Vec::new();
    for folder in &one.folders {
        if folder.data_offset != pos {
            return false;
        }
        // Compression type and its window field in a
        // form the decoder accepts.
        let window = ((folder.compression >> 8) & 0x1f) as u32;
        // Bits outside the type, the Quantum level, and
        // the window field name nothing a decoder reads;
        // a nonzero claim there is field content a
        // rebuild would silently drop.
        let form_ok = match folder.compression & 0x000f {
            0 | 1 => folder.compression >> 4 == 0,
            2 => {
                (10..=21).contains(&window)
                    && folder.compression & 0xe000 == 0
            }
            3 => {
                (15..=21).contains(&window)
                    && folder.compression & 0xe0f0 == 0
            }
            _ => false,
        };
        if !form_ok {
            return false;
        }
        total_blocks += folder.blocks as u64;
        if total_blocks > 1_000_000 {
            return false;
        }
        let mut span: u64 = 0;
        for _ in 0..folder.blocks {
            let mut dh = [0u8; 8];
            if read_at(&mut file, pos, &mut dh).is_err() {
                return false;
            }
            let cb_data = u16le(&dh[4..6]) as u64;
            let cb_uncomp = u16le(&dh[6..8]) as u64;
            if cb_uncomp > 32768 {
                return false;
            }
            // A block with no output carries no data, and
            // a stored block is exactly its output: bytes
            // past either claim are dropped by decoding.
            if cb_uncomp == 0 && cb_data != 0 {
                return false;
            }
            if folder.compression & 0x000f == 0 && cb_data != cb_uncomp {
                return false;
            }
            if range_has_nonzero(
                &mut file,
                pos + 8,
                pos + 8 + one.data_reserve as u64,
            ) {
                return false;
            }
            span += cb_uncomp;
            pos += 8 + one.data_reserve as u64 + cb_data;
            if pos > one.declared_size {
                return false;
            }
        }
        folder_spans.push(span);
    }
    if pos != one.declared_size {
        return false;
    }
    // Every entry sits inside its folder's span, a
    // directory entry carries no data, and the entries
    // cover each folder span whole: a gap between
    // entries is folder data no entry accounts for.
    for (index, span) in folder_spans.iter().enumerate() {
        let mut intervals: Vec<(u64, u64)> = Vec::new();
        for entry in &one.entries {
            if entry.i_folder as usize != index {
                continue;
            }
            if entry.info.is_dir && entry.info.size != 0 {
                return false;
            }
            let Some(end) = entry.offset.checked_add(entry.info.size) else {
                return false;
            };
            if end > *span {
                return false;
            }
            if entry.info.size > 0 {
                intervals.push((entry.offset, end));
            }
        }
        intervals.sort_unstable();
        let mut covered = 0u64;
        for (start, end) in intervals {
            // Exact tiling: a hole is folder data no entry
            // accounts for, and an overlap is one range
            // claimed by two entries, which a rebuild
            // writes back as two copies or one.
            if start != covered {
                return false;
            }
            covered = end;
        }
        if covered != *span {
            return false;
        }
    }
    one.entries.iter().all(|entry| {
        !entry.info.name.is_empty()
            && !matches!(entry.i_folder, 0xFFFD | 0xFFFE | 0xFFFF)
            && (entry.i_folder as usize) < folder_spans.len()
    })
}

/// ISO volume space: the primary (or Joliet) descriptor
/// declares the image size in logical blocks. Both
/// endian forms of each field must agree, so a forged
/// descriptor does not bound the file by a number only
/// one reader would see.
fn iso_archive_end(path: &Path) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    let mut end: Option<u64> = None;
    let (sequence, unjudged) = descriptor_sequence(path);
    if unjudged {
        return None;
    }
    for (sector, kind, id) in sequence {
        if &id != b"CD001" {
            continue;
        }
        let mut desc = [0u8; 2048];
        read_at(&mut file, sector * 2048, &mut desc).ok()?;
        if matches!(kind, 1 | 2) {
            let space_le = u32le(&desc[80..84]) as u64;
            let space_be =
                u32::from_be_bytes(desc[84..88].try_into().ok()?) as u64;
            let block_le = u16le(&desc[128..130]) as u64;
            let block_be =
                u16::from_be_bytes(desc[130..132].try_into().ok()?) as u64;
            if space_le == 0
                || space_le != space_be
                || block_le == 0
                || block_le != block_be
                || !block_le.is_power_of_two()
            {
                return None;
            }
            let candidate = space_le.checked_mul(block_le)?;
            // Descriptors of one image agree on its size;
            // a disagreement is a forged or hybrid image
            // whose end no single descriptor proves.
            match end {
                Some(prev) if prev != candidate => return None,
                _ => end = Some(candidate),
            }
        }
    }
    end
}

/// UDF image end: the furthest described structure (a
/// partition, the volume descriptor sequence, the anchor
/// at sector 256) bounds the image only when an anchor
/// also sits where a complete image puts one, at the
/// last sector or 256 sectors before it. Appended bytes
/// move that anchor off the end, and then no described
/// structure proves where the image stops.
fn udf_archive_end(path: &Path) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    if file_len == 0 || file_len % 2048 != 0 {
        return None;
    }
    let sectors = file_len / 2048;
    let anchor_at = |file: &mut File, sector: u64| -> bool {
        let mut desc = vec![0u8; 2048];
        read_at(file, sector * 2048, &mut desc).is_ok()
            && udf_tag(&desc) == 2
            && udf_tag_checksum_ok(&desc)
    };
    if !anchor_at(&mut file, 256) {
        return None;
    }
    if !anchor_at(&mut file, sectors - 1)
        && !(sectors > 256 && anchor_at(&mut file, sectors - 256))
    {
        return None;
    }
    // The volume descriptor sequence the anchor names,
    // and the partitions it describes, must fit inside
    // the file; the file end itself is the image end
    // the trailing anchor just proved.
    let mut anchor = vec![0u8; 2048];
    read_at(&mut file, 256 * 2048, &mut anchor).ok()?;
    let vds_len = u32le(&anchor[16..20]) as u64;
    let vds_loc = u32le(&anchor[20..24]) as u64;
    if vds_len == 0 || vds_loc == 0 {
        return None;
    }
    let vds_blocks = vds_len.div_ceil(2048);
    if vds_loc.checked_add(vds_blocks)? > sectors {
        return None;
    }
    // The anchor alone does not bound the image: bytes
    // appended in whole sectors can leave an anchor at
    // the last sector or 256 before it by construction
    // (255 appended sectors move the original trailing
    // anchor to exactly that spot). The structures the
    // descriptor sequence describes must account for
    // the tail: partitions, the reserve sequence, and
    // the integrity sequence bound the described image,
    // and nonzero sectors past that bound (the trailing
    // anchor itself aside) are appended data, not the
    // zero reserve a complete image may carry there.
    let mut described_end = 257u64.max(vds_loc + vds_blocks);
    let reserve_len = u32le(&anchor[24..28]) as u64;
    let reserve_loc = u32le(&anchor[28..32]) as u64;
    if reserve_len > 0 && reserve_loc > 0 {
        described_end =
            described_end.max(reserve_loc + reserve_len.div_ceil(2048));
    }
    if vds_blocks > 1_048_576 {
        return None;
    }
    let mut block_size = 2048u64;
    let mut partitions: Vec<(u64, u64)> = Vec::new();
    // The whole declared sequence is judged, however
    // long: stopping at a scan bound would miss a
    // partition described past it and bound the image
    // by the partitions that happened to fit.
    for i in 0..vds_blocks {
        let mut desc = vec![0u8; 2048];
        if read_at(&mut file, (vds_loc + i) * 2048, &mut desc).is_err() {
            break;
        }
        match udf_tag(&desc) {
            5 => partitions.push((
                u32le(&desc[188..192]) as u64,
                u32le(&desc[192..196]) as u64,
            )),
            6 => {
                block_size = u32le(&desc[212..216]) as u64;
                // Integrity sequence extent (length,
                // location) ahead of the partition maps.
                let extent_len = u32le(&desc[432..436]) as u64;
                let extent_loc = u32le(&desc[436..440]) as u64;
                if extent_len > 0 && extent_loc > 0 {
                    described_end = described_end
                        .max(extent_loc + extent_len.div_ceil(2048));
                }
            }
            8 => break,
            _ => {}
        }
    }
    if block_size == 0 || !block_size.is_power_of_two() {
        return None;
    }
    for (start, length) in partitions {
        let end = start
            .checked_add(length)?
            .checked_mul(block_size / 2048)?;
        if end > sectors {
            return None;
        }
        described_end = described_end.max(end);
    }
    if described_end > sectors {
        return None;
    }
    let mut sector = described_end;
    while sector < sectors {
        if sector == sectors - 1 && anchor_at(&mut file, sector) {
            break;
        }
        let mut data = vec![0u8; 2048];
        read_at(&mut file, sector * 2048, &mut data).ok()?;
        if data.iter().any(|b| *b != 0) {
            return None;
        }
        sector += 1;
    }
    Some(file_len)
}

/// Descriptor tag checksum: the sum of the first 16
/// bytes with the checksum byte itself counted as zero.
fn udf_tag_checksum_ok(desc: &[u8]) -> bool {
    desc.len() >= 16
        && desc[..16]
            .iter()
            .enumerate()
            .fold(0u8, |sum, (i, b)| {
                sum.wrapping_add(if i == 4 { 0 } else { *b })
            })
            == desc[4]
}

/// True when the byte range holds a complete .Z stream:
/// it decodes without error to the end of the range.
/// Used to judge a stream layer in front of another
/// payload, where the range is the prefix the stream
/// would be stripped with.
pub fn z_stream_decodes(path: &Path, start: u64, end: u64) -> bool {
    if end <= start + 3 {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    if file.seek(SeekFrom::Start(start)).is_err() {
        return false;
    }
    let Ok(mut decoder) = ZDecoder::new(file.take(end - start)) else {
        return false;
    };
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        match decoder.read(&mut buf) {
            // No output at all proves nothing: a header
            // with no complete code behind it decodes
            // empty whatever follows.
            Ok(0) => return total > 0,
            Ok(n) => {
                total += n as u64;
                if total > 512 * 1024 * 1024 {
                    // A stream that decodes this far is a
                    // layer whatever follows it.
                    return true;
                }
            }
            Err(_) => {
                // A stream followed by junk fails where
                // the junk starts, not where the stream
                // ends: the format has no terminator to
                // separate them. A candidate that decoded
                // a run of output cleanly before the
                // failure was a stream with something
                // after it; a few magic bytes in other
                // data fail within the first codes, long
                // before this much output.
                return total >= 16;
            }
        }
    }
}

/// Output a .Z candidate produces before it fails or
/// the range ends, capped. A small stream (a few bytes
/// of output) followed by other data fails the run
/// threshold above; at a position where no literal
/// excuse applies, any output at all is the claim.
pub fn z_stream_partial(path: &Path, start: u64, end: u64) -> u64 {
    if end <= start + 3 {
        return 0;
    }
    let Ok(mut file) = File::open(path) else {
        return 0;
    };
    if file.seek(SeekFrom::Start(start)).is_err() {
        return 0;
    }
    let Ok(mut decoder) = ZDecoder::new(file.take(end - start)) else {
        return 0;
    };
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        match decoder.read(&mut buf) {
            Ok(0) | Err(_) => return total,
            Ok(n) => {
                total += n as u64;
                if total > 64 * 1024 * 1024 {
                    return total;
                }
            }
        }
    }
}

/// Name of an alternate directory tree an image carries
/// beside the tree the reader lists, when one is present.
/// Listing uses one tree only: a hybrid ISO/UDF image lists
/// the ISO tree, and a Joliet image lists the Joliet tree
/// rather than the primary (Rock Ridge) tree. Operations
/// that claim to cover the whole image use this to avoid
/// silently omitting the other tree.
pub fn alternate_tree(path: &Path, kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::Iso => {
            if udf_claim(path) {
                return Some("UDF");
            }
            let mut file = File::open(path).ok()?;
            let mut primary = false;
            let mut joliet = false;
            // Every descriptor beside the listed tree is
            // content a rebuild omits: a supplementary
            // tree in another character set (not only a
            // Joliet one), a boot record, or a partition
            // descriptor, exactly as a Joliet tree omits
            // the primary. The scan covers the whole
            // contiguous descriptor sequence: a second
            // descriptor run behind the terminator is
            // still a tree the listing does not show. A duplicate
            // primary or Joliet descriptor is a second
            // tree of the same kind.
            let mut other: Option<&'static str> = None;
            let (sequence, unjudged) = descriptor_sequence(path);
            if unjudged {
                return Some("volume descriptor");
            }
            for (sector, kind, id) in sequence {
                if &id != b"CD001" {
                    continue;
                }
                let mut desc = [0u8; 2048];
                if read_at(&mut file, sector * 2048, &mut desc).is_err() {
                    break;
                }
                match kind {
                    0 => other = other.or(Some("boot")),
                    1 => {
                        if primary {
                            other = other.or(Some("second primary"));
                        }
                        primary = true;
                    }
                    2 => {
                        let esc = &desc[88..120];
                        if esc
                            .windows(3)
                            .any(|w| w == b"%/@" || w == b"%/C" || w == b"%/E")
                        {
                            if joliet {
                                other = other.or(Some("second Joliet"));
                            }
                            joliet = true;
                        } else {
                            other = other.or(Some("supplementary"));
                        }
                    }
                    3 => other = other.or(Some("partition")),
                    255 => {}
                    _ => other = other.or(Some("volume descriptor")),
                }
            }
            if primary && joliet {
                Some("primary/Rock Ridge")
            } else {
                other
            }
        }
        Kind::Udf => {
            // An ISO 9660 descriptor anywhere in the
            // recognition area, not only at sector 16,
            // is a tree beside the UDF one. A second
            // file set or a duplicate partition or
            // logical volume descriptor in the volume
            // descriptor sequence likewise describes
            // content the single listed tree omits.
            if recognition_ids(path)
                .iter()
                .any(|id| id == b"CD001")
            {
                return Some("ISO 9660");
            }
            udf_alternate_sequence(path)
        }
        _ => None,
    }
}

/// Alternate content in a UDF volume descriptor
/// sequence: a duplicate partition number or logical
/// volume descriptor in the main sequence, or a reserve
/// sequence describing different partitions or a
/// different logical volume than the main sequence.
/// The reader lists the tree the main sequence
/// describes; the rest is content a rebuild omits.
fn udf_alternate_sequence(path: &Path) -> Option<&'static str> {
    let mut file = File::open(path).ok()?;
    let mut anchor = vec![0u8; 2048];
    read_at(&mut file, 256 * 2048, &mut anchor).ok()?;
    if udf_tag(&anchor) != 2 || !udf_tag_checksum_ok(&anchor) {
        return None;
    }
    // (tag, identity bytes) for partition and logical
    // volume descriptors in one sequence.
    let sequence = |file: &mut File, len: u32, loc: u32| -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        if len == 0 || loc == 0 {
            return out;
        }
        for i in 0..(len as u64).div_ceil(2048).min(1024) {
            let mut desc = vec![0u8; 2048];
            if read_at(file, (loc as u64 + i) * 2048, &mut desc).is_err() {
                break;
            }
            match udf_tag(&desc) {
                5 => out.push((5, desc[22..24].to_vec())),
                6 => out.push((6, desc[84..212].to_vec())),
                8 => break,
                _ => {}
            }
        }
        out
    };
    if u32le(&anchor[16..20]) > 1024 * 2048
        || u32le(&anchor[24..28]) > 1024 * 2048
    {
        // A descriptor sequence past the scan bound
        // may describe content the scan cannot reach.
        return Some("second volume descriptor sequence");
    }
    let main = sequence(
        &mut file,
        u32le(&anchor[16..20]),
        u32le(&anchor[20..24]),
    );
    let mut seen: Vec<&(u16, Vec<u8>)> = Vec::new();
    for item in &main {
        if seen.contains(&item) || (item.0 == 6 && seen.iter().any(|s| s.0 == 6)) {
            return Some("second volume descriptor sequence");
        }
        seen.push(item);
    }
    let reserve = sequence(
        &mut file,
        u32le(&anchor[24..28]),
        u32le(&anchor[28..32]),
    );
    if !reserve.is_empty() && reserve != main {
        return Some("reserve volume descriptor sequence");
    }
    None
}

// ---- dispatch ----

pub fn list(path: &Path, kind: Kind) -> io::Result<Vec<LegacyEntry>> {
    Ok(parse(path, kind)?.into_iter().map(|e| e.info).collect())
}

/// Decode entry `index` to `out`, verifying size and checksum
/// where the format stores one. Returns bytes written.
pub fn copy_entry(path: &Path, kind: Kind, index: usize, out: &mut dyn Write) -> io::Result<u64> {
    copy_entry_pw(path, kind, index, out, None)
}

/// `copy_entry` with a password for garbled ARJ entries.
pub fn copy_entry_pw(
    path: &Path,
    kind: Kind,
    index: usize,
    out: &mut dyn Write,
    password: Option<&str>,
) -> io::Result<u64> {
    let entries = parse(path, kind)?;
    let entry = entries
        .get(index)
        .ok_or_else(|| bad(format!("entry index {index} out of range")))?;
    if entry.info.is_dir {
        // ISO/UDF directory size is the directory extent
        // length, metadata rather than a payload.
        if !matches!(kind, Kind::Iso | Kind::Udf)
            && (entry.info.size != 0
                || entry.info.packed.is_some_and(|p| p != 0))
        {
            return Err(corrupt(
                kind,
                &format!(
                    "directory entry {} carries data; refusing to drop it",
                    entry.info.name
                ),
            ));
        }
        return Err(bad(format!("entry {} is a directory", entry.info.name)));
    }
    copy_parsed(path, kind, entry, out, password)
}

/// Test every file entry (full decode + checksum). Returns the
/// number of files tested.
pub fn test_all(path: &Path, kind: Kind) -> io::Result<usize> {
    test_all_pw(path, kind, None)
}

pub fn test_all_pw(path: &Path, kind: Kind, password: Option<&str>) -> io::Result<usize> {
    let entries = parse(path, kind)?;
    let mut files = 0;
    for entry in &entries {
        if entry.info.is_dir {
            // A directory carrying data is not a tested
            // directory: the payload would drop silently.
            if !matches!(kind, Kind::Iso | Kind::Udf)
                && (entry.info.size != 0
                    || entry.info.packed.is_some_and(|p| p != 0))
            {
                return Err(corrupt(
                    kind,
                    &format!(
                        "directory entry {} carries data",
                        entry.info.name
                    ),
                ));
            }
            continue;
        }
        files += 1;
        copy_parsed(path, kind, entry, &mut io::sink(), password)
            .map_err(|e| bad(format!("{}: {e}", entry.info.name)))?;
    }
    Ok(files)
}

struct Parsed {
    info: LegacyEntry,
    data: DataRef,
}

/// One CFDATA run of a CAB folder inside one cabinet file.
/// A folder split across cabinets has one segment per cabinet.
#[derive(Clone)]
struct CabSegment {
    path: std::path::PathBuf,
    data_offset: u64,
    blocks: u16,
    data_reserve: usize,
}

#[derive(Clone)]
struct CabFolderRef {
    compression: u16,
    segments: Vec<CabSegment>,
}

/// One volume piece of an ARJ entry. A file split across
/// volumes has one piece per volume; each piece decodes
/// independently and the outputs concatenate.
#[derive(Clone)]
struct ArjPiece {
    path: std::path::PathBuf,
    offset: u64,
    comp: u64,
    size: u64,
    method: u8,
    garbled: bool,
    modifier: u8,
    crc: u32,
}

enum DataRef {
    /// `folder` is None when the cabinet holding the rest of
    /// the folder was not found next to this one; `missing`
    /// names it for the error message.
    Cab { folder: Option<CabFolderRef>, offset: u64, missing: Option<String> },
    Arj { pieces: Vec<ArjPiece>, missing: Option<String> },
    Lzh { offset: u64, comp: u64, method: [u8; 5], crc16: Option<u16> },
    Uue { start: u64, end: u64, base64: bool },
    Z,
    Iso { extents: Vec<(u64, u64)> },
    Udf { extents: Vec<(u64, u64)>, inline: Option<Vec<u8>> },
}

fn parse(path: &Path, kind: Kind) -> io::Result<Vec<Parsed>> {
    match kind {
        Kind::Cab => cab_parse(path),
        Kind::Arj => arj_parse(path),
        Kind::Lzh => lzh_parse(path),
        Kind::Uue => uue_parse(path),
        Kind::Z => z_parse(path),
        Kind::Iso => iso_parse(path),
        Kind::Udf => udf_parse(path),
    }
}

fn copy_parsed(
    path: &Path,
    kind: Kind,
    entry: &Parsed,
    out: &mut dyn Write,
    password: Option<&str>,
) -> io::Result<u64> {
    // Symlink entries (ISO Rock Ridge) carry their target as data.
    if let Some(target) = &entry.info.link_target {
        out.write_all(target.as_bytes())?;
        return Ok(target.len() as u64);
    }
    let written = match (&entry.data, kind) {
        (DataRef::Cab { folder, offset, missing }, _) => {
            let folder = folder.as_ref().ok_or_else(|| {
                bad(format!(
                    "{} is continued in cabinet {}, which was not found next to this cabinet",
                    entry.info.name,
                    missing.as_deref().unwrap_or("(unknown)")
                ))
            })?;
            cab_copy(folder, *offset, entry.info.size, out, false)?
        }
        (DataRef::Arj { .. }, _) => arj_copy(entry, out, password, false)?,
        (DataRef::Lzh { .. }, _) => lzh_copy(path, entry, out, false)?,
        (DataRef::Uue { start, end, base64 }, _) => uue_copy(path, *start, *end, *base64, out)?,
        (DataRef::Z, _) => {
            let mut reader = z_reader(path)?;
            io::copy(&mut reader, out)?
        }
        (DataRef::Iso { extents }, _) | (DataRef::Udf { extents, inline: None }, _) => {
            let mut file = File::open(path)?;
            let mut total = 0u64;
            for &(off, size) in extents {
                if off == u64::MAX {
                    // UDF unrecorded/unallocated extent: zeros.
                    let zeros = [0u8; 32768];
                    let mut remaining = size;
                    while remaining > 0 {
                        let n = remaining.min(zeros.len() as u64);
                        out.write_all(&zeros[..n as usize])?;
                        remaining -= n;
                    }
                    total += size;
                    continue;
                }
                file.seek(SeekFrom::Start(off))?;
                total += io::copy(&mut Read::by_ref(&mut file).take(size), out)?;
            }
            total
        }
        (DataRef::Udf { inline: Some(data), .. }, _) => {
            out.write_all(data)?;
            data.len() as u64
        }
    };
    if written != entry.info.size {
        return Err(corrupt(
            kind,
            &format!(
                "{} decoded to {written} bytes, header says {}",
                entry.info.name, entry.info.size
            ),
        ));
    }
    Ok(written)
}

// ---- compress (.Z) LZW ----

struct ZDecoder<R: Read> {
    inner: R,
    maxbits: u32,
    block_mode: bool,
    width: u32,
    free_ent: u32,
    prev_code: Option<u32>,
    prev_first: u8,
    prefix: Vec<u32>,
    suffix: Vec<u8>,
    stack: Vec<u8>,
    out: std::collections::VecDeque<u8>,
    block: Vec<u8>,
    block_bits: usize,
    bit_pos: usize,
    finished: bool,
}

impl<R: Read> ZDecoder<R> {
    fn new(mut inner: R) -> io::Result<Self> {
        let mut header = [0u8; 3];
        inner.read_exact(&mut header)?;
        if header[0] != 0x1f || header[1] != 0x9d {
            return Err(corrupt(Kind::Z, "missing 1F 9D magic"));
        }
        let maxbits = (header[2] & 0x1f) as u32;
        if !(9..=16).contains(&maxbits) {
            return Err(corrupt(Kind::Z, &format!("invalid max code bits {maxbits}")));
        }
        let block_mode = header[2] & 0x80 != 0;
        let size = 1usize << maxbits;
        let mut prefix = vec![u32::MAX; size];
        let mut suffix = vec![0u8; size];
        for i in 0..256 {
            suffix[i] = i as u8;
        }
        prefix[256] = u32::MAX;
        Ok(Self {
            inner,
            maxbits,
            block_mode,
            width: 9,
            free_ent: if block_mode { 257 } else { 256 },
            prev_code: None,
            prev_first: 0,
            prefix,
            suffix,
            stack: Vec::new(),
            out: std::collections::VecDeque::new(),
            block: Vec::new(),
            block_bits: 0,
            bit_pos: 0,
            finished: false,
        })
    }

    /// Codes are packed LSB-first in blocks of `width` bytes
    /// (8 codes); a width change or clear code discards the rest
    /// of the current block, mirroring ncompress output().
    fn read_code(&mut self) -> io::Result<Option<u32>> {
        // Decoder free_ent lags the encoder by one entry, so the
        // width grows one code earlier than the encoder's check.
        if self.free_ent > (1u32 << self.width) - 2 && self.width < self.maxbits {
            self.width += 1;
            self.bit_pos = self.block_bits; // discard block rest
        }
        if self.bit_pos + self.width as usize > self.block_bits {
            self.block.clear();
            self.block.resize(self.width as usize, 0);
            let mut filled = 0;
            while filled < self.block.len() {
                match self.inner.read(&mut self.block[filled..])? {
                    0 => break,
                    n => filled += n,
                }
            }
            self.block.truncate(filled);
            self.block_bits = filled * 8;
            self.bit_pos = 0;
            if self.width as usize > self.block_bits {
                return Ok(None);
            }
        }
        let mut code = 0u32;
        for i in 0..self.width as usize {
            let bit = self.bit_pos + i;
            if (self.block[bit / 8] >> (bit % 8)) & 1 != 0 {
                code |= 1 << i;
            }
        }
        self.bit_pos += self.width as usize;
        Ok(Some(code))
    }

    fn step(&mut self) -> io::Result<()> {
        let Some(code) = self.read_code()? else {
            self.finished = true;
            return Ok(());
        };
        if self.block_mode && code == 256 {
            self.width = 9;
            self.free_ent = 257;
            self.prev_code = None;
            self.bit_pos = self.block_bits; // discard block rest
            return Ok(());
        }
        let Some(prev) = self.prev_code else {
            if code >= 256 {
                return Err(corrupt(Kind::Z, "first code is not a literal"));
            }
            self.out.push_back(code as u8);
            self.prev_code = Some(code);
            self.prev_first = code as u8;
            return Ok(());
        };
        if code > self.free_ent {
            return Err(corrupt(Kind::Z, "code beyond dictionary"));
        }
        self.stack.clear();
        let mut cur = code;
        if cur == self.free_ent {
            self.stack.push(self.prev_first);
            cur = prev;
        }
        while cur >= 256 {
            self.stack.push(self.suffix[cur as usize]);
            cur = self.prefix[cur as usize];
            if cur == u32::MAX {
                return Err(corrupt(Kind::Z, "broken dictionary chain"));
            }
        }
        let first = self.suffix[cur as usize];
        self.stack.push(first);
        while let Some(b) = self.stack.pop() {
            self.out.push_back(b);
        }
        if self.free_ent < (1u32 << self.maxbits) {
            let idx = self.free_ent as usize;
            self.prefix[idx] = prev;
            self.suffix[idx] = first;
            self.free_ent += 1;
        }
        self.prev_code = Some(code);
        self.prev_first = first;
        Ok(())
    }
}

impl<R: Read> Read for ZDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.out.is_empty() && !self.finished {
            self.step()?;
        }
        let mut n = 0;
        while n < buf.len() {
            match self.out.pop_front() {
                Some(b) => {
                    buf[n] = b;
                    n += 1;
                }
                None => break,
            }
        }
        Ok(n)
    }
}

pub fn z_reader(path: &Path) -> io::Result<Box<dyn Read>> {
    Ok(Box::new(ZDecoder::new(File::open(path)?)?))
}

fn z_parse(path: &Path) -> io::Result<Vec<Parsed>> {
    // Size is only known by decoding; validate the whole stream.
    let mut reader = z_reader(path)?;
    let size = io::copy(&mut reader, &mut io::sink())?;
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let stem = name
        .strip_suffix(".Z")
        .or_else(|| name.strip_suffix(".z"))
        .unwrap_or(&name)
        .to_string();
    let mut info = LegacyEntry::file(if stem.is_empty() { "file".into() } else { stem }, size);
    info.packed = std::fs::metadata(path).ok().map(|m| m.len());
    Ok(vec![Parsed { info, data: DataRef::Z }])
}

// ---- CAB ----

struct CabFolder {
    data_offset: u64,
    blocks: u16,
    compression: u16,
}

struct CabRawEntry {
    info: LegacyEntry,
    i_folder: u16,
    offset: u64,
}

/// One cabinet file of a (possibly multi-cabinet) set.
struct CabOne {
    path: std::path::PathBuf,
    folders: Vec<CabFolder>,
    entries: Vec<CabRawEntry>,
    data_reserve: usize,
    prev: Option<String>,
    next: Option<String>,
    /// Declared cabinet size (cbCabinet): the archive end
    /// inside this file, whatever follows it.
    declared_size: u64,
    /// Offset of the file table and the end of the
    /// header/folder-table area it must tile against,
    /// the end of the file table, and whether the
    /// fixed header fields are in their legal form
    /// (reserved fields zero, version 1.3, known flags).
    coff_files: u64,
    header_end: u64,
    file_table_end: u64,
    header_form_ok: bool,
    /// Reserve area sizes and where the folder table
    /// starts, so the tiling check can judge the
    /// reserve bytes themselves.
    header_reserve: u64,
    folder_reserve: usize,
    folder_table_start: u64,
    /// Set identity and this cabinet's index in its set:
    /// a cabinet past the first, or a chain whose set or
    /// sequence disagrees, is one piece of a larger
    /// archive, never a plain single file.
    set_id: u16,
    i_cabinet: u16,
}

fn cab_checksum(data: &[u8], mut seed: u32) -> u32 {
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        seed ^= u32le(c);
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut last = [0u8; 4];
        last[..rem.len()].copy_from_slice(rem);
        seed ^= u32le(&last);
    }
    seed
}

fn cab_read_cstring(file: &mut File, pos: &mut u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut b = [0u8; 1];
        read_at(file, *pos, &mut b)
            .map_err(|_| corrupt(Kind::Cab, "truncated string in header"))?;
        *pos += 1;
        if b[0] == 0 {
            return Ok(out);
        }
        out.push(b[0]);
        if out.len() > 65536 {
            return Err(corrupt(Kind::Cab, "unterminated string in header"));
        }
    }
}

fn cab_parse_one(path: &Path) -> io::Result<CabOne> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut header = [0u8; 36];
    read_at(&mut file, 0, &mut header).map_err(|_| corrupt(Kind::Cab, "file too small"))?;
    if &header[0..4] != b"MSCF" {
        return Err(corrupt(Kind::Cab, "missing MSCF signature"));
    }
    let coff_files = u32le(&header[16..20]) as u64;
    let c_folders = u16le(&header[26..28]) as usize;
    let c_files = u16le(&header[28..30]) as usize;
    let flags = u16le(&header[30..32]);
    let mut pos = 36u64;
    let (mut folder_reserve, mut data_reserve) = (0usize, 0usize);
    let mut header_reserve = 0u64;
    if flags & 0x0004 != 0 {
        let mut reserve = [0u8; 4];
        read_at(&mut file, pos, &mut reserve)?;
        header_reserve = u16le(&reserve[0..2]) as u64;
        folder_reserve = reserve[2] as usize;
        data_reserve = reserve[3] as usize;
        pos += 4 + header_reserve;
    }
    let mut prev = None;
    let mut next = None;
    if flags & 0x0001 != 0 {
        prev = Some(decode_name(&cab_read_cstring(&mut file, &mut pos)?));
        cab_read_cstring(&mut file, &mut pos)?; // previous disk
    }
    if flags & 0x0002 != 0 {
        next = Some(decode_name(&cab_read_cstring(&mut file, &mut pos)?));
        cab_read_cstring(&mut file, &mut pos)?; // next disk
    }
    let folder_table_start = pos;
    let mut folders = Vec::new();
    for _ in 0..c_folders {
        let mut fh = [0u8; 8];
        read_at(&mut file, pos, &mut fh)
            .map_err(|_| corrupt(Kind::Cab, "truncated folder table"))?;
        folders.push(CabFolder {
            data_offset: u32le(&fh[0..4]) as u64,
            blocks: u16le(&fh[4..6]),
            compression: u16le(&fh[6..8]),
        });
        pos += 8 + folder_reserve as u64;
    }
    let mut entries = Vec::new();
    let mut fpos = coff_files;
    for _ in 0..c_files {
        let mut fh = [0u8; 16];
        read_at(&mut file, fpos, &mut fh)
            .map_err(|_| corrupt(Kind::Cab, "truncated file table"))?;
        let size = u32le(&fh[0..4]) as u64;
        let folder_offset = u32le(&fh[4..8]) as u64;
        let i_folder = u16le(&fh[8..10]);
        let date = u16le(&fh[10..12]);
        let time = u16le(&fh[12..14]);
        let attribs = u16le(&fh[14..16]);
        fpos += 16;
        let raw_name = cab_read_cstring(&mut file, &mut fpos)?;
        let name = decode_name(&raw_name).replace('\\', "/");
        let is_dir = attribs & 0x10 != 0 || name.ends_with('/');
        let mut info = LegacyEntry::file(name, size);
        info.is_dir = is_dir;
        info.mtime = dos_to_unix(time, date);
        if is_dir {
            info.mode = 0o40755;
        } else if attribs & 0x01 != 0 {
            info.mode = 0o100444; // read-only attribute
        }
        if !matches!(i_folder, 0xFFFD | 0xFFFE | 0xFFFF)
            && (i_folder as usize) >= folders.len()
        {
            return Err(corrupt(
                Kind::Cab,
                &format!("file references missing folder {i_folder}"),
            ));
        }
        entries.push(CabRawEntry { info, i_folder, offset: folder_offset });
    }
    let _ = file_len;
    // Fixed header form: reserved fields zero, version
    // minor 3 / major 1, and only the three defined
    // flag bits (prev, next, reserve present).
    let header_form_ok = header[4..8] == [0; 4]
        && header[12..16] == [0; 4]
        && header[20..24] == [0; 4]
        && header[24] == 3
        && header[25] == 1
        && flags & !0x0007 == 0;
    Ok(CabOne {
        path: path.to_path_buf(),
        folders,
        entries,
        data_reserve,
        prev,
        next,
        declared_size: u32le(&header[8..12]) as u64,
        coff_files,
        header_end: pos,
        file_table_end: fpos,
        header_form_ok,
        header_reserve,
        folder_reserve,
        folder_table_start,
        set_id: u16le(&header[32..34]),
        i_cabinet: u16le(&header[34..36]),
    })
}

/// Resolve a prev/next cabinet name next to `path`. Only the
/// file-name part is honoured, so a stored path cannot make
/// us read outside the cabinet's own directory.
fn cab_sibling(path: &Path, name: &str) -> Option<std::path::PathBuf> {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name);
    if base.is_empty() {
        return None;
    }
    let candidate = path.with_file_name(base);
    candidate.is_file().then_some(candidate)
}

/// Parse a cabinet set: follow prev/next cabinet links so a
/// folder (and the files in it) split across cabinets decodes
/// as one stream. A missing neighbour does not fail listing;
/// only the entries continued into it fail, naming the file.
fn cab_parse(path: &Path) -> io::Result<Vec<Parsed>> {
    // Walk to the first cabinet of the set.
    let mut first = cab_parse_one(path)?;
    let mut guard = 0;
    while let Some(prev_name) = first.prev.clone() {
        guard += 1;
        if guard > 256 {
            return Err(corrupt(Kind::Cab, "cabinet chain too long"));
        }
        match cab_sibling(&first.path, &prev_name) {
            Some(prev_path) if prev_path != first.path => {
                first = cab_parse_one(&prev_path)?;
            }
            _ => break,
        }
    }
    let mut cabinets = vec![first];
    loop {
        let last = cabinets.last().unwrap();
        let Some(next_name) = last.next.clone() else { break };
        if cabinets.len() > 256 {
            return Err(corrupt(Kind::Cab, "cabinet chain too long"));
        }
        match cab_sibling(&last.path, &next_name) {
            Some(next_path) if cabinets.iter().all(|c| c.path != next_path) => {
                cabinets.push(cab_parse_one(&next_path)?);
            }
            _ => break,
        }
    }

    // The cabinets found must be one set in sequence:
    // a different set identity or a skipped index means
    // the chain spliced cabinets from different sets,
    // and decoding across the splice would fabricate a
    // folder neither set holds.
    for pair in cabinets.windows(2) {
        if pair[0].set_id != pair[1].set_id
            || pair[1].i_cabinet != pair[0].i_cabinet.wrapping_add(1)
        {
            return Err(corrupt(
                Kind::Cab,
                "cabinet chain set or sequence disagrees",
            ));
        }
    }

    // Global folder list. A folder split across a boundary
    // is the last folder of one cabinet and the first folder
    // of the next; merge those into one segment list.
    let mut folders: Vec<CabFolderRef> = Vec::new();
    // Per cabinet: global index of each of its folders.
    let mut folder_map: Vec<Vec<usize>> = Vec::new();
    for (ci, cab) in cabinets.iter().enumerate() {
        let split_from_prev = ci > 0
            && !cab.folders.is_empty()
            && !cabinets[ci - 1].folders.is_empty()
            && (cab.entries.iter().any(|e| matches!(e.i_folder, 0xFFFD | 0xFFFF))
                || cabinets[ci - 1]
                    .entries
                    .iter()
                    .any(|e| matches!(e.i_folder, 0xFFFE | 0xFFFF)));
        let mut map = Vec::new();
        for (fi, folder) in cab.folders.iter().enumerate() {
            let segment = CabSegment {
                path: cab.path.clone(),
                data_offset: folder.data_offset,
                blocks: folder.blocks,
                data_reserve: cab.data_reserve,
            };
            if fi == 0 && split_from_prev {
                let global = *folder_map[ci - 1].last().unwrap();
                if folders[global].compression != folder.compression {
                    return Err(corrupt(
                        Kind::Cab,
                        "split folder compression changes across cabinets",
                    ));
                }
                folders[global].segments.push(segment);
                map.push(global);
            } else {
                folders.push(CabFolderRef {
                    compression: folder.compression,
                    segments: vec![segment],
                });
                map.push(folders.len() - 1);
            }
        }
        folder_map.push(map);
    }

    let mut entries: Vec<Parsed> = Vec::new();
    let mut seen: HashSet<(String, u64, u64)> = HashSet::new();
    for (ci, cab) in cabinets.iter().enumerate() {
        for raw in &cab.entries {
            // A continued file is listed in every cabinet it
            // spans, with the same name/size/folder offset.
            let key = (raw.info.name.clone(), raw.info.size, raw.offset);
            if matches!(raw.i_folder, 0xFFFD | 0xFFFE | 0xFFFF) && !seen.insert(key) {
                continue;
            }
            let (folder, missing) = match raw.i_folder {
                // Continued from previous: first folder here,
                // merged with the previous cabinet's last.
                0xFFFD | 0xFFFF => {
                    if ci == 0 {
                        // Continued from a previous cabinet we
                        // do not have (named or not).
                        (
                            None,
                            Some(
                                cab.prev
                                    .clone()
                                    .unwrap_or_else(|| "(previous cabinet)".into()),
                            ),
                        )
                    } else if raw.i_folder == 0xFFFF
                        && ci + 1 == cabinets.len()
                    {
                        (
                            None,
                            Some(
                                cab.next
                                    .clone()
                                    .unwrap_or_else(|| "(next cabinet)".into()),
                            ),
                        )
                    } else {
                        (
                            folder_map[ci].first().map(|&g| folders[g].clone()),
                            None,
                        )
                    }
                }
                // Continued to next: last folder here.
                0xFFFE => {
                    if ci + 1 == cabinets.len() {
                        (
                            None,
                            Some(
                                cab.next
                                    .clone()
                                    .unwrap_or_else(|| "(next cabinet)".into()),
                            ),
                        )
                    } else {
                        (
                            folder_map[ci].last().map(|&g| folders[g].clone()),
                            None,
                        )
                    }
                }
                i => (Some(folders[folder_map[ci][i as usize]].clone()), None),
            };
            entries.push(Parsed {
                info: raw.info.clone(),
                data: DataRef::Cab { folder, offset: raw.offset, missing },
            });
        }
    }
    if entries.is_empty() {
        return Err(corrupt(Kind::Cab, "no entries found"));
    }
    Ok(entries)
}

/// One folder's CFDATA blocks across every cabinet segment,
/// yielded one at a time: (compressed payload, uncompressed
/// size). A payload is at most 64 KiB by the format's u16
/// size field, so decoding a folder of any size holds one
/// block plus the decoder's own window, never the folder.
struct CabBlockReader<'a> {
    folder: &'a CabFolderRef,
    segment: usize,
    file: Option<File>,
    pos: u64,
    remaining: u16,
}

impl<'a> CabBlockReader<'a> {
    fn new(folder: &'a CabFolderRef) -> Self {
        Self { folder, segment: 0, file: None, pos: 0, remaining: 0 }
    }

    fn next_block(&mut self) -> io::Result<Option<(Vec<u8>, u16)>> {
        loop {
            if self.remaining == 0 {
                let Some(segment) = self.folder.segments.get(self.segment)
                else {
                    return Ok(None);
                };
                self.file = Some(File::open(&segment.path)?);
                self.pos = segment.data_offset;
                self.remaining = segment.blocks;
                self.segment += 1;
                continue;
            }
            let segment = &self.folder.segments[self.segment - 1];
            let file = self.file.as_mut().expect("segment file open");
            let mut dh = [0u8; 8];
            read_at(file, self.pos, &mut dh).map_err(|_| {
                corrupt(Kind::Cab, "truncated data block header")
            })?;
            let csum = u32le(&dh[0..4]);
            let cb_data = u16le(&dh[4..6]) as usize;
            let cb_uncomp = u16le(&dh[6..8]);
            let mut payload = vec![0u8; segment.data_reserve + cb_data];
            read_at(file, self.pos + 8, &mut payload)
                .map_err(|_| corrupt(Kind::Cab, "truncated data block"))?;
            if csum != 0 {
                // Checksum covers cbData..end of block. The
                // header part is a whole number of checksum
                // words, so the two parts chain directly.
                let seed = cab_checksum(&dh[4..8], 0);
                if cab_checksum(&payload, seed) != csum {
                    return Err(corrupt(
                        Kind::Cab,
                        "data block checksum mismatch",
                    ));
                }
            }
            self.pos += 8 + payload.len() as u64;
            self.remaining -= 1;
            payload.drain(..segment.data_reserve);
            return Ok(Some((payload, cb_uncomp)));
        }
    }
}

/// The folder's declared totals, from block headers alone:
/// (uncompressed size, compressed payload size). Knowing the
/// uncompressed total before decoding keeps the entry slice
/// check ahead of any output, and the compressed total is
/// the length of the stream an LZX folder decodes from.
fn cab_folder_totals(folder: &CabFolderRef) -> io::Result<(u64, u64)> {
    let mut total_uncomp = 0u64;
    let mut total_comp = 0u64;
    for segment in &folder.segments {
        let mut file = File::open(&segment.path)?;
        let mut pos = segment.data_offset;
        for _ in 0..segment.blocks {
            let mut dh = [0u8; 8];
            read_at(&mut file, pos, &mut dh).map_err(|_| {
                corrupt(Kind::Cab, "truncated data block header")
            })?;
            let cb_data = u16le(&dh[4..6]) as u64;
            total_comp += cb_data;
            total_uncomp += u16le(&dh[6..8]) as u64;
            pos += 8 + segment.data_reserve as u64 + cb_data;
        }
    }
    Ok((total_uncomp, total_comp))
}

/// A folder's compressed payloads as one byte stream, for
/// the LZX decoder, whose stream runs across block
/// boundaries. One block is held at a time; loading a block
/// validates its checksum, so draining the stream to its
/// end validates every block even when the decoder stops
/// early.
struct CabFolderReader<'a> {
    blocks: CabBlockReader<'a>,
    current: Vec<u8>,
    offset: usize,
}

impl<'a> CabFolderReader<'a> {
    fn new(folder: &'a CabFolderRef) -> Self {
        Self {
            blocks: CabBlockReader::new(folder),
            current: Vec::new(),
            offset: 0,
        }
    }
}

impl Read for CabFolderReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.offset >= self.current.len() {
            match self.blocks.next_block()? {
                Some((payload, _)) => {
                    self.current = payload;
                    self.offset = 0;
                }
                None => return Ok(0),
            }
        }
        let n = (self.current.len() - self.offset).min(out.len());
        out[..n].copy_from_slice(&self.current[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}

/// True when bytes past a decoder's consumed length
/// inside a declared compressed size carry nonzero
/// content. Zero bytes there are alignment padding; a
/// nonzero byte is data no entry accounts for, and a
/// rebuild would drop it without a word.
fn trailing_nonzero(bytes: &[u8], consumed: u64) -> bool {
    bytes
        .get(consumed as usize..)
        .is_some_and(|tail| tail.iter().any(|b| *b != 0))
}

fn cab_copy(
    folder: &CabFolderRef,
    offset: u64,
    size: u64,
    out: &mut dyn Write,
    strict: bool,
) -> io::Result<u64> {
    let (total_uncomp, total_comp) = cab_folder_totals(folder)?;
    if offset > total_uncomp || size > total_uncomp - offset {
        return Err(corrupt(Kind::Cab, "file extends past end of its folder"));
    }
    let mut sink = SkipTake::new(out, offset, size);
    let compression = folder.compression;
    // Blocks stream into the decoder one at a time; the
    // folder itself is never held whole.
    let mut blocks = CabBlockReader::new(folder);
    match compression & 0x000f {
        0 => {
            while let Some((payload, cb_uncomp)) = blocks.next_block()? {
                if payload.len() < cb_uncomp as usize {
                    return Err(corrupt(Kind::Cab, "stored block shorter than declared"));
                }
                if strict && trailing_nonzero(&payload, cb_uncomp as u64) {
                    return Err(corrupt(
                        Kind::Cab,
                        "stored block carries data past its declared size",
                    ));
                }
                sink.write_all(&payload[..cb_uncomp as usize])?;
            }
        }
        1 => {
            // MSZIP: each block is 'CK' + raw deflate; the 32 KiB
            // dictionary carries over between blocks in a folder.
            let mut history: Vec<u8> = Vec::new();
            while let Some((payload, cb_uncomp)) = blocks.next_block()? {
                if payload.len() < 2 || &payload[0..2] != b"CK" {
                    return Err(corrupt(Kind::Cab, "MSZIP block missing CK signature"));
                }
                // Plain deflate with preset history; the
                // bundled flate2 backend cannot set a
                // dictionary, so use the in-tree decoder.
                // Bounded by the declared block size.
                let mut decoder =
                    Deflate64Decoder::plain_with_history(&payload[2..], &history);
                let mut chunk = Vec::new();
                decoder
                    .by_ref()
                    .take(cb_uncomp as u64 + 1)
                    .read_to_end(&mut chunk)
                    .map_err(|e| corrupt(Kind::Cab, &format!("MSZIP deflate error: {e}")))?;
                if chunk.len() != cb_uncomp as usize {
                    return Err(corrupt(Kind::Cab, "MSZIP block size mismatch"));
                }
                if strict
                    && trailing_nonzero(&payload, 2 + decoder.consumed_ceil())
                {
                    return Err(corrupt(
                        Kind::Cab,
                        "MSZIP block carries data past the deflate stream",
                    ));
                }
                sink.write_all(&chunk)?;
                history.extend_from_slice(&chunk);
                if history.len() > 32768 {
                    history.drain(..history.len() - 32768);
                }
            }
        }
        3 => {
            let window_bits = ((compression >> 8) & 0x1f) as u32;
            if !(15..=21).contains(&window_bits) {
                return Err(corrupt(
                    Kind::Cab,
                    &format!("invalid LZX window size {window_bits}"),
                ));
            }
            // The LZX stream runs across block boundaries;
            // the folder reader feeds it block by block.
            lzx_decompress(
                CabFolderReader::new(folder),
                total_comp,
                window_bits,
                total_uncomp,
                &mut sink,
                strict,
            )?;
        }
        2 => {
            // Quantum: window exponent in bits 8-12, level in
            // bits 4-7 (level does not affect decoding). The
            // arithmetic coder restarts per CFDATA block; the
            // adaptive models and dictionary persist.
            let window_bits = ((compression >> 8) & 0x1f) as u32;
            if !(10..=21).contains(&window_bits) {
                return Err(corrupt(
                    Kind::Cab,
                    &format!("invalid Quantum window size {window_bits}"),
                ));
            }
            let mut decoder = QuantumDecoder::new(window_bits);
            while let Some((payload, cb_uncomp)) = blocks.next_block()? {
                decoder.decode_frame(
                    &payload,
                    cb_uncomp as u64,
                    &mut sink,
                    strict,
                )?;
            }
        }
        other => {
            return Err(bad(format!("unknown CAB compression type {other}")));
        }
    }
    if sink.seen != total_uncomp {
        return Err(corrupt(Kind::Cab, "folder decoded size mismatch"));
    }
    Ok(sink.written)
}

// ---- Quantum (CAB) ----
//
// LZ77 matches coded with a 16-bit adaptive arithmetic coder.
// Seven selectors: 0-3 pick one of four 64-symbol literal
// models, 4/5 are matches of length 3/4, 6 is a match of
// length 5-259 with its own length model. Position and length
// slots carry raw extra bits read directly from the stream
// (after the arithmetic coder's 16-bit lookahead, which is
// where the encoder interleaves them). Each CFDATA block is
// one frame: the arithmetic interval restarts, while the
// adaptive models and the dictionary carry over the folder.

const QUANTUM_POS_BASE: [u32; 42] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024,
    1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304,
    131072, 196608, 262144, 393216, 524288, 786432, 1048576, 1572864,
];
const QUANTUM_POS_EXTRA: [u32; 42] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12,
    12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18, 19, 19,
];
const QUANTUM_LEN_BASE: [u32; 27] = [
    0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 18, 22, 26, 30, 38, 46, 54, 62, 78, 94, 110, 126,
    158, 190, 222, 254,
];
const QUANTUM_LEN_EXTRA: [u32; 27] = [
    0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

/// Adaptive arithmetic model: symbols with cumulative
/// frequencies (each entry's cumulative frequency counts the
/// symbols below it in the table; a sentinel entry with
/// cumulative frequency 0 ends the table).
struct QuantumModel {
    syms: Vec<(u16, u32)>,
    reorder_in: u8,
}

impl QuantumModel {
    fn new(start: u16, count: u16) -> Self {
        let syms = (0..=count)
            .map(|i| (start + i, (count - i) as u32))
            .collect();
        Self { syms, reorder_in: 4 }
    }

    fn update(&mut self, index: usize) {
        for entry in &mut self.syms[..=index] {
            entry.1 += 8;
        }
        if self.syms[0].1 <= 3800 {
            return;
        }
        self.reorder_in -= 1;
        if self.reorder_in != 0 {
            // Halve every cumulative frequency, keeping each
            // entry strictly above the next.
            for i in (0..self.syms.len() - 1).rev() {
                self.syms[i].1 /= 2;
                if self.syms[i].1 <= self.syms[i + 1].1 {
                    self.syms[i].1 = self.syms[i + 1].1 + 1;
                }
            }
        } else {
            // Halve each symbol frequency (rounding up), sort
            // most frequent first with an exchange sort (the
            // exact tie order matters), rebuild cumulative
            // frequencies.
            let n = self.syms.len() - 1;
            let mut freqs: Vec<(u16, u32)> = (0..n)
                .map(|i| (self.syms[i].0, (self.syms[i].1 - self.syms[i + 1].1 + 1) >> 1))
                .collect();
            for i in 0..n.saturating_sub(1) {
                for j in i + 1..n {
                    if freqs[i].1 < freqs[j].1 {
                        freqs.swap(i, j);
                    }
                }
            }
            let mut cum = 0u32;
            for i in (0..n).rev() {
                cum += freqs[i].1;
                self.syms[i] = (freqs[i].0, cum);
            }
            self.reorder_in = 50;
        }
    }
}

/// MSB-first bit reader over one Quantum frame payload. Bits
/// past the end read as zero (some encoders omit the final
/// lookahead bytes); the caller bounds the overrun.
struct QuantumBits<'a> {
    data: &'a [u8],
    pos: usize,
}

impl QuantumBits<'_> {
    fn bit(&mut self) -> u32 {
        let byte = self.data.get(self.pos / 8).copied().unwrap_or(0);
        let bit = (byte >> (7 - (self.pos % 8))) & 1;
        self.pos += 1;
        bit as u32
    }
    fn bits(&mut self, n: u32) -> u32 {
        let mut value = 0u32;
        for _ in 0..n {
            value = (value << 1) | self.bit();
        }
        value
    }
}

struct QuantumDecoder {
    literal: [QuantumModel; 4],
    pos_len3: QuantumModel,
    pos_len4: QuantumModel,
    pos_long: QuantumModel,
    length: QuantumModel,
    selector: QuantumModel,
    window: Vec<u8>,
    wpos: usize,
}

impl QuantumDecoder {
    fn new(window_bits: u32) -> Self {
        // Position slots grow with the window; short matches
        // use fewer slots than long ones.
        let slots = (20 + 2 * (window_bits - 10)) as u16;
        Self {
            literal: [
                QuantumModel::new(0, 64),
                QuantumModel::new(64, 64),
                QuantumModel::new(128, 64),
                QuantumModel::new(192, 64),
            ],
            pos_len3: QuantumModel::new(0, slots.min(24)),
            pos_len4: QuantumModel::new(0, slots.min(36)),
            pos_long: QuantumModel::new(0, slots.min(42)),
            length: QuantumModel::new(0, 27),
            selector: QuantumModel::new(0, 7),
            window: vec![0u8; 1usize << window_bits],
            wpos: 0,
        }
    }

    fn decode_frame(
        &mut self,
        payload: &[u8],
        out_size: u64,
        sink: &mut SkipTake,
        strict: bool,
    ) -> io::Result<()> {
        if out_size == 0 {
            if strict && payload.iter().any(|b| *b != 0) {
                return Err(corrupt(
                    Kind::Cab,
                    "Quantum frame carries data behind a zero-size block",
                ));
            }
            return Ok(());
        }
        let mut bits = QuantumBits { data: payload, pos: 0 };
        let mut low: u32 = 0;
        let mut high: u32 = 0xffff;
        let mut code: u32 = bits.bits(16);
        let mask = self.window.len() - 1;
        let mut produced = 0u64;
        let mut out: Vec<u8> = Vec::with_capacity(32768);
        while produced < out_size {
            let selector = quantum_symbol(
                &mut self.selector,
                &mut bits,
                &mut low,
                &mut high,
                &mut code,
            )?;
            if selector < 4 {
                let byte = quantum_symbol(
                    &mut self.literal[selector as usize],
                    &mut bits,
                    &mut low,
                    &mut high,
                    &mut code,
                )? as u8;
                out.push(byte);
                self.window[self.wpos] = byte;
                self.wpos = (self.wpos + 1) & mask;
                produced += 1;
            } else {
                let (length, slot) = match selector {
                    4 => (
                        3u32,
                        quantum_symbol(
                            &mut self.pos_len3,
                            &mut bits,
                            &mut low,
                            &mut high,
                            &mut code,
                        )?,
                    ),
                    5 => (
                        4u32,
                        quantum_symbol(
                            &mut self.pos_len4,
                            &mut bits,
                            &mut low,
                            &mut high,
                            &mut code,
                        )?,
                    ),
                    _ => {
                        let len_slot = quantum_symbol(
                            &mut self.length,
                            &mut bits,
                            &mut low,
                            &mut high,
                            &mut code,
                        )? as usize;
                        let length = QUANTUM_LEN_BASE[len_slot]
                            + bits.bits(QUANTUM_LEN_EXTRA[len_slot])
                            + 5;
                        let slot = quantum_symbol(
                            &mut self.pos_long,
                            &mut bits,
                            &mut low,
                            &mut high,
                            &mut code,
                        )?;
                        (length, slot)
                    }
                };
                let slot = slot as usize;
                let offset =
                    QUANTUM_POS_BASE[slot] + bits.bits(QUANTUM_POS_EXTRA[slot]) + 1;
                if offset as usize > self.window.len() {
                    return Err(corrupt(Kind::Cab, "Quantum match offset out of range"));
                }
                if produced + length as u64 > out_size {
                    return Err(corrupt(
                        Kind::Cab,
                        "Quantum match crosses frame boundary",
                    ));
                }
                for _ in 0..length {
                    let byte = self.window[(self.wpos + self.window.len() - offset as usize) & mask];
                    out.push(byte);
                    self.window[self.wpos] = byte;
                    self.wpos = (self.wpos + 1) & mask;
                }
                produced += length as u64;
            }
            if out.len() >= 32768 {
                sink.write_all(&out)?;
                out.clear();
            }
        }
        if !out.is_empty() {
            sink.write_all(&out)?;
        }
        // The frame holds every bit read, lookahead included;
        // tolerate a missing final lookahead (16 bits) but not
        // a truncated stream.
        if bits.pos > payload.len() * 8 + 16 {
            return Err(corrupt(Kind::Cab, "truncated Quantum frame"));
        }
        if strict
            && trailing_nonzero(payload, (bits.pos as u64).div_ceil(8))
        {
            return Err(corrupt(
                Kind::Cab,
                "Quantum frame carries data past the compressed stream",
            ));
        }
        Ok(())
    }
}

/// Decode one symbol from `model`, narrowing the arithmetic
/// interval and renormalizing (bit-plus-follow underflow
/// handling included).
fn quantum_symbol(
    model: &mut QuantumModel,
    bits: &mut QuantumBits,
    low: &mut u32,
    high: &mut u32,
    code: &mut u32,
) -> io::Result<u16> {
    let total = model.syms[0].1 as i64;
    let range = ((*high as i64 - *low as i64) & 0xffff) + 1;
    let freq = ((*code as i64 - *low as i64 + 1) * total - 1) / range;
    if freq < 0 || freq >= total {
        return Err(corrupt(Kind::Cab, "Quantum arithmetic code out of range"));
    }
    let mut i = 1usize;
    while (model.syms[i].1 as i64) > freq {
        i += 1;
    }
    let symbol = model.syms[i - 1].0;
    let cum_above = model.syms[i - 1].1 as u32;
    let cum_below = model.syms[i].1 as u32;
    let range = (*high - *low) + 1;
    *high = *low + (cum_above * range) / total as u32 - 1;
    *low += (cum_below * range) / total as u32;
    model.update(i - 1);
    for _ in 0..32 {
        if (*low & 0x8000) != (*high & 0x8000) {
            if (*low & 0x4000) != 0 && (*high & 0x4000) == 0 {
                *code ^= 0x4000;
                *low &= 0x3fff;
                *high |= 0x4000;
            } else {
                return Ok(symbol);
            }
        }
        *low = (*low << 1) & 0xffff;
        *high = ((*high << 1) | 1) & 0xffff;
        *code = ((*code << 1) | bits.bit()) & 0xffff;
    }
    Err(corrupt(Kind::Cab, "Quantum renormalization did not converge"))
}

// ---- LZX (CAB) ----

const LZX_POSITION_SLOTS: [usize; 7] = [30, 32, 34, 36, 38, 42, 50];
const LZX_EXTRA_BITS: [u32; 50] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
];

fn lzx_read_lengths<R: Read>(
    br: &mut BitReaderLzx<R>,
    prev: &mut [u8],
    count: usize,
) -> io::Result<()> {
    let mut pretree_lengths = [0u8; 20];
    for slot in pretree_lengths.iter_mut() {
        *slot = br.read(4) as u8;
    }
    let pretree = Huffman::from_lengths(&pretree_lengths)?;
    let mut i = 0;
    while i < count {
        let sym = pretree.decode(&mut || Ok(br.read(1)))?;
        match sym {
            17 => {
                let run = 4 + br.read(4) as usize;
                for _ in 0..run {
                    if i >= count {
                        return Err(corrupt(Kind::Cab, "LZX length run overflows tree"));
                    }
                    prev[i] = 0;
                    i += 1;
                }
            }
            18 => {
                let run = 20 + br.read(5) as usize;
                for _ in 0..run {
                    if i >= count {
                        return Err(corrupt(Kind::Cab, "LZX length run overflows tree"));
                    }
                    prev[i] = 0;
                    i += 1;
                }
            }
            19 => {
                let run = 4 + br.read(4) as usize;
                let delta = pretree.decode(&mut || Ok(br.read(1)))? as i32;
                for _ in 0..run {
                    if i >= count {
                        return Err(corrupt(Kind::Cab, "LZX length run overflows tree"));
                    }
                    prev[i] = (prev[i] as i32 - delta).rem_euclid(17) as u8;
                    i += 1;
                }
            }
            delta => {
                prev[i] = (prev[i] as i32 - delta as i32).rem_euclid(17) as u8;
                i += 1;
            }
        }
    }
    Ok(())
}

struct LzxState {
    window: Vec<u8>,
    window_pos: usize,
    output_total: u64,
    frame: Vec<u8>,
    frame_start: u64,
    intel_size: Option<u32>,
    r: [u32; 3],
}

impl LzxState {
    fn emit(&mut self, byte: u8, out: &mut dyn Write) -> io::Result<()> {
        self.window[self.window_pos] = byte;
        self.window_pos = (self.window_pos + 1) & (self.window.len() - 1);
        self.frame.push(byte);
        self.output_total += 1;
        if self.frame.len() == 32768 {
            self.flush_frame(out)?;
        }
        Ok(())
    }

    fn flush_frame(&mut self, out: &mut dyn Write) -> io::Result<()> {
        if let Some(file_size) = self.intel_size {
            // Intel E8 call translation, undone per 32 KiB frame.
            let mut i = 0;
            while i + 5 <= self.frame.len() {
                if self.frame[i] == 0xE8 {
                    let abs = i32::from_le_bytes([
                        self.frame[i + 1],
                        self.frame[i + 2],
                        self.frame[i + 3],
                        self.frame[i + 4],
                    ]);
                    let cur = (self.frame_start + i as u64) as i64;
                    if (abs as i64) >= -cur && (abs as i64) < file_size as i64 {
                        let rel = (abs as i64 - cur) as i32;
                        self.frame[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
                    }
                    i += 5;
                } else {
                    i += 1;
                }
            }
        }
        out.write_all(&self.frame)?;
        self.frame_start += self.frame.len() as u64;
        self.frame.clear();
        Ok(())
    }
}

fn lzx_decompress<R: Read>(
    stream: R,
    stream_len: u64,
    window_bits: u32,
    expected: u64,
    out: &mut dyn Write,
    strict: bool,
) -> io::Result<()> {
    let slots = LZX_POSITION_SLOTS[(window_bits - 15) as usize];
    let main_symbols = 256 + slots * 8;
    let mut position_base = [0u32; 50];
    for i in 1..50 {
        position_base[i] = position_base[i - 1] + (1u32 << LZX_EXTRA_BITS[i - 1]);
    }
    let mut br = BitReaderLzx::new(stream, stream_len);
    let intel_size = if br.read(1) != 0 {
        Some((br.read(16) << 16) | br.read(16))
    } else {
        None
    };
    let mut state = LzxState {
        window: vec![0u8; 1usize << window_bits],
        window_pos: 0,
        output_total: 0,
        frame: Vec::with_capacity(32768),
        frame_start: 0,
        intel_size,
        r: [1, 1, 1],
    };
    let mut main_lengths = vec![0u8; main_symbols];
    let mut length_lengths = vec![0u8; 249];
    while state.output_total < expected {
        if br.exhausted() {
            return Err(corrupt(Kind::Cab, "truncated LZX stream"));
        }
        let block_type = br.read(3);
        let block_length = ((br.read(16) << 8) | br.read(8)) as u64;
        if block_length == 0 || state.output_total + block_length > expected {
            return Err(corrupt(Kind::Cab, "invalid LZX block length"));
        }
        let block_end = state.output_total + block_length;
        br.take_error()?;
        match block_type {
            1 | 2 => {
                let aligned_tree = if block_type == 2 {
                    let mut lengths = [0u8; 8];
                    for slot in lengths.iter_mut() {
                        *slot = br.read(3) as u8;
                    }
                    Some(Huffman::from_lengths(&lengths)?)
                } else {
                    None
                };
                lzx_read_lengths(&mut br, &mut main_lengths[..256], 256)?;
                let rest = main_symbols - 256;
                lzx_read_lengths(&mut br, &mut main_lengths[256..], rest)?;
                lzx_read_lengths(&mut br, &mut length_lengths, 249)?;
                let main_tree = Huffman::from_lengths(&main_lengths)?;
                let length_tree = Huffman::from_lengths(&length_lengths)?;
                while state.output_total < block_end {
                    let sym = main_tree.decode(&mut || Ok(br.read(1)))? as usize;
                    if sym < 256 {
                        state.emit(sym as u8, out)?;
                        continue;
                    }
                    let slot = (sym - 256) / 8;
                    let length_header = (sym - 256) % 8;
                    let mut length = length_header + 2;
                    if length_header == 7 {
                        length += length_tree.decode(&mut || Ok(br.read(1)))? as usize;
                    }
                    if state.output_total + length as u64 > block_end {
                        return Err(corrupt(Kind::Cab, "LZX match overflows block"));
                    }
                    let offset = match slot {
                        0 => state.r[0],
                        1 => {
                            let offset = state.r[1];
                            state.r[1] = state.r[0];
                            state.r[0] = offset;
                            offset
                        }
                        2 => {
                            let offset = state.r[2];
                            state.r[2] = state.r[0];
                            state.r[0] = offset;
                            offset
                        }
                        _ => {
                            let extra = LZX_EXTRA_BITS[slot];
                            let value = if extra >= 3 {
                                match &aligned_tree {
                                    Some(tree) => {
                                        let high = if extra > 3 { br.read(extra - 3) } else { 0 };
                                        (high << 3)
                                            | tree.decode(&mut || Ok(br.read(1)))? as u32
                                    }
                                    None => br.read(extra),
                                }
                            } else {
                                br.read(extra)
                            };
                            let offset = position_base[slot] + value - 2;
                            state.r[2] = state.r[1];
                            state.r[1] = state.r[0];
                            state.r[0] = offset;
                            offset
                        }
                    };
                    if offset == 0
                        || offset as usize > state.window.len()
                        || offset as u64 > state.output_total
                    {
                        return Err(corrupt(Kind::Cab, "LZX match offset out of range"));
                    }
                    for _ in 0..length {
                        let idx = (state.window_pos + state.window.len() - offset as usize)
                            & (state.window.len() - 1);
                        let byte = state.window[idx];
                        state.emit(byte, out)?;
                    }
                }
            }
            3 => {
                br.align16();
                let mut raw = [0u8; 12];
                br.read_raw(&mut raw)?;
                for i in 0..3 {
                    state.r[i] = u32le(&raw[i * 4..i * 4 + 4]);
                }
                let mut remaining = block_length as usize;
                let mut buf = vec![0u8; remaining.min(32768)];
                while remaining > 0 {
                    let n = remaining.min(buf.len());
                    // read_raw pads odd lengths; only the final
                    // chunk of the block may be odd.
                    if n < remaining && n % 2 == 1 {
                        return Err(corrupt(Kind::Cab, "LZX uncompressed block split"));
                    }
                    let pad = br.read_raw(&mut buf[..n])?;
                    // An odd final chunk is followed by a
                    // pad byte the stream does not read;
                    // nonzero content there is unaccounted
                    // data, not alignment.
                    if strict && pad.is_some_and(|b| b != 0) {
                        return Err(corrupt(
                            Kind::Cab,
                            "LZX pad byte carries data",
                        ));
                    }
                    for &byte in &buf[..n] {
                        state.emit(byte, out)?;
                    }
                    remaining -= n;
                }
            }
            other => {
                return Err(corrupt(
                    Kind::Cab,
                    &format!("invalid LZX block type {other}"),
                ))
            }
        }
    }
    state.flush_frame(out)?;
    br.take_error()?;
    // Pull the rest of the folder through the source:
    // every remaining block checksum validates, and in
    // strict mode nonzero bytes past the consumed stream
    // are unaccounted data, not padding.
    br.drain_rest(strict)
}

// ---- ARJ ----

/// Offset of the first ARJ header, searching past a possible
/// self-extracting prefix. A candidate must have a sane basic
/// header size and a matching header CRC.
fn arj_offset(path: &Path) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    // Candidate validation budget: each candidate costs a
    // CRC over up to 2600 bytes, so a prefix packed with
    // forged candidates would otherwise amplify the scan
    // into far more work than the scan itself. Past the
    // budget the search fails closed (no offset) rather
    // than judging candidates without bound. The scan
    // itself covers the whole file in chunks: a payload
    // behind a stub larger than one chunk is still the
    // archive, and stopping at a fixed window would
    // report it absent.
    const OVERLAP: usize = 4 + 2600 + 4;
    let mut validations = 0u32;
    let mut base: u64 = 0;
    let mut tail: Vec<u8> = Vec::new();
    loop {
        let mut chunk = vec![0u8; 1 << 20];
        let n = file.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        chunk.truncate(n);
        let final_chunk = n < (1 << 20);
        let mut data = tail.clone();
        data.extend_from_slice(&chunk);
        let data_base = base - tail.len() as u64;
        // Candidates starting in the overlap tail are
        // judged again with the next chunk, where their
        // whole header fits; judging them here too would
        // spend the validation budget twice on one claim.
        let judge_end = if final_chunk {
            data.len()
        } else {
            data.len().saturating_sub(OVERLAP)
        };
        let mut i = 0;
        while i + 4 <= data.len() && i < judge_end {
            if data[i] == 0x60 && data[i + 1] == 0xea {
                let basic_size = u16le(&data[i + 2..i + 4]) as usize;
                if (30..=2600).contains(&basic_size)
                    && i + 4 + basic_size + 4 <= data.len()
                {
                    validations += 1;
                    if validations > 4096 {
                        return None;
                    }
                    if crc32(&data[i + 4..i + 4 + basic_size])
                        == u32le(&data[i + 4 + basic_size..i + 8 + basic_size])
                    {
                        return Some(data_base + i as u64);
                    }
                }
            }
            i += 1;
        }
        if final_chunk {
            return None;
        }
        let keep = OVERLAP.min(data.len());
        tail = data[data.len() - keep..].to_vec();
        base += n as u64;
    }
}

struct ArjOne {
    /// Entries with their local-header flags (0x01 garbled,
    /// 0x04 continues in next volume, 0x08 continued from
    /// previous volume).
    entries: Vec<(Parsed, u8)>,
    main_volume: bool,
    /// Offset of the first header (nonzero behind a stub)
    /// and the archive end: just past the end marker, or
    /// the file end when the marker is missing.
    offset: u64,
    end: u64,
    /// True when the end marker was present; a walk
    /// that merely ran out of file is truncated, not
    /// a complete archive.
    end_marker: bool,
    /// True when every header is one the entry list
    /// carries whole: no comment or label header, no
    /// extended header, no header comment, and no data
    /// behind a directory or zero-size entry.
    plain_ok: bool,
}

fn arj_parse_one(path: &Path) -> io::Result<ArjOne> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let offset = arj_offset(path)
        .ok_or_else(|| corrupt(Kind::Arj, "no ARJ header found"))?;
    let mut pos = offset;
    let mut entries = Vec::new();
    let mut first = true;
    let mut main_volume = false;
    let mut end = file_len;
    let mut end_marker = false;
    let mut plain_ok = true;
    loop {
        let mut magic = [0u8; 4];
        if read_at(&mut file, pos, &mut magic).is_err() {
            if first {
                return Err(corrupt(Kind::Arj, "truncated header"));
            }
            end = pos;
            break; // EOF where the end marker should be: tolerated
        }
        if magic[0] != 0x60 || magic[1] != 0xea {
            return Err(corrupt(Kind::Arj, "bad header magic"));
        }
        let basic_size = u16le(&magic[2..4]) as usize;
        if basic_size == 0 {
            end = pos + 4;
            end_marker = true;
            break; // end marker
        }
        if basic_size < 30 || pos + 4 + basic_size as u64 + 4 > file_len {
            return Err(corrupt(Kind::Arj, "invalid basic header size"));
        }
        let mut basic = vec![0u8; basic_size];
        read_at(&mut file, pos + 4, &mut basic)?;
        let mut crc_bytes = [0u8; 4];
        read_at(&mut file, pos + 4 + basic_size as u64, &mut crc_bytes)?;
        if crc32(&basic) != u32le(&crc_bytes) {
            return Err(corrupt(Kind::Arj, "header CRC mismatch"));
        }
        let mut data_pos = pos + 4 + basic_size as u64 + 4;
        // Extended headers: size, data, CRC; zero size
        // ends. Each extended header carries its own
        // CRC; skipping it unchecked would let damaged
        // or forged extension bytes pass as structure.
        let mut ext_count = 0u32;
        loop {
            let mut ext = [0u8; 2];
            read_at(&mut file, data_pos, &mut ext)
                .map_err(|_| corrupt(Kind::Arj, "truncated extended header"))?;
            let ext_size = u16le(&ext) as u64;
            data_pos += 2;
            if ext_size == 0 {
                break;
            }
            ext_count += 1;
            if ext_count > 4096 || data_pos + ext_size + 4 > file_len {
                return Err(corrupt(Kind::Arj, "extended header past end of file"));
            }
            let mut ext_data = vec![0u8; ext_size as usize];
            read_at(&mut file, data_pos, &mut ext_data)?;
            let mut ext_crc = [0u8; 4];
            read_at(&mut file, data_pos + ext_size, &mut ext_crc)?;
            if crc32(&ext_data) != u32le(&ext_crc) {
                return Err(corrupt(Kind::Arj, "extended header CRC mismatch"));
            }
            data_pos += ext_size + 4;
        }
        let first_hdr_size = basic[0] as usize;
        let host_os = basic[3];
        let flags = basic[4];
        let method = basic[5];
        let file_type = basic[6];
        let datetime = u32le(&basic[8..12]);
        let comp_size = u32le(&basic[12..16]) as u64;
        let orig_size = u32le(&basic[16..20]) as u64;
        let file_crc = u32le(&basic[20..24]);
        let access_mode = u16le(&basic[26..28]);
        // The main header is the first header only when
        // its type says so (2). An archive whose first
        // header is a file entry (a later volume part,
        // or a main header that was never written) lists
        // that entry like any other; assuming the first
        // header is always the main header silently
        // omitted it from every listing and conversion.
        let is_main = first && file_type == 2;
        first = false;
        if file_type > 5 {
            return Err(corrupt(
                Kind::Arj,
                &format!("unknown file type {file_type}"),
            ));
        }
        if first_hdr_size < 30 || first_hdr_size > basic_size {
            return Err(corrupt(Kind::Arj, "invalid first header size"));
        }
        // Content the entry list does not carry: an
        // extended header, a comment or label header, a
        // comment after the header name, bytes after
        // that comment, nonzero fields past the fixed
        // header, unknown flag bits, and data behind a
        // directory or zero-size entry. Listing still
        // shows the entries; the archive is not plain.
        if ext_count > 0
            || basic[30..first_hdr_size].iter().any(|b| *b != 0)
        {
            plain_ok = false;
        }
        {
            let name_area = &basic[first_hdr_size..];
            match name_area.iter().position(|&b| b == 0) {
                None => plain_ok = false,
                Some(name_end) => {
                    let comment = &name_area[name_end + 1..];
                    match comment.iter().position(|&b| b == 0) {
                        Some(comment_end)
                            if comment_end == 0
                                && comment[comment_end + 1..]
                                    .iter()
                                    .all(|b| *b == 0) => {}
                        _ => plain_ok = false,
                    }
                }
            }
        }
        if is_main {
            main_volume = flags & 0x04 != 0;
            if comp_size != 0 || orig_size != 0 || flags & !0x04 != 0 {
                plain_ok = false;
            }
        } else if file_type == 4 || file_type == 5 {
            // volume / chapter label: not a file entry
            plain_ok = false;
        } else if file_type == 2 {
            // comment header: not a file entry
            plain_ok = false;
        } else {
            if flags & !0x0f != 0
                || (orig_size == 0 && comp_size != 0)
                || (method == 0 && comp_size != orig_size)
            {
                plain_ok = false;
            }
            if entries.len() >= 1_000_000 {
                return Err(corrupt(Kind::Arj, "too many entries"));
            }
            let name_bytes = &basic[first_hdr_size..];
            let Some(name_end) = name_bytes.iter().position(|&b| b == 0) else {
                return Err(corrupt(Kind::Arj, "entry name is not terminated"));
            };
            let name = decode_name(&name_bytes[..name_end]).replace('\\', "/");
            if name.is_empty() {
                return Err(corrupt(Kind::Arj, "entry with an empty name"));
            }
            let is_dir = file_type == 3 || name.ends_with('/');
            if is_dir && (comp_size != 0 || orig_size != 0) {
                plain_ok = false;
            }
            let mut info = LegacyEntry::file(name, orig_size);
            info.packed = Some(comp_size);
            info.is_dir = is_dir;
            info.mtime = dos_to_unix((datetime & 0xffff) as u16, (datetime >> 16) as u16);
            info.crc = Some(file_crc);
            info.mode = if host_os == 3 {
                // Unix host: access mode carries permission bits.
                (if is_dir { 0o40000 } else { 0o100000 }) | (access_mode as u32 & 0o7777)
            } else if is_dir {
                0o40755
            } else {
                0o100644
            };
            let piece = ArjPiece {
                path: path.to_path_buf(),
                offset: data_pos,
                comp: comp_size,
                size: orig_size,
                method,
                garbled: flags & 0x01 != 0,
                modifier: basic[7],
                crc: file_crc,
            };
            entries.push((
                Parsed {
                    info,
                    data: DataRef::Arj { pieces: vec![piece], missing: None },
                },
                flags,
            ));
        }
        if data_pos + comp_size > file_len {
            return Err(corrupt(Kind::Arj, "entry data past end of file"));
        }
        pos = data_pos + comp_size;
    }
    Ok(ArjOne { entries, main_volume, offset, end, end_marker, plain_ok })
}

/// Volume file name for index `n` of a set whose first volume
/// is `first` (`.arj`, then `.a01`, `.a02`, ...).
fn arj_volume_name(first: &Path, n: usize) -> std::path::PathBuf {
    if n == 0 {
        return first.to_path_buf();
    }
    let name = first.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(&name);
    let upper = name.chars().any(|c| c.is_ascii_uppercase())
        && !name.chars().any(|c| c.is_ascii_lowercase());
    let ext = if upper {
        format!("A{n:02}")
    } else {
        format!("a{n:02}")
    };
    first.with_file_name(format!("{stem}.{ext}"))
}

/// Parse an ARJ volume set. Opening any volume finds the
/// first (`.arj`) when present and follows `.a01`, `.a02`, ...
/// while volumes say another follows. A file split across
/// volumes merges into one entry; a missing volume leaves
/// the entry listed with a clear extraction error.
fn arj_parse(path: &Path) -> io::Result<Vec<Parsed>> {
    // Locate the first volume: strip a .aNN suffix back to .arj.
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let lower = name.to_lowercase();
    let first_path = if lower.len() > 4
        && lower.as_bytes()[lower.len() - 4] == b'.'
        && lower.as_bytes()[lower.len() - 3] == b'a'
        && lower[lower.len() - 2..].chars().all(|c| c.is_ascii_digit())
    {
        let stem = &name[..name.len() - 4];
        let upper = name.chars().any(|c| c.is_ascii_uppercase())
            && !name.chars().any(|c| c.is_ascii_lowercase());
        let candidate =
            path.with_file_name(format!("{stem}.{}", if upper { "ARJ" } else { "arj" }));
        if candidate.is_file() {
            candidate
        } else {
            path.to_path_buf()
        }
    } else {
        path.to_path_buf()
    };

    let mut volumes = vec![arj_parse_one(&first_path)?];
    loop {
        let last = volumes.last().unwrap();
        let continues = last.main_volume
            || last.entries.iter().any(|(_, flags)| flags & 0x04 != 0);
        if !continues || volumes.len() > 100 {
            break;
        }
        let next = arj_volume_name(&first_path, volumes.len());
        if !next.is_file() {
            break;
        }
        volumes.push(arj_parse_one(&next)?);
    }
    let last_continues = volumes
        .last()
        .map(|v| v.main_volume || v.entries.iter().any(|(_, f)| f & 0x04 != 0))
        .unwrap_or(false);
    let missing_next = if last_continues {
        Some(
            arj_volume_name(&first_path, volumes.len())
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
        )
    } else {
        None
    };

    let volume_count = volumes.len();
    let mut continuing_name: Option<String> = None;
    let mut entries: Vec<Parsed> = Vec::new();
    for (vi, volume) in volumes.into_iter().enumerate() {
        for (mut parsed, flags) in volume.entries {
            if vi + 1 == volume_count && flags & 0x04 != 0 {
                continuing_name = Some(parsed.info.name.clone());
            }
            if flags & 0x08 != 0 {
                // Continued piece: append to the previous
                // entry of the same name.
                if let Some(prev) = entries
                    .iter_mut()
                    .rev()
                    .find(|e| e.info.name == parsed.info.name)
                {
                    if let (
                        DataRef::Arj { pieces, .. },
                        DataRef::Arj { pieces: mut more, .. },
                    ) = (&mut prev.data, parsed.data)
                    {
                        pieces.append(&mut more);
                    }
                    prev.info.size += parsed.info.size;
                    prev.info.packed = Some(
                        prev.info.packed.unwrap_or(0) + parsed.info.packed.unwrap_or(0),
                    );
                    continue;
                }
                // No previous piece: opened mid-set.
                if let DataRef::Arj { missing, .. } = &mut parsed.data {
                    *missing = Some(format!(
                        "the previous ARJ volume (this file starts in an earlier volume{})",
                        if vi == 0 { "" } else { " that was not found" }
                    ));
                }
            }
            entries.push(parsed);
        }
    }
    if let (Some(missing), Some(name)) = (missing_next, continuing_name) {
        // Only the entry that continues into the missing
        // volume is incomplete. (A volume flag on the main
        // header alone, with every file whole, still lists
        // and extracts cleanly.)
        for entry in entries.iter_mut().rev() {
            if entry.info.name == name {
                if let DataRef::Arj { missing: slot, .. } = &mut entry.data {
                    if slot.is_none() {
                        *slot = Some(missing);
                    }
                }
                break;
            }
        }
    }
    if entries.is_empty() {
        return Err(corrupt(Kind::Arj, "no entries found"));
    }
    Ok(entries)
}

fn arj_copy(
    entry: &Parsed,
    out: &mut dyn Write,
    password: Option<&str>,
    strict: bool,
) -> io::Result<u64> {
    let DataRef::Arj { pieces, missing } = &entry.data else {
        return Err(bad("internal error: ARJ entry expected"));
    };
    if let Some(missing) = missing {
        return Err(bad(format!(
            "{} is split across ARJ volumes and {missing} was not found next to this volume",
            entry.info.name
        )));
    }
    let mut total = 0u64;
    for piece in pieces {
        total += arj_copy_piece(entry, piece, out, password, strict)?;
    }
    Ok(total)
}

fn arj_copy_piece(
    entry: &Parsed,
    piece: &ArjPiece,
    out: &mut dyn Write,
    password: Option<&str>,
    strict: bool,
) -> io::Result<u64> {
    if piece.size == 0 && !strict {
        return Ok(0);
    }
    // Read the compressed piece (bounded by the header) so a
    // garbled piece can be decrypted in place: classic ARJ
    // garble XORs each compressed byte with the cycling
    // password byte and the header's modifier byte.
    let mut data = vec![0u8; piece.comp as usize];
    {
        let mut file = File::open(&piece.path)?;
        file.seek(SeekFrom::Start(piece.offset))?;
        file.read_exact(&mut data)
            .map_err(|_| corrupt(Kind::Arj, "truncated entry data"))?;
    }
    if piece.garbled {
        let password = password.filter(|p| !p.is_empty()).ok_or_else(|| {
            crate::bad_password(format!(
                "password required: {} is password-encrypted (ARJ garbled)",
                entry.info.name
            ))
        })?;
        let pw = password.as_bytes();
        for (i, byte) in data.iter_mut().enumerate() {
            *byte ^= pw[i % pw.len()] ^ piece.modifier;
        }
    }
    let mut crc = Crc32::new();
    let mut total = 0u64;
    let mut write_chunk = |chunk: &[u8], out: &mut dyn Write| -> io::Result<()> {
        crc.update(chunk);
        out.write_all(chunk)?;
        total += chunk.len() as u64;
        Ok(())
    };
    let decode_result = match piece.method {
        0 => {
            if piece.comp != piece.size {
                return Err(corrupt(Kind::Arj, "stored entry size mismatch"));
            }
            write_chunk(&data, out).map(|_| piece.comp)
        }
        // Methods 1-3 share the static-Huffman LZSS coding
        // (510 character/length symbols, 17 position symbols,
        // 64 KiB dictionary, space-filled); they differ in
        // encoder search effort, which does not change the
        // bitstream grammar.
        1..=3 => static_huffman_decode(
            io::Cursor::new(data.as_slice()),
            Kind::Arj,
            16,
            piece.size,
            &mut |chunk| write_chunk(chunk, out),
        ),
        // Method 4 is a different, bit-level LZ77 with no
        // Huffman stage (see arj_method4_decode).
        4 => arj_method4_decode(&data, piece.size, &mut |chunk| {
            write_chunk(chunk, out)
        }),
        method => {
            return Err(bad(format!(
                "ARJ compression method {method} for {} is not supported (stored method 0 and methods 1-4 are)",
                entry.info.name
            )))
        }
    };
    let consumed = match decode_result {
        Ok(consumed) => consumed,
        Err(e) => {
            if piece.garbled {
                return Err(crate::bad_password(format!(
                    "wrong password: decryption of {} failed ({e})",
                    entry.info.name
                )));
            }
            return Err(e);
        }
    };
    if strict && trailing_nonzero(&data, consumed) {
        return Err(corrupt(
            Kind::Arj,
            "entry carries data past the compressed stream",
        ));
    }
    if crc.finish() != piece.crc {
        if piece.garbled {
            return Err(crate::bad_password(format!(
                "wrong password: CRC mismatch decrypting {}",
                entry.info.name
            )));
        }
        return Err(corrupt(
            Kind::Arj,
            &format!("CRC mismatch for {}", entry.info.name),
        ));
    }
    Ok(total)
}

/// ARJ method 4 ("fastest"): MSB-first bit stream. Each item
/// starts with a length code: up to 7 one bits in unary,
/// ended early by a zero bit, then as many payload bits as
/// there were ones, added to the sizes of the ranges skipped
/// (code 0 is a literal, followed by 8 bits; any other code
/// c is a match of c + 2 bytes). A match then carries a
/// position code of the same shape with up to 4 ones and
/// 9 + ones payload bits, giving offsets 0..=15871 where
/// offset 0 means the previous byte. The dictionary starts
/// space-filled, like methods 1-3.
fn arj_method4_decode(
    data: &[u8],
    size: u64,
    write: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<u64> {
    struct Bits<'a> {
        data: &'a [u8],
        pos: usize,
    }
    impl Bits<'_> {
        fn bit(&mut self) -> io::Result<u32> {
            let byte = self
                .data
                .get(self.pos / 8)
                .ok_or_else(|| corrupt(Kind::Arj, "truncated method 4 stream"))?;
            let bit = (byte >> (7 - (self.pos % 8))) & 1;
            self.pos += 1;
            Ok(bit as u32)
        }
        fn bits(&mut self, n: u32) -> io::Result<u32> {
            let mut value = 0u32;
            for _ in 0..n {
                value = (value << 1) | self.bit()?;
            }
            Ok(value)
        }
        /// Unary-ones code: `max_ones` ones max, payload of
        /// `base_bits + ones` bits when base_bits > 0, else
        /// `ones` payload bits. Returns the code value.
        fn code(&mut self, max_ones: u32, base_bits: u32) -> io::Result<u32> {
            let mut ones = 0u32;
            while ones < max_ones && self.bit()? == 1 {
                ones += 1;
            }
            if base_bits == 0 {
                if ones == 0 {
                    return Ok(0);
                }
                let base = (1u32 << ones) - 1;
                Ok(base + self.bits(ones)?)
            } else {
                let base: u32 = (0..ones).map(|i| 1u32 << (base_bits + i)).sum();
                Ok(base + self.bits(base_bits + ones)?)
            }
        }
    }
    let mut bits = Bits { data, pos: 0 };
    let mut window = vec![b' '; 15872];
    let mut wpos = 0usize;
    let mut produced = 0u64;
    let mut chunk: Vec<u8> = Vec::with_capacity(32768);
    while produced < size {
        let code = bits.code(7, 0)?;
        if code == 0 {
            let byte = bits.bits(8)? as u8;
            window[wpos] = byte;
            wpos = (wpos + 1) % window.len();
            chunk.push(byte);
            produced += 1;
        } else {
            let length = (code + 2) as u64;
            if produced + length > size {
                return Err(corrupt(Kind::Arj, "method 4 match past end of file"));
            }
            let offset = bits.code(4, 9)? as usize;
            let distance = offset + 1;
            for _ in 0..length {
                let idx = (wpos + window.len() - distance) % window.len();
                let byte = window[idx];
                window[wpos] = byte;
                wpos = (wpos + 1) % window.len();
                chunk.push(byte);
                produced += 1;
            }
        }
        if chunk.len() >= 32768 {
            write(&chunk)?;
            chunk.clear();
        }
    }
    if !chunk.is_empty() {
        write(&chunk)?;
    }
    Ok((bits.pos as u64).div_ceil(8))
}

// ---- LZH ----

fn lzh_parse(path: &Path) -> io::Result<Vec<Parsed>> {
    Ok(lzh_parse_with_end(path)?.0)
}

/// Entries, the archive end (just past the zero
/// terminator when one is present, else the end of the
/// last entry), and whether the structures tile the
/// archive exactly: terminator present, no unaccounted
/// bytes inside a header. Bytes after the end are not
/// part of the archive, however the walk tolerated them.
fn lzh_parse_with_end(path: &Path) -> io::Result<(Vec<Parsed>, u64, bool)> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut pos = 0u64;
    let mut entries = Vec::new();
    let mut end = file_len;
    let mut terminated = false;
    let mut internal_ok = true;
    loop {
        if pos >= file_len {
            end = pos;
            break;
        }
        let mut first = [0u8; 1];
        read_at(&mut file, pos, &mut first)?;
        if first[0] == 0 {
            end = pos + 1;
            terminated = true;
            break; // archive terminator
        }
        if entries.len() >= 1_000_000 {
            return Err(corrupt(Kind::Lzh, "too many entries"));
        }
        if pos + 24 > file_len {
            return Err(corrupt(Kind::Lzh, "truncated header"));
        }
        let mut head = [0u8; 24];
        read_at(&mut file, pos, &mut head)?;
        let method: [u8; 5] = head[2..7].try_into().unwrap();
        if !is_lzh_method(&method) {
            return Err(corrupt(
                Kind::Lzh,
                &format!("unknown method {}", String::from_utf8_lossy(&method)),
            ));
        }
        let comp_size = u32le(&head[7..11]) as u64;
        let orig_size = u32le(&head[11..15]) as u64;
        let level = head[20];
        let (header_total, ext_total, mut name, mut crc16, mut mtime, mut mode);
        match level {
            0 | 1 => {
                let basic_total = head[0] as u64 + 2;
                if basic_total < 22 || pos + basic_total > file_len {
                    return Err(corrupt(Kind::Lzh, "invalid header size"));
                }
                // Header checksum: sum of header bytes after it.
                let mut basic = vec![0u8; basic_total as usize];
                read_at(&mut file, pos, &mut basic)?;
                let sum: u8 = basic[2..].iter().fold(0u8, |a, &b| a.wrapping_add(b));
                if sum != basic[1] {
                    return Err(corrupt(Kind::Lzh, "header checksum mismatch"));
                }
                let name_len = basic[21] as usize;
                if 22 + name_len > basic.len() {
                    return Err(corrupt(Kind::Lzh, "filename past end of header"));
                }
                name = decode_name(&basic[22..22 + name_len]);
                let mut rest = 22 + name_len;
                crc16 = None;
                if rest + 2 <= basic.len() {
                    crc16 = Some(u16le(&basic[rest..rest + 2]));
                    rest += 2;
                }
                mtime = if level == 1 {
                    u32le(&head[15..19]) as i64
                } else {
                    dos_to_unix(u16le(&head[17..19]), u16le(&head[15..17]))
                };
                mode = 0o100644;
                if head[19] != 0 {
                    internal_ok = false;
                }
                if level == 1 {
                    // Extended headers follow the basic header
                    // (rest..basic_total holds the OS id byte).
                    let (ext, ext_name, ext_dir, ext_crc, ext_mtime, ext_mode, ext_ok) =
                        lzh_ext_headers(&mut file, pos + basic_total, file_len, None)?;
                    ext_total = ext;
                    internal_ok &= ext_ok;
                    if let Some(n) = ext_name {
                        // The basic name is a second name
                        // claim beside the extended one.
                        if name != n {
                            internal_ok = false;
                        }
                        name = n;
                    }
                    if let Some(d) = ext_dir {
                        name = format!("{}/{}", d.trim_end_matches('/'), name);
                    }
                    if crc16.is_some()
                        && ext_crc.is_some()
                        && crc16 != ext_crc
                    {
                        internal_ok = false;
                    }
                    if crc16.is_none() {
                        crc16 = ext_crc;
                    }
                    if let Some(t) = ext_mtime {
                        mtime = t;
                    }
                    if let Some(m) = ext_mode {
                        mode = m;
                    }
                    header_total = basic_total + ext_total;
                } else {
                    ext_total = 0;
                    header_total = basic_total;
                }
                // Bytes past name and CRC inside the
                // basic header: level 1 carries one OS
                // byte there, level 0 carries none. Any
                // more is unaccounted header content.
                let allowance = if level == 1 { 1 } else { 0 };
                if basic.len() - rest > allowance {
                    internal_ok = false;
                }
            }
            2 => {
                let total = u16le(&head[0..2]) as u64;
                if total < 24 || pos + total > file_len {
                    return Err(corrupt(Kind::Lzh, "invalid level-2 header size"));
                }
                crc16 = Some(u16le(&head[21..23]));
                mtime = u32le(&head[15..19]) as i64;
                mode = 0o100644;
                name = String::new();
                if head[19] != 0 {
                    internal_ok = false;
                }
                // Extended headers fill the rest of the header;
                // the chain is bounded by the header size.
                let (ext, ext_name, ext_dir, ext_crc, ext_mtime, ext_mode, ext_ok) =
                    lzh_ext_headers(&mut file, pos + 24, pos + total, Some(total - 24))?;
                ext_total = ext;
                internal_ok &= ext_ok;
                if ext_crc.is_some() && ext_crc != crc16 {
                    internal_ok = false;
                }
                if let Some(n) = ext_name {
                    name = n;
                }
                if let Some(d) = ext_dir {
                    name = format!("{}/{}", d.trim_end_matches('/'), name);
                }
                if let Some(t) = ext_mtime {
                    mtime = t;
                }
                if let Some(m) = ext_mode {
                    mode = m;
                }
                if name.is_empty() {
                    return Err(corrupt(Kind::Lzh, "level-2 header without filename"));
                }
                // The extended chain must fill the
                // header exactly; bytes between its
                // terminator and the header end are
                // unaccounted content.
                if ext_total != total - 24 {
                    internal_ok = false;
                }
                header_total = total;
            }
            other => {
                return Err(bad(format!(
                    "LZH header level {other} is not supported (levels 0-2 are)"
                )))
            }
        }
        // Compressed size includes the extended headers (level>=1).
        let data_size = comp_size.checked_sub(ext_total).ok_or_else(|| {
            corrupt(Kind::Lzh, "compressed size smaller than extended headers")
        })?;
        let data_offset = pos + header_total;
        if data_offset + data_size > file_len {
            return Err(corrupt(Kind::Lzh, "entry data past end of file"));
        }
        let name = name.replace(['\\', '\u{ff}'], "/");
        if name.is_empty() {
            return Err(corrupt(Kind::Lzh, "entry with an empty name"));
        }
        // A stored entry's compressed size is its
        // original size; a mismatch is a header no
        // encoder wrote, and decoding either way would
        // silently pick one of the two claims.
        if matches!(&method, b"-lh0-" | b"-lz4-") && data_size != orig_size {
            return Err(corrupt(Kind::Lzh, "stored entry size mismatch"));
        }
        let is_dir = &method == b"-lhd-" || name.ends_with('/');
        // Data behind a directory or zero-size entry
        // is not carried by the entry list.
        if (is_dir && (orig_size != 0 || data_size != 0))
            || (orig_size == 0 && data_size != 0)
        {
            internal_ok = false;
        }
        let mut info = LegacyEntry::file(name, orig_size);
        info.packed = Some(data_size);
        info.is_dir = is_dir;
        info.mtime = mtime;
        if is_dir && mode == 0o100644 {
            mode = 0o40755;
        }
        info.mode = mode;
        entries.push(Parsed {
            info,
            data: DataRef::Lzh { offset: data_offset, comp: data_size, method, crc16 },
        });
        pos = data_offset + data_size;
    }
    if entries.is_empty() {
        return Err(corrupt(Kind::Lzh, "no entries found"));
    }
    Ok((entries, end, terminated && internal_ok))
}

/// Parse an extended-header chain. Returns (total bytes consumed
/// including the terminating zero size, filename, dirname, crc16,
/// mtime, mode, accounted). `bounded` is the chain's byte budget
/// (level 2). Accounted is false when a header carries content
/// the entry does not: an unknown or duplicate type, or a known
/// type longer than the field it names.
#[allow(clippy::type_complexity)]
fn lzh_ext_headers(
    file: &mut File,
    start: u64,
    limit: u64,
    bounded: Option<u64>,
) -> io::Result<(
    u64,
    Option<String>,
    Option<String>,
    Option<u16>,
    Option<i64>,
    Option<u32>,
    bool,
)> {
    let mut pos = start;
    let (mut name, mut dir, mut crc, mut mtime, mut mode) = (None, None, None, None, None);
    let mut accounted = true;
    let mut seen: Vec<u8> = Vec::new();
    let mut count = 0u32;
    loop {
        count += 1;
        if count > 4096 {
            return Err(corrupt(Kind::Lzh, "too many extended headers"));
        }
        if pos + 2 > limit {
            return Err(corrupt(Kind::Lzh, "truncated extended header"));
        }
        let mut size_bytes = [0u8; 2];
        read_at(file, pos, &mut size_bytes)?;
        let size = u16le(&size_bytes) as u64;
        pos += 2;
        if size == 0 {
            break;
        }
        if size < 3 || pos + (size - 2) > limit {
            return Err(corrupt(Kind::Lzh, "invalid extended header size"));
        }
        let mut ext = vec![0u8; (size - 2) as usize];
        read_at(file, pos, &mut ext)?;
        pos += size - 2;
        let (etype, data) = (ext[0], &ext[1..]);
        // A duplicate header is two claims for one
        // field; readers pick different winners, so the
        // entry is not plain even though it still lists.
        // A known fixed-size field at any other size is
        // likewise unaccounted (handled per field below).
        if seen.contains(&etype) {
            accounted = false;
        }
        seen.push(etype);
        match etype {
            0x01 => {
                if data.is_empty() || data.contains(&0) {
                    accounted = false;
                }
                name = Some(decode_name(data));
            }
            0x02 => {
                if data.is_empty() || data.contains(&0) {
                    accounted = false;
                }
                dir = Some(decode_name(data).replace('\u{ff}', "/"));
            }
            0x00 => {
                // Common header: CRC16 of the file data.
                if data.len() != 2 {
                    accounted = false;
                }
                if data.len() >= 2 {
                    crc = Some(u16le(&data[0..2]));
                }
            }
            0x50 => {
                if data.len() != 2 {
                    accounted = false;
                }
                if data.len() >= 2 {
                    mode =
                        Some(0o100000 | (u16le(&data[0..2]) as u32 & 0o7777));
                }
            }
            0x54 => {
                if data.len() != 4 {
                    accounted = false;
                }
                if data.len() >= 4 {
                    mtime = Some(u32le(&data[0..4]) as i64);
                }
            }
            _ => accounted = false,
        }
        if let Some(budget) = bounded {
            if pos - start > budget {
                return Err(corrupt(Kind::Lzh, "extended headers overflow header"));
            }
        }
    }
    Ok((pos - start, name, dir, crc, mtime, mode, accounted))
}

fn lzh_copy(
    path: &Path,
    entry: &Parsed,
    out: &mut dyn Write,
    strict: bool,
) -> io::Result<u64> {
    let DataRef::Lzh { offset, comp, method, crc16 } = entry.data else {
        return Err(bad("internal error: LZH entry expected"));
    };
    let method_str = String::from_utf8_lossy(&method).into_owned();
    let mut file = File::open(path)?;
    let mut tail_file = file.try_clone()?;
    file.seek(SeekFrom::Start(offset))?;
    let reader = file.take(comp);
    let mut crc: u16 = 0;
    let mut total = 0u64;
    let mut write_chunk = |chunk: &[u8], out: &mut dyn Write| -> io::Result<()> {
        crc = crc16_lha_update(crc, chunk);
        out.write_all(chunk)?;
        total += chunk.len() as u64;
        Ok(())
    };
    let consumed = match &method {
        b"-lh0-" | b"-lz4-" => {
            let mut reader = reader;
            let mut buf = [0u8; 65536];
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                write_chunk(&buf[..n], out)?;
            }
            comp
        }
        b"-lh4-" | b"-lh5-" | b"-lh6-" | b"-lh7-" => {
            let dicbit = match &method {
                b"-lh4-" => 12,
                b"-lh5-" => 13,
                b"-lh6-" => 15,
                _ => 16,
            };
            static_huffman_decode(reader, Kind::Lzh, dicbit, entry.info.size, &mut |chunk| {
                write_chunk(chunk, out)
            })?
        }
        b"-lh1-" | b"-lh2-" | b"-lh3-" => {
            old_lzh_decode(reader, &method, entry.info.size, &mut |chunk| {
                write_chunk(chunk, out)
            })?
        }
        b"-lhd-" => 0,
        _ => {
            return Err(bad(format!(
                "LZH method {method_str} for {} is not supported (stored -lh0-, -lh1- to -lh3- and static-Huffman -lh4- to -lh7- are)",
                entry.info.name
            )))
        }
    };
    if strict && consumed < comp {
        // Bytes inside the declared compressed size past
        // the stream's end are not entry data; nonzero
        // content there is dropped by a rebuild.
        let mut at = offset + consumed;
        let end = offset + comp;
        let mut buf = [0u8; 65536];
        while at < end {
            let want = ((end - at) as usize).min(buf.len());
            read_at(&mut tail_file, at, &mut buf[..want])?;
            if buf[..want].iter().any(|b| *b != 0) {
                return Err(corrupt(
                    Kind::Lzh,
                    "entry carries data past the compressed stream",
                ));
            }
            at += want as u64;
        }
    }
    if &method == b"-lhd-" {
        return Ok(total);
    }
    if let Some(expected) = crc16 {
        if crc != expected {
            return Err(corrupt(Kind::Lzh, &format!("CRC mismatch for {}", entry.info.name)));
        }
    }
    Ok(total)
}

/// Static-Huffman LZSS decoder shared by LZH -lh4- to -lh7-
/// and ARJ methods 1-4 (dicbit 16).
fn static_huffman_decode<R: Read>(
    reader: R,
    kind: Kind,
    dicbit: u32,
    expected: u64,
    emit: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<u64> {
    const NC: usize = 510;
    const NT: usize = 19;
    let np = (dicbit + 1) as usize;
    let pbit = if dicbit <= 13 { 4 } else { 5 };
    let dic_size = 1usize << dicbit;
    // Dictionary starts filled with spaces, write position near
    // the end, as in the original LHA decoder.
    let mut window = vec![b' '; dic_size];
    let mut pos = dic_size - 256;
    let mut br = BitReaderMsb::new(reader);
    let mut produced = 0u64;
    let mut block_remaining = 0u32;
    let mut c_tree = Huffman::single(0);
    let mut p_tree = Huffman::single(0);
    let mut out_buf: Vec<u8> = Vec::with_capacity(65536);

    fn read_pt_len<R: Read>(
        br: &mut BitReaderMsb<R>,
        kind: Kind,
        nn: usize,
        nbit: u32,
        i_special: i32,
    ) -> io::Result<Huffman> {
        let n = br.getbits(nbit)? as usize;
        if n == 0 {
            let sym = br.getbits(nbit)? as u16;
            return Ok(Huffman::single(sym));
        }
        let mut lengths = vec![0u8; nn];
        let mut i = 0usize;
        while i < n {
            if i >= nn {
                return Err(corrupt(kind, "position tree length overflow"));
            }
            let mut c = br.getbits(3)?;
            if c == 7 {
                while br.getbit()? != 0 {
                    c += 1;
                    if c > 15 {
                        return Err(corrupt(kind, "tree length over 15"));
                    }
                }
            }
            lengths[i] = c as u8;
            i += 1;
            if i as i32 == i_special {
                // Two zero lengths are implied after the third.
                i += 2;
            }
        }
        Huffman::from_lengths(&lengths)
    }

    while produced < expected {
        if block_remaining == 0 {
            block_remaining = br.getbits(16)?;
            if block_remaining == 0 {
                return Err(corrupt(kind, "empty Huffman block"));
            }
            let pt_tree = read_pt_len(&mut br, kind, NT, 5, 3)?;
            // Character/length tree lengths, coded with pt_tree.
            let n = br.getbits(9)? as usize;
            if n == 0 {
                let sym = br.getbits(9)? as u16;
                c_tree = Huffman::single(sym);
            } else {
                let mut lengths = vec![0u8; NC];
                let mut i = 0usize;
                while i < n {
                    if i >= NC {
                        return Err(corrupt(kind, "character tree length overflow"));
                    }
                    let sym = pt_tree.decode(&mut || br.getbit())?;
                    if sym <= 2 {
                        let run = match sym {
                            0 => 1,
                            1 => 3 + br.getbits(4)? as usize,
                            _ => 20 + br.getbits(9)? as usize,
                        };
                        i += run;
                        if i > NC {
                            return Err(corrupt(kind, "character tree zero run overflow"));
                        }
                    } else {
                        lengths[i] = (sym - 2) as u8;
                        i += 1;
                    }
                }
                c_tree = Huffman::from_lengths(&lengths)?;
            }
            p_tree = read_pt_len(&mut br, kind, np, pbit, -1)?;
        }
        block_remaining -= 1;
        let sym = c_tree.decode(&mut || br.getbit())?;
        if sym < 256 {
            window[pos] = sym as u8;
            pos = (pos + 1) & (dic_size - 1);
            out_buf.push(sym as u8);
            produced += 1;
        } else {
            let length = (sym - 256 + 3) as usize;
            let p_sym = p_tree.decode(&mut || br.getbit())? as u32;
            let offset = if p_sym == 0 {
                0usize
            } else {
                ((1u32 << (p_sym - 1)) + br.getbits(p_sym - 1)?) as usize
            };
            if offset >= dic_size {
                return Err(corrupt(kind, "match position out of range"));
            }
            if produced + length as u64 > expected {
                return Err(corrupt(kind, "match overflows declared size"));
            }
            for _ in 0..length {
                let byte = window[(pos + dic_size - offset - 1) & (dic_size - 1)];
                window[pos] = byte;
                pos = (pos + 1) & (dic_size - 1);
                out_buf.push(byte);
                produced += 1;
            }
        }
        if out_buf.len() >= 65536 {
            emit(&out_buf)?;
            out_buf.clear();
        }
        if br.eof && produced < expected && block_remaining == 0 {
            return Err(corrupt(kind, "truncated compressed data"));
        }
    }
    if !out_buf.is_empty() {
        emit(&out_buf)?;
    }
    Ok(br.consumed_ceil())
}

/// Fixed position-code lengths of the old LZH methods.
/// `method` 0 is -lh1- (64 position slots), 1 is the -lh3-
/// default table (128 slots). Each table entry lists the
/// first slot whose code length grows by one.
fn lzh_fixed_position_lengths(method: usize, slots: usize) -> Vec<u8> {
    let table: &[usize] = if method == 0 {
        &[3, 1, 4, 12, 24, 48, 0]
    } else {
        &[2, 1, 1, 3, 6, 13, 31, 78, 0]
    };
    let mut length = table[0];
    let mut thresholds = &table[1..];
    let mut lengths = Vec::with_capacity(slots);
    for slot in 0..slots {
        while thresholds.first() == Some(&slot) {
            length += 1;
            thresholds = &thresholds[1..];
        }
        lengths.push(length as u8);
    }
    lengths
}

/// Ring-window output shared by the old LZH decoders. Unlike
/// -lh4- to -lh7- (space-filled, write position near the end),
/// these methods start at position 0 over a zero-filled
/// window; match offsets are distances minus one.
struct LzhRing {
    window: Vec<u8>,
    loc: usize,
    produced: u64,
    expected: u64,
    out: Vec<u8>,
}

impl LzhRing {
    fn new(dicbit: u32, expected: u64) -> Self {
        Self {
            window: vec![0u8; 1usize << dicbit],
            loc: 0,
            produced: 0,
            expected,
            out: Vec::with_capacity(65536),
        }
    }
    fn literal(
        &mut self,
        byte: u8,
        emit: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.window[self.loc] = byte;
        self.loc = (self.loc + 1) & (self.window.len() - 1);
        self.out.push(byte);
        self.produced += 1;
        self.flush(emit)
    }
    fn copy_match(
        &mut self,
        length: usize,
        offset: usize,
        emit: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if offset >= self.window.len() {
            return Err(corrupt(Kind::Lzh, "match position out of range"));
        }
        if self.produced + length as u64 > self.expected {
            return Err(corrupt(Kind::Lzh, "match overflows declared size"));
        }
        let mask = self.window.len() - 1;
        let mut src = (self.loc + self.window.len() - offset - 1) & mask;
        for _ in 0..length {
            let byte = self.window[src];
            self.window[self.loc] = byte;
            self.loc = (self.loc + 1) & mask;
            src = (src + 1) & mask;
            self.out.push(byte);
            self.produced += 1;
        }
        self.flush(emit)
    }
    fn flush(&mut self, emit: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        if self.out.len() >= 65536 {
            emit(&self.out)?;
            self.out.clear();
        }
        Ok(())
    }
    fn finish(&mut self, emit: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        if !self.out.is_empty() {
            emit(&self.out)?;
            self.out.clear();
        }
        Ok(())
    }
}

// Dynamic (adaptive) Huffman tree of -lh1-/-lh2-. Nodes are
// kept in frequency order (the sibling property): leaves and
// internal nodes share one array per tree, `child[node]` is
// the index of the 0-bit child (the 1-bit child is one less)
// or `!symbol` for a leaf. Equal-frequency nodes form blocks;
// `edge[block]` is the block leader a node swaps with before
// its frequency grows. The character tree occupies the first
// 2*314 slots, the -lh2- position tree (which grows one
// symbol per 64 output bytes) the rest.
const LZH_N_CHAR: usize = 314;
const LZH_TREE_C: usize = LZH_N_CHAR * 2;
const LZH_TREE_SIZE: usize = LZH_TREE_C + 128 * 2;
const LZH_ROOT_P: usize = LZH_TREE_C;

struct LzhDynamicTree {
    n_max: usize,
    /// Escape symbol: decoding it reads 8 extra bits added to
    /// it (long lengths). 512 for -lh1-, where it never fires.
    escape: usize,
    child: [i32; LZH_TREE_SIZE],
    parent: [i32; LZH_TREE_SIZE],
    block: [i32; LZH_TREE_SIZE],
    edge: [i32; LZH_TREE_SIZE],
    stock: [i32; LZH_TREE_SIZE],
    node: [i32; LZH_TREE_SIZE / 2],
    freq: [i32; LZH_TREE_SIZE],
    avail: usize,
    most_p: usize,
    total_p: i32,
    nn: u64,
    nextcount: u64,
}

impl LzhDynamicTree {
    fn new(n_max: usize, maxmatch: usize) -> Self {
        let mut tree = Self {
            n_max,
            escape: if n_max >= 256 + maxmatch - 3 + 1 {
                512
            } else {
                n_max - 1
            },
            child: [0; LZH_TREE_SIZE],
            parent: [0; LZH_TREE_SIZE],
            block: [0; LZH_TREE_SIZE],
            edge: [0; LZH_TREE_SIZE],
            stock: [0; LZH_TREE_SIZE],
            node: [0; LZH_TREE_SIZE / 2],
            freq: [0; LZH_TREE_SIZE],
            total_p: 0,
            avail: 0,
            most_p: 0,
            nn: 0,
            nextcount: 0,
        };
        tree.start_c();
        tree
    }

    fn start_c(&mut self) {
        for i in 0..LZH_TREE_C {
            self.stock[i] = i as i32;
            self.block[i] = 0;
        }
        // Leaves, symbol 0 at the highest index, all freq 1.
        let mut j = self.n_max * 2 - 2;
        for i in 0..self.n_max {
            self.freq[j] = 1;
            self.child[j] = !(i as i32);
            self.node[i] = j as i32;
            self.block[j] = 1;
            j -= 1;
        }
        self.avail = 2;
        self.edge[1] = (self.n_max - 1) as i32;
        // Internal nodes pair adjacent children bottom-up.
        let mut i = self.n_max * 2 - 2;
        loop {
            let f = self.freq[i] + self.freq[i - 1];
            self.freq[j] = f;
            self.child[j] = i as i32;
            self.parent[i] = j as i32;
            self.parent[i - 1] = j as i32;
            if f == self.freq[j + 1] {
                self.block[j] = self.block[j + 1];
                let b = self.block[j] as usize;
                self.edge[b] = j as i32;
            } else {
                let b = self.stock[self.avail];
                self.avail += 1;
                self.block[j] = b;
                self.edge[b as usize] = j as i32;
            }
            if j == 0 {
                break;
            }
            i -= 2;
            j -= 1;
        }
    }

    fn start_p(&mut self, dicbit: u32) {
        self.freq[LZH_ROOT_P] = 1;
        self.child[LZH_ROOT_P] = !(LZH_N_CHAR as i32);
        self.node[LZH_N_CHAR] = LZH_ROOT_P as i32;
        let b = self.stock[self.avail];
        self.avail += 1;
        self.block[LZH_ROOT_P] = b;
        self.edge[b as usize] = LZH_ROOT_P as i32;
        self.most_p = LZH_ROOT_P;
        self.total_p = 0;
        self.nn = 1u64 << dicbit;
        self.nextcount = 64;
    }

    /// Halve all leaf frequencies in [start, end) and rebuild
    /// the tree in frequency order.
    fn reconst(&mut self, start: usize, end: usize) {
        let mut b = 0i32;
        let mut j = start;
        for i in start..end {
            let k = self.child[i];
            if k < 0 {
                self.freq[j] = (self.freq[i] + 1) / 2;
                self.child[j] = k;
                j += 1;
            }
            if self.edge[self.block[i] as usize] == i as i32 {
                self.avail -= 1;
                self.stock[self.avail] = self.block[i];
            }
        }
        // Signed indices: the merge walks below end by
        // stepping one past `start`.
        let start_i = start as i32;
        let mut j = j as i32 - 1;
        let mut i = end as i32 - 1;
        let mut l = end as i32 - 2;
        while i >= start_i {
            while i >= l {
                self.freq[i as usize] = self.freq[j as usize];
                self.child[i as usize] = self.child[j as usize];
                i -= 1;
                j -= 1;
            }
            let f = self.freq[l as usize] + self.freq[l as usize + 1];
            let mut k = start_i;
            while f < self.freq[k as usize] {
                k += 1;
            }
            while j >= k {
                self.freq[i as usize] = self.freq[j as usize];
                self.child[i as usize] = self.child[j as usize];
                i -= 1;
                j -= 1;
            }
            self.freq[i as usize] = f;
            self.child[i as usize] = l + 1;
            i -= 1;
            l -= 2;
        }
        let mut f = 0;
        for i in start..end {
            let c = self.child[i];
            if c < 0 {
                self.node[(!c) as usize] = i as i32;
            } else {
                self.parent[c as usize] = i as i32;
                self.parent[c as usize - 1] = i as i32;
            }
            let g = self.freq[i];
            if g == f {
                self.block[i] = b;
            } else {
                b = self.stock[self.avail];
                self.avail += 1;
                self.block[i] = b;
                self.edge[b as usize] = i as i32;
                f = g;
            }
        }
    }

    /// Grow node `p`'s frequency by one, swapping it with its
    /// block leader first when needed. Returns the parent.
    fn swap_inc(&mut self, mut p: usize) -> usize {
        let b = self.block[p];
        let q = self.edge[b as usize];
        if q != p as i32 {
            let q = q as usize;
            let r = self.child[p];
            let s = self.child[q];
            self.child[p] = s;
            self.child[q] = r;
            if r >= 0 {
                self.parent[r as usize] = q as i32;
                self.parent[r as usize - 1] = q as i32;
            } else {
                self.node[(!r) as usize] = q as i32;
            }
            if s >= 0 {
                self.parent[s as usize] = p as i32;
                self.parent[s as usize - 1] = p as i32;
            } else {
                self.node[(!s) as usize] = p as i32;
            }
            p = q;
            self.edge[b as usize] += 1;
            self.freq[p] += 1;
            if self.freq[p] == self.freq[p - 1] {
                self.block[p] = self.block[p - 1];
            } else {
                let nb = self.stock[self.avail];
                self.avail += 1;
                self.block[p] = nb;
                self.edge[nb as usize] = p as i32;
            }
        } else if b == self.block[p + 1] {
            self.edge[b as usize] += 1;
            self.freq[p] += 1;
            if self.freq[p] == self.freq[p - 1] {
                self.block[p] = self.block[p - 1];
            } else {
                let nb = self.stock[self.avail];
                self.avail += 1;
                self.block[p] = nb;
                self.edge[nb as usize] = p as i32;
            }
        } else {
            self.freq[p] += 1;
            if self.freq[p] == self.freq[p - 1] {
                self.avail -= 1;
                self.stock[self.avail] = b;
                self.block[p] = self.block[p - 1];
            }
        }
        self.parent[p] as usize
    }

    fn update_c(&mut self, symbol: usize) {
        if self.freq[0] == 0x8000 {
            self.reconst(0, self.n_max * 2 - 1);
        }
        self.freq[0] += 1;
        let mut q = self.node[symbol] as usize;
        loop {
            q = self.swap_inc(q);
            if q == 0 {
                break;
            }
        }
    }

    fn update_p(&mut self, symbol: usize) {
        if self.total_p == 0x8000 {
            self.reconst(LZH_ROOT_P, self.most_p + 1);
            self.total_p = self.freq[LZH_ROOT_P];
            self.freq[LZH_ROOT_P] = 0xffff;
        }
        let mut q = self.node[symbol + LZH_N_CHAR] as usize;
        while q != LZH_ROOT_P {
            q = self.swap_inc(q);
        }
        self.total_p += 1;
    }

    /// Add position symbol `p` to the growing position tree.
    fn make_new_node(&mut self, p: usize) {
        let r = self.most_p + 1;
        let q = r + 1;
        self.child[r] = self.child[self.most_p];
        let moved = self.child[r];
        self.node[(!moved) as usize] = r as i32;
        self.child[q] = !((p + LZH_N_CHAR) as i32);
        self.child[self.most_p] = q as i32;
        self.freq[r] = self.freq[self.most_p];
        self.freq[q] = 0;
        self.block[r] = self.block[self.most_p];
        if self.most_p == LZH_ROOT_P {
            self.freq[LZH_ROOT_P] = 0xffff;
            let b = self.block[LZH_ROOT_P] as usize;
            self.edge[b] += 1;
        }
        self.parent[r] = self.most_p as i32;
        self.parent[q] = self.most_p as i32;
        let b = self.stock[self.avail];
        self.avail += 1;
        self.block[q] = b;
        self.edge[b as usize] = q as i32;
        self.node[p + LZH_N_CHAR] = q as i32;
        self.most_p = q;
        self.update_p(p);
    }

    fn decode_c<R: Read>(&mut self, br: &mut BitReaderMsb<R>) -> io::Result<usize> {
        let mut c = self.child[0];
        for _ in 0..1024 {
            c = self.child[(c - br.getbit()? as i32) as usize];
            if c <= 0 {
                let symbol = (!c) as usize;
                self.update_c(symbol);
                if symbol == self.escape {
                    return Ok(symbol + br.getbits(8)? as usize);
                }
                return Ok(symbol);
            }
        }
        Err(corrupt(Kind::Lzh, "dynamic Huffman tree does not terminate"))
    }

    fn decode_p<R: Read>(
        &mut self,
        br: &mut BitReaderMsb<R>,
        count: u64,
    ) -> io::Result<usize> {
        while count > self.nextcount {
            self.make_new_node((self.nextcount / 64) as usize);
            self.nextcount += 64;
            if self.nextcount >= self.nn {
                self.nextcount = u64::MAX;
            }
        }
        let mut c = self.child[LZH_ROOT_P];
        let mut steps = 0;
        while c > 0 {
            c = self.child[(c - br.getbit()? as i32) as usize];
            steps += 1;
            if steps > 1024 {
                return Err(corrupt(Kind::Lzh, "dynamic position tree does not terminate"));
            }
        }
        let symbol = ((!c) as usize) - LZH_N_CHAR;
        self.update_p(symbol);
        Ok((symbol << 6) + br.getbits(6)? as usize)
    }
}

/// -lh1-/-lh2-/-lh3- decoder. Symbols below 256 are literals;
/// above, length = symbol - 253 followed by a position whose
/// upper bits are Huffman-coded and low 6 bits are raw.
fn old_lzh_decode<R: Read>(
    reader: R,
    method: &[u8; 5],
    expected: u64,
    emit: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<u64> {
    let mut br = BitReaderMsb::new(reader);
    let result = match method {
        b"-lh1-" | b"-lh2-" => {
            let (dicbit, n_max, maxmatch) = if method == b"-lh1-" {
                (12, 314, 60)
            } else {
                (13, 286, 256)
            };
            let mut tree = LzhDynamicTree::new(n_max, maxmatch);
            if method == b"-lh2-" {
                tree.start_p(dicbit);
            }
            let fixed_p = if method == b"-lh1-" {
                Some(Huffman::from_lengths(&lzh_fixed_position_lengths(0, 64))?)
            } else {
                None
            };
            let mut ring = LzhRing::new(dicbit, expected);
            while ring.produced < expected {
                let c = tree.decode_c(&mut br)?;
                if c <= 255 {
                    ring.literal(c as u8, emit)?;
                } else {
                    let length = c - 253;
                    if length > maxmatch {
                        return Err(corrupt(Kind::Lzh, "match length out of range"));
                    }
                    let offset = match &fixed_p {
                        Some(p_tree) => {
                            let upper = p_tree.decode(&mut || br.getbit())? as usize;
                            (upper << 6) + br.getbits(6)? as usize
                        }
                        None => tree.decode_p(&mut br, ring.produced)?,
                    };
                    ring.copy_match(length, offset, emit)?;
                }
            }
            ring.finish(emit)
        }
        _ => {
            // -lh3-: static blocks. Block header is a 16-bit
            // symbol count, the character tree as 286 lengths
            // (1 flag bit + 4 bits of length-1, or 0), then a
            // flag choosing a stored position tree (128 raw
            // 4-bit lengths) or the fixed default table. Three
            // leading lengths of 1 mark a single-symbol tree,
            // whose symbol follows (9 bits).
            let mut ring = LzhRing::new(13, expected);
            let mut block_remaining = 0u32;
            let mut c_tree = Huffman::single(0);
            let mut p_tree = Huffman::single(0);
            while ring.produced < expected {
                if block_remaining == 0 {
                    block_remaining = br.getbits(16)?;
                    if block_remaining == 0 {
                        return Err(corrupt(Kind::Lzh, "empty -lh3- block"));
                    }
                    c_tree = read_lh3_tree(&mut br, 286, true)?;
                    p_tree = if br.getbit()? != 0 {
                        read_lh3_tree(&mut br, 128, false)?
                    } else {
                        Huffman::from_lengths(&lzh_fixed_position_lengths(1, 128))?
                    };
                }
                block_remaining -= 1;
                let mut c = c_tree.decode(&mut || br.getbit())? as usize;
                if c == 285 {
                    c += br.getbits(8)? as usize;
                }
                if c <= 255 {
                    ring.literal(c as u8, emit)?;
                } else {
                    let length = c - 253;
                    if length > 256 {
                        return Err(corrupt(Kind::Lzh, "match length out of range"));
                    }
                    let upper = p_tree.decode(&mut || br.getbit())? as usize;
                    if upper >= 128 {
                        return Err(corrupt(Kind::Lzh, "match position out of range"));
                    }
                    let offset = (upper << 6) + br.getbits(6)? as usize;
                    ring.copy_match(length, offset, emit)?;
                }
            }
            ring.finish(emit)
        }
    };
    result?;
    Ok(br.consumed_ceil())
}

fn read_lh3_tree<R: Read>(
    br: &mut BitReaderMsb<R>,
    count: usize,
    flagged: bool,
) -> io::Result<Huffman> {
    let mut lengths = Vec::with_capacity(count);
    for i in 0..count {
        let length = if flagged {
            if br.getbit()? != 0 {
                (br.getbits(4)? + 1) as u8
            } else {
                0
            }
        } else {
            br.getbits(4)? as u8
        };
        lengths.push(length);
        if i == 2 && lengths == [1, 1, 1] {
            return Ok(Huffman::single(br.getbits(9)? as u16));
        }
    }
    Huffman::from_lengths(&lengths)
}

// ---- UUE ----

/// Parse a "begin <octal mode> <name>" / "begin-base64 ..." line.
/// The name is legacy-decoded like other entry names: a
/// non-UTF-8 name (a legacy-encoded mail attachment) is
/// still an entry, and format detection already accepts
/// the line on its mode and name bytes alone, so refusing
/// it here would list a detected archive as empty.
fn uue_parse_begin(line: &[u8]) -> Option<(u32, String, bool, bool)> {
    let line = match line.iter().rposition(|b| !matches!(b, b' ' | b'\t' | b'\r')) {
        Some(end) => &line[..=end],
        None => return None,
    };
    let (rest, base64) = if let Some(r) = line
        .strip_prefix(b"begin-base64 ")
        .or_else(|| line.strip_prefix(b"begin-base64\t"))
    {
        (r, true)
    } else if let Some(r) = line
        .strip_prefix(b"begin ")
        .or_else(|| line.strip_prefix(b"begin\t"))
    {
        (r, false)
    } else {
        return None;
    };
    let split = rest.iter().position(|b| matches!(b, b' ' | b'\t'))?;
    let (mode_bytes, name_bytes) = rest.split_at(split);
    if mode_bytes.is_empty()
        || mode_bytes.len() > 6
        || !mode_bytes.iter().all(|b| (b'0'..=b'7').contains(b))
    {
        return None;
    }
    let mode = u32::from_str_radix(std::str::from_utf8(mode_bytes).ok()?, 8).ok()?;
    let decoded = crate::decode_raw_name(name_bytes);
    let trimmed = decoded.trim();
    // One surrounding quote pair is framing; stripping
    // every quote would rename an entry whose name really
    // starts or ends with one.
    let name = trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(trimmed)
        .to_string();
    if name.is_empty() || name.chars().any(|c| c.is_control()) {
        return None;
    }
    // The canonical encoder form tiles; a tab separator,
    // a quoted or padded name, trailing blanks, or a
    // mode spelling an encoder does not write decodes
    // the same entry but carries bytes a rewrite would
    // normalize away, so it is not plain.
    let canonical = line
        == format!(
            "{} {:o} {}",
            if base64 { "begin-base64" } else { "begin" },
            mode,
            name
        )
        .as_bytes()
        || line
            == format!(
                "{} 0{:o} {}",
                if base64 { "begin-base64" } else { "begin" },
                mode,
                name
            )
            .as_bytes();
    Some((mode, name, base64, canonical))
}

fn uue_begin_offset(path: &Path, scan_limit: u64) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    let mut data = Vec::new();
    Read::by_ref(&mut file).take(scan_limit).read_to_end(&mut data).ok()?;
    let limit = data.len();
    let mut pos = 0;
    while pos < limit {
        let end = data[pos..limit]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| pos + i)
            .unwrap_or(limit);
        if uue_parse_begin(&data[pos..end]).is_some() {
            return Some(pos as u64);
        }
        pos = end + 1;
    }
    None
}

/// Read one line, keeping at most the first megabyte in
/// `out` and discarding the rest of an over-long line.
/// Returns the line's total length including its newline,
/// or None at end of input. A mail file carrying an entry
/// can be arbitrarily large; parsing it must not load it
/// whole, and one endless line must not either.
fn uue_next_line(
    reader: &mut impl BufRead,
    out: &mut Vec<u8>,
) -> io::Result<Option<u64>> {
    out.clear();
    let mut total: u64 = 0;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok((total > 0).then_some(total));
        }
        let take = buf
            .iter()
            .position(|&b| b == b'\n')
            .map_or(buf.len(), |i| i + 1);
        if out.len() < 1024 * 1024 {
            let keep = take.min(1024 * 1024 - out.len());
            out.extend_from_slice(&buf[..keep]);
        }
        total += take as u64;
        let done = buf[take - 1] == b'\n';
        reader.consume(take);
        if done {
            return Ok(Some(total));
        }
    }
}

/// One plain uuencoded data line, validated: the count
/// byte claims at most 45 bytes, every encoded character
/// present is in range, and nothing but padding spaces
/// follows the characters the count needs. A shorter
/// line is the trimmed-trailing-spaces form and stays
/// legal; junk after the needed characters is not.
fn uue_line_count(line: &[u8]) -> io::Result<usize> {
    // The count byte itself is an encoded character: a
    // byte outside the uuencode alphabet would alias to a
    // plausible count through the mask and decode a line
    // no encoder wrote.
    if !(32..=96).contains(&line[0]) {
        return Err(corrupt(Kind::Uue, "invalid uuencoded character"));
    }
    let count = ((line[0] - 32) & 63) as usize;
    if count > 45 {
        return Err(corrupt(Kind::Uue, "line length over 45"));
    }
    let encoded = &line[1..];
    let needed = count.div_ceil(3) * 4;
    for &c in encoded.iter().take(needed) {
        if !(32..=96).contains(&c) {
            return Err(corrupt(Kind::Uue, "invalid uuencoded character"));
        }
    }
    if encoded.len() > needed
        && encoded[needed..].iter().any(|&c| c != b' ')
    {
        return Err(corrupt(Kind::Uue, "junk after uuencoded line"));
    }
    Ok(count)
}

fn uue_parse(path: &Path) -> io::Result<Vec<Parsed>> {
    Ok(uue_parse_with_end(path)?.0)
}

/// Entries, the archive end (just past the last
/// terminator line), and whether the entries tile the
/// whole file with no mail text before, between, or
/// after them. A mail-wrapped entry lists and extracts
/// the same, but it is not a plain archive file a
/// rewrite may replace whole.
fn uue_parse_with_end(path: &Path) -> io::Result<(Vec<Parsed>, u64, bool)> {
    // Streamed line by line: the file around an entry is
    // mail text of any size, and loading it whole (once
    // per entry, in the copy path) made listing a large
    // file a memory problem.
    let mut reader = BufReader::new(File::open(path)?);
    let mut entries = Vec::new();
    let mut pos: u64 = 0;
    let mut raw: Vec<u8> = Vec::new();
    let mut archive_end: u64 = 0;
    let mut tiled = true;
    while let Some(line_len) = uue_next_line(&mut reader, &mut raw)? {
        let line_start = pos;
        pos += line_len;
        let line = raw.strip_suffix(b"\n").unwrap_or(&raw);
        let Some((mode, name, base64, canonical)) =
            uue_parse_begin(line)
        else {
            // Any line outside an entry is wrapper text.
            tiled = false;
            continue;
        };
        if !canonical {
            tiled = false;
        }
        if line_start != archive_end {
            tiled = false;
        }
        let data_start = pos;
        // Find the terminator line and measure decoded size.
        let mut size = 0u64;
        let mut data_end = None;
        let mut zero_line = false;
        while let Some(inner_len) = uue_next_line(&mut reader, &mut raw)? {
            let inner_start = pos;
            pos += inner_len;
            if inner_len > raw.len() as u64 {
                return Err(corrupt(Kind::Uue, "data line too long"));
            }
            let l = raw.strip_suffix(b"\n").unwrap_or(&raw);
            let l = l.strip_suffix(b"\r").unwrap_or(l);
            // A terminator with trailing blanks is the
            // terminator: mail transport pads lines, and
            // reading "end " as a data line would decode
            // five garbage bytes and then report the end
            // marker missing.
            let terminator = match l
                .iter()
                .rposition(|b| !matches!(b, b' ' | b'\t'))
            {
                Some(end) => &l[..=end],
                None => l,
            };
            if base64 {
                if terminator == b"====" {
                    if l != terminator {
                        tiled = false;
                    }
                    data_end = Some(inner_start);
                    break;
                }
                // A base64 section tiles only as encoder
                // lines: whole groups of four characters,
                // no blank lines, and no whitespace the
                // decoder would skip over. Anything else
                // decodes the same but carries bytes no
                // entry accounts for.
                if l.is_empty()
                    || l.len() % 4 != 0
                    || l.len() > 76
                    || l.iter().any(|b| matches!(b, b' ' | b'\t'))
                {
                    tiled = false;
                }
                // Exact size is measured by decoding below.
            } else if terminator == b"end" {
                if l != terminator {
                    tiled = false;
                }
                data_end = Some(inner_start);
                break;
            } else if !l.is_empty() {
                // The zero-length line ends the data; lines
                // after it are not more data.
                if zero_line {
                    return Err(corrupt(
                        Kind::Uue,
                        "data after zero-length line",
                    ));
                }
                let count = uue_line_count(l)?;
                if count == 0 {
                    zero_line = true;
                    if l.len() > 1 {
                        tiled = false;
                    }
                }
                // Padding spaces past the characters the
                // count needs, and nonzero bits in the
                // part of the last group the count does
                // not use, are bytes the decoded entry
                // does not account for.
                let needed = count.div_ceil(3) * 4;
                if l.len() - 1 > needed {
                    tiled = false;
                }
                if count % 3 != 0 && count > 0 {
                    let value = |index: usize| -> u8 {
                        l.get(1 + needed - 4 + index)
                            .map(|c| (c - 32) & 63)
                            .unwrap_or(0)
                    };
                    let unused = if count % 3 == 1 {
                        value(1) & 0x0f != 0
                            || value(2) != 0
                            || value(3) != 0
                    } else {
                        value(2) & 0x03 != 0 || value(3) != 0
                    };
                    if unused {
                        tiled = false;
                    }
                }
                size += count as u64;
            } else {
                // A blank line inside the data is not
                // part of any entry; the file does not
                // tile, however the entry decodes.
                tiled = false;
            }
        }
        let data_end =
            data_end.ok_or_else(|| corrupt(Kind::Uue, "missing end marker"))?;
        if base64 {
            // Exact size via a decode count (padding aware).
            let mut sink = io::sink();
            size = uue_copy(path, data_start, data_end, true, &mut sink)?;
        }
        if entries.len() >= 1_000_000 {
            return Err(corrupt(Kind::Uue, "too many entries"));
        }
        let name = name.replace('\\', "/");
        let mut info = LegacyEntry::file(name, size);
        info.mode = 0o100000 | (mode & 0o7777);
        info.packed = Some(data_end - data_start);
        entries.push(Parsed {
            info,
            data: DataRef::Uue {
                start: data_start,
                end: data_end,
                base64,
            },
        });
        archive_end = pos;
    }
    if entries.is_empty() {
        return Err(corrupt(Kind::Uue, "no begin line found"));
    }
    if archive_end != pos {
        tiled = false;
    }
    Ok((entries, archive_end, tiled))
}

fn uue_copy(
    path: &Path,
    start: u64,
    end: u64,
    base64: bool,
    out: &mut dyn Write,
) -> io::Result<u64> {
    if end < start {
        return Err(corrupt(Kind::Uue, "data section out of range"));
    }
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(start))?;
    let mut reader = BufReader::new(file.take(end - start));
    let mut total = 0u64;
    if base64 {
        // Padding is structural: at most two '=' at the
        // very end, completing the final group of four,
        // with the unused trailing bits zero. Data after
        // padding, or a group a padding claim does not
        // complete, is damage a lenient decoder would
        // silently reinterpret.
        let mut acc: u32 = 0;
        let mut acc_bits = 0u32;
        let mut data_chars: u64 = 0;
        let mut padding: u64 = 0;
        let mut chunk = [0u8; 8192];
        loop {
            let n = reader.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            for &b in &chunk[..n] {
                let value = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    b'=' => {
                        padding += 1;
                        if padding > 2 {
                            return Err(corrupt(
                                Kind::Uue,
                                "invalid base64 padding",
                            ));
                        }
                        continue;
                    }
                    b'\n' | b'\r' | b' ' | b'\t' => continue,
                    _ => {
                        return Err(corrupt(
                            Kind::Uue,
                            "invalid base64 character",
                        ))
                    }
                };
                if padding > 0 {
                    return Err(corrupt(
                        Kind::Uue,
                        "base64 data after padding",
                    ));
                }
                data_chars += 1;
                acc = (acc << 6) | value as u32;
                acc_bits += 6;
                if acc_bits >= 8 {
                    acc_bits -= 8;
                    out.write_all(&[(acc >> acc_bits) as u8])?;
                    total += 1;
                }
            }
        }
        let group_ok = match padding {
            0 => data_chars % 4 != 1,
            1 => data_chars % 4 == 3,
            _ => data_chars % 4 == 2,
        };
        if !group_ok
            || (acc_bits > 0 && acc & ((1u32 << acc_bits) - 1) != 0)
        {
            return Err(corrupt(Kind::Uue, "invalid base64 padding"));
        }
        return Ok(total);
    }
    let mut raw: Vec<u8> = Vec::new();
    let mut zero_line = false;
    while let Some(line_len) = uue_next_line(&mut reader, &mut raw)? {
        if line_len > raw.len() as u64 {
            return Err(corrupt(Kind::Uue, "data line too long"));
        }
        let line = raw.strip_suffix(b"\n").unwrap_or(&raw);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if zero_line {
            return Err(corrupt(Kind::Uue, "data after zero-length line"));
        }
        let count = uue_line_count(line)?;
        if count == 0 {
            zero_line = true;
            continue;
        }
        let encoded = &line[1..];
        let mut produced = 0usize;
        let mut i = 0;
        while produced < count {
            let mut vals = [0u8; 4];
            for (j, slot) in vals.iter_mut().enumerate() {
                let c = encoded.get(i + j).copied().unwrap_or(b' ');
                *slot = (c - 32) & 63;
            }
            let triple = [
                (vals[0] << 2) | (vals[1] >> 4),
                (vals[1] << 4) | (vals[2] >> 2),
                (vals[2] << 6) | vals[3],
            ];
            let take = (count - produced).min(3);
            out.write_all(&triple[..take])?;
            total += take as u64;
            produced += take;
            i += 4;
        }
    }
    Ok(total)
}

// ---- ISO 9660 ----

struct IsoDir {
    extent: u64,
    size: u64,
    path: String,
}

fn iso_parse(path: &Path) -> io::Result<Vec<Parsed>> {
    Ok(iso_parse_accounted(path)?.entries)
}

fn iso_parse_accounted(path: &Path) -> io::Result<ImageParse> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut primary: Option<(u64, u64, u64)> = None; // block size, root extent, root size
    let mut primary_desc: Option<[u8; 2048]> = None;
    let mut joliet: Option<(u64, u64, u64)> = None;
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut plain_ok = true;
    let (sequence, unjudged) = descriptor_sequence(path);
    if unjudged {
        plain_ok = false;
    }
    for (sector, kind, id) in sequence {
        if &id != b"CD001" {
            break;
        }
        let mut desc = [0u8; 2048];
        if read_at(&mut file, sector * 2048, &mut desc).is_err() {
            break;
        }
        let block_size = u16le(&desc[128..130]) as u64;
        let root = &desc[156..156 + 34];
        let root_extent = u32le(&root[2..6]) as u64;
        let root_size = u32le(&root[10..14]) as u64;
        match kind {
            1 => {
                if primary.is_some() {
                    return Err(corrupt(
                        Kind::Iso,
                        "duplicate primary volume descriptor",
                    ));
                }
                primary = Some((block_size, root_extent, root_size));
                primary_desc = Some(desc);
                ranges.push((sector * 2048, 2048));
            }
            2 => {
                // Joliet escape sequences %/@, %/C, %/E.
                let esc = &desc[88..120];
                if esc.windows(3).any(|w| w == b"%/@" || w == b"%/C" || w == b"%/E") {
                    if joliet.is_some() {
                        return Err(corrupt(
                            Kind::Iso,
                            "duplicate Joliet volume descriptor",
                        ));
                    }
                    joliet = Some((block_size, root_extent, root_size));
                }
            }
            255 => {
                // The terminator closing the listed
                // descriptor sequence is structure; a
                // descriptor run past it is a second
                // sequence the alternate check judges.
                if primary.is_some() && ranges.len() == 1 {
                    ranges.push((sector * 2048, 2048));
                }
            }
            _ => {}
        }
    }
    // A supplementary (Joliet) descriptor supplements a
    // primary one; alone it is a forged image, and listing
    // its tree would present entries no primary descriptor
    // accounts for.
    let (block_size, root_extent, root_size, use_joliet) = match (joliet, primary) {
        (Some((b, e, s)), Some(_)) => (b, e, s, true),
        (None, Some((b, e, s))) => (b, e, s, false),
        _ => return Err(corrupt(Kind::Iso, "no primary volume descriptor")),
    };
    if block_size == 0 || !block_size.is_power_of_two() {
        return Err(corrupt(Kind::Iso, "invalid logical block size"));
    }
    let mut entries = Vec::new();
    let mut visited: HashSet<u64> = HashSet::new();
    let mut dir_ranges: Vec<(u64, u64)> = Vec::new();
    iso_walk(
        &mut file,
        file_len,
        block_size,
        use_joliet,
        IsoDir { extent: root_extent, size: root_size, path: String::new() },
        0,
        &mut visited,
        &mut entries,
        &mut dir_ranges,
        &mut plain_ok,
    )?;
    if entries.is_empty() {
        return Err(corrupt(Kind::Iso, "no entries found"));
    }
    ranges.extend_from_slice(&dir_ranges);
    for entry in &entries {
        if let DataRef::Iso { extents } = &entry.data {
            ranges.extend_from_slice(extents);
        }
    }
    // Path tables beside the primary descriptor are
    // structure only when their records tile the
    // declared size and name directories the walk
    // visited; a table pointing elsewhere accounts
    // for nothing.
    if let Some(desc) = primary_desc {
        let table_size = u32le(&desc[132..136]) as u64;
        let table_size_be =
            u32::from_be_bytes(desc[136..140].try_into().unwrap()) as u64;
        if table_size != table_size_be {
            plain_ok = false;
        }
        let dir_starts: HashSet<u64> =
            dir_ranges.iter().map(|(start, _)| *start).collect();
        for (loc, big_endian) in [
            (u32le(&desc[140..144]) as u64, false),
            (u32le(&desc[144..148]) as u64, false),
            (
                u32::from_be_bytes(desc[148..152].try_into().unwrap())
                    as u64,
                true,
            ),
            (
                u32::from_be_bytes(desc[152..156].try_into().unwrap())
                    as u64,
                true,
            ),
        ] {
            if loc == 0 {
                if table_size != 0 && loc == u32le(&desc[140..144]) as u64 {
                    plain_ok = false;
                }
                continue;
            }
            if table_size == 0
                || !iso_path_table_ok(
                    &mut file,
                    loc * block_size,
                    table_size,
                    block_size,
                    big_endian,
                    &dir_starts,
                )
            {
                plain_ok = false;
            } else {
                ranges.push((loc * block_size, table_size));
            }
        }
    }
    Ok(ImageParse { entries, ranges, plain_ok })
}

/// A path table whose records tile its declared size
/// exactly, each naming a visited directory extent
/// with no extended attribute record beside it.
fn iso_path_table_ok(
    file: &mut File,
    start: u64,
    size: u64,
    block_size: u64,
    big_endian: bool,
    dir_starts: &HashSet<u64>,
) -> bool {
    if size > 256 * 1024 * 1024 {
        return false;
    }
    let mut data = vec![0u8; size as usize];
    if read_at(file, start, &mut data).is_err() {
        return false;
    }
    let mut pos = 0usize;
    let mut records = 0usize;
    while pos < data.len() {
        if pos + 8 > data.len() {
            return false;
        }
        let name_len = data[pos] as usize;
        let ext_attr_len = data[pos + 1];
        let extent = if big_endian {
            u32::from_be_bytes(data[pos + 2..pos + 6].try_into().unwrap())
                as u64
        } else {
            u32le(&data[pos + 2..pos + 6]) as u64
        };
        let parent = if big_endian {
            u16::from_be_bytes(data[pos + 6..pos + 8].try_into().unwrap())
        } else {
            u16le(&data[pos + 6..pos + 8])
        };
        let record_len = 8 + name_len + if name_len % 2 == 1 { 1 } else { 0 };
        if name_len == 0
            || ext_attr_len != 0
            || parent == 0
            || pos + record_len > data.len()
            || !dir_starts.contains(&(extent * block_size))
        {
            return false;
        }
        if name_len % 2 == 1 && data[pos + 8 + name_len] != 0 {
            return false;
        }
        pos += record_len;
        records += 1;
        if records > 1_000_000 {
            return false;
        }
    }
    pos == data.len() && records > 0
}

#[allow(clippy::too_many_arguments)]
fn iso_walk(
    file: &mut File,
    file_len: u64,
    block_size: u64,
    joliet: bool,
    dir: IsoDir,
    depth: usize,
    visited: &mut HashSet<u64>,
    entries: &mut Vec<Parsed>,
    ranges: &mut Vec<(u64, u64)>,
    plain_ok: &mut bool,
) -> io::Result<()> {
    if depth > 64 {
        return Err(corrupt(Kind::Iso, "directory nesting too deep"));
    }
    if !visited.insert(dir.extent) {
        return Err(corrupt(Kind::Iso, "directory cycle"));
    }
    if dir.size > 256 * 1024 * 1024 {
        return Err(corrupt(Kind::Iso, "directory record area too large"));
    }
    ranges.push((dir.extent * block_size, dir.size));
    let mut data = vec![0u8; dir.size as usize];
    read_at(file, dir.extent * block_size, &mut data)
        .map_err(|_| corrupt(Kind::Iso, "directory extent past end of image"))?;
    let mut pos = 0usize;
    let mut subdirs: Vec<IsoDir> = Vec::new();
    // (name, entry index) of a multi-extent file being continued.
    let mut continuing: Option<(String, usize)> = None;
    while pos < data.len() {
        let record_len = data[pos] as usize;
        if record_len == 0 {
            // Padding to the next logical block boundary
            // is zero bytes; nonzero bytes there are
            // content no record accounts for.
            let next = (pos / block_size as usize + 1) * block_size as usize;
            if data[pos..next.min(data.len())]
                .iter()
                .any(|b| *b != 0)
            {
                return Err(corrupt(
                    Kind::Iso,
                    "nonzero padding in directory record area",
                ));
            }
            pos = next;
            continue;
        }
        if record_len < 34 || pos + record_len > data.len() {
            return Err(corrupt(Kind::Iso, "invalid directory record length"));
        }
        let rec = &data[pos..pos + record_len];
        pos += record_len;
        let extent = u32le(&rec[2..6]) as u64;
        let size = u32le(&rec[10..14]) as u64;
        // Both-endian fields must agree: a record whose
        // big-endian halves name a different extent or
        // size describes a different tree to a reader
        // that uses them.
        if u32::from_be_bytes(rec[6..10].try_into().unwrap()) as u64 != extent
            || u32::from_be_bytes(rec[14..18].try_into().unwrap()) as u64 != size
            || u16::from_be_bytes(rec[30..32].try_into().unwrap())
                != u16le(&rec[28..30])
        {
            return Err(corrupt(
                Kind::Iso,
                "directory record endian halves disagree",
            ));
        }
        // An extended attribute record before the data,
        // a hidden entry, and an associated file are
        // not carried by the entry list.
        if rec[1] != 0 || rec[25] & 0x05 != 0 {
            *plain_ok = false;
        }
        let flags = rec[25];
        if flags & 0x60 != 0 {
            return Err(corrupt(
                Kind::Iso,
                "directory record reserved flag bits set",
            ));
        }
        let is_dir = flags & 2 != 0;
        let multi = flags & 128 != 0;
        // Interleaved file: data in units of rec[26] logical
        // blocks separated by gaps of rec[27] blocks.
        let interleave = (rec[26] as u64, rec[27] as u64);
        let name_len = rec[32] as usize;
        if 33 + name_len > rec.len() {
            return Err(corrupt(Kind::Iso, "name past end of directory record"));
        }
        let raw_name = &rec[33..33 + name_len];
        if raw_name == [0] || raw_name == [1] {
            continue; // "." and ".."
        }
        let mut name = if joliet {
            let units: Vec<u16> = raw_name
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            decode_name(raw_name)
        };
        // Strip the ";version" suffix (and a dangling dot before it).
        if let Some(idx) = name.rfind(';') {
            name.truncate(idx);
            if name.ends_with('.') {
                name.pop();
            }
        }
        // Rock Ridge system-use area (primary descriptor only).
        let mut mode = if is_dir { 0o40755 } else { 0o100644 };
        let mut link_target = None;
        if !joliet {
            let su_start = 33 + name_len + if name_len % 2 == 0 { 1 } else { 0 };
            if su_start < rec.len() {
                let (rr_name, rr_mode, rr_link) = iso_rock_ridge(
                    file,
                    block_size,
                    &rec[su_start..],
                    0,
                    ranges,
                    plain_ok,
                )?;
                if let Some(n) = rr_name {
                    if !n.is_empty() {
                        name = n;
                    }
                }
                if let Some(m) = rr_mode {
                    mode = m;
                }
                link_target = rr_link;
            }
        }
        if name.is_empty() || name.contains('/') || name.contains('\\') {
            return Err(corrupt(Kind::Iso, "invalid entry name"));
        }
        let full = if dir.path.is_empty() {
            name.clone()
        } else {
            format!("{}/{}", dir.path, name)
        };
        let mtime = {
            let d = &rec[18..25];
            let base = civil_to_unix(
                d[0] as i64 + 1900,
                d[1] as i64,
                d[2] as i64,
                d[3] as i64,
                d[4] as i64,
                d[5] as i64,
            );
            // GMT offset in 15-minute intervals, signed.
            base - (d[6] as i8 as i64) * 900
        };
        if is_dir {
            if continuing.is_some() || multi {
                return Err(corrupt(
                    Kind::Iso,
                    "multi-extent file is not continued",
                ));
            }
            let mut info = LegacyEntry::file(full.clone(), 0);
            info.is_dir = true;
            info.mtime = mtime;
            info.mode = mode;
            entries.push(Parsed { info, data: DataRef::Iso { extents: Vec::new() } });
            subdirs.push(IsoDir { extent, size, path: full });
        } else if let Some((prev_name, idx)) = &continuing {
            if *prev_name != full {
                return Err(corrupt(
                    Kind::Iso,
                    "multi-extent file is not continued",
                ));
            }
            // Next extent of the same multi-extent file.
            let more = iso_extents(extent, size, block_size, interleave, file_len)?;
            entries[*idx].info.size += size;
            if let DataRef::Iso { extents } = &mut entries[*idx].data {
                extents.extend(more);
            }
            if !multi {
                continuing = None;
            }
            continue;
        } else {
            iso_push_file(entries, full, size, extent, block_size, file_len, mtime, mode, link_target, multi, interleave, &mut continuing)?;
        }
        if entries.len() > 1_000_000 {
            return Err(corrupt(Kind::Iso, "too many entries"));
        }
    }
    if continuing.is_some() {
        return Err(corrupt(
            Kind::Iso,
            "multi-extent file is not continued",
        ));
    }
    for sub in subdirs {
        iso_walk(
            file,
            file_len,
            block_size,
            joliet,
            sub,
            depth + 1,
            visited,
            entries,
            ranges,
            plain_ok,
        )?;
    }
    Ok(())
}

/// Byte extents of one ISO file record, honouring
/// interleaving: units of `unit` logical blocks separated
/// by gaps of `gap` blocks (both zero = contiguous).
fn iso_extents(
    extent: u64,
    size: u64,
    block_size: u64,
    interleave: (u64, u64),
    file_len: u64,
) -> io::Result<Vec<(u64, u64)>> {
    let (unit, gap) = interleave;
    if unit == 0 {
        if gap != 0 {
            return Err(corrupt(Kind::Iso, "interleave gap without unit size"));
        }
        if extent * block_size + size > file_len && size > 0 {
            return Err(corrupt(Kind::Iso, "file extent past end of image"));
        }
        return Ok(vec![(extent * block_size, size)]);
    }
    let unit_bytes = unit * block_size;
    let stride = (unit + gap) * block_size;
    let mut extents = Vec::new();
    let mut remaining = size;
    let mut pos = extent * block_size;
    while remaining > 0 {
        let take = remaining.min(unit_bytes);
        if pos + take > file_len {
            return Err(corrupt(Kind::Iso, "interleaved file extent past end of image"));
        }
        extents.push((pos, take));
        remaining -= take;
        pos += stride;
        if extents.len() > 1_000_000 {
            return Err(corrupt(Kind::Iso, "too many interleave units"));
        }
    }
    Ok(extents)
}

#[allow(clippy::too_many_arguments)]
fn iso_push_file(
    entries: &mut Vec<Parsed>,
    full: String,
    size: u64,
    extent: u64,
    block_size: u64,
    file_len: u64,
    mtime: i64,
    mode: u32,
    link_target: Option<String>,
    multi: bool,
    interleave: (u64, u64),
    continuing: &mut Option<(String, usize)>,
) -> io::Result<()> {
    let mut info = LegacyEntry::file(full.clone(), size);
    info.packed = Some(size);
    info.mtime = mtime;
    info.mode = mode;
    info.link_target = link_target;
    let extents = if size == 0 && extent == 0 {
        Vec::new()
    } else {
        iso_extents(extent, size, block_size, interleave, file_len)?
    };
    entries.push(Parsed { info, data: DataRef::Iso { extents } });
    if multi {
        *continuing = Some((full, entries.len() - 1));
    }
    Ok(())
}

/// Parse Rock Ridge system-use entries: returns (NM name, PX mode,
/// SL symlink target).
fn iso_rock_ridge(
    file: &mut File,
    block_size: u64,
    area: &[u8],
    depth: usize,
    ranges: &mut Vec<(u64, u64)>,
    plain_ok: &mut bool,
) -> io::Result<(Option<String>, Option<u32>, Option<String>)> {
    let (mut name, mut mode, mut link) = (None::<String>, None, None);
    let mut pos = 0usize;
    while pos + 4 <= area.len() {
        let sig = &area[pos..pos + 2];
        let len = area[pos + 2] as usize;
        if len < 4 || pos + len > area.len() {
            if area[pos..].iter().any(|b| *b != 0) {
                *plain_ok = false;
            }
            pos = area.len();
            break;
        }
        let entry = &area[pos..pos + len];
        match sig {
            b"NM" if len >= 5 => {
                let flags = entry[4];
                if flags & 0x0e != 0 {
                    *plain_ok = false;
                }
                if flags & 0x06 == 0 {
                    let part = decode_name(&entry[5..]);
                    match &mut name {
                        Some(existing) => existing.push_str(&part),
                        None => name = Some(part),
                    }
                }
            }
            b"PX" if len >= 12 => {
                mode = Some(u32le(&entry[4..8]));
                // Link count, owner, and group beside
                // the mode are not carried.
                if len >= 44
                    && (u32le(&entry[12..16]) > 1
                        || u32le(&entry[20..24]) != 0
                        || u32le(&entry[28..32]) != 0)
                {
                    *plain_ok = false;
                }
            }
            b"SL" if len >= 5 => {
                let mut target = String::new();
                let mut cpos = 5;
                while cpos + 2 <= entry.len() {
                    let cflags = entry[cpos];
                    let clen = entry[cpos + 1] as usize;
                    if cpos + 2 + clen > entry.len() {
                        break;
                    }
                    let comp = decode_name(&entry[cpos + 2..cpos + 2 + clen]);
                    if cflags & 8 != 0 {
                        target.push('/');
                    } else {
                        if !target.is_empty() && !target.ends_with('/') {
                            target.push('/');
                        }
                        if cflags & 2 != 0 {
                            target.push('.');
                        } else if cflags & 4 != 0 {
                            target.push_str("..");
                        } else {
                            target.push_str(&comp);
                        }
                    }
                    cpos += 2 + clen;
                    if cflags & 1 == 0 {
                        // component complete; separator added above
                    }
                }
                if !target.is_empty() {
                    link = Some(target);
                }
            }
            b"CE" if len >= 28 => {
                let block = u32le(&entry[4..8]) as u64;
                let offset = u32le(&entry[12..16]) as u64;
                let length = u32le(&entry[20..24]) as u64;
                ranges.push((block * block_size + offset, length));
                if depth >= 8 || length > 1024 * 1024 {
                    *plain_ok = false;
                } else {
                    let mut cont = vec![0u8; length as usize];
                    if read_at(file, block * block_size + offset, &mut cont)
                        .is_err()
                    {
                        *plain_ok = false;
                    } else {
                        let (n, m, l) = iso_rock_ridge(
                            file,
                            block_size,
                            &cont,
                            depth + 1,
                            ranges,
                            plain_ok,
                        )?;
                        if name.is_none() {
                            name = n;
                        } else if let Some(extra) = n {
                            name.as_mut().unwrap().push_str(&extra);
                        }
                        if mode.is_none() {
                            mode = m;
                        }
                        if link.is_none() {
                            link = l;
                        }
                    }
                }
            }
            b"ST" => {
                if area[pos + len..].iter().any(|b| *b != 0) {
                    *plain_ok = false;
                }
                pos = area.len();
                break;
            }
            // Signature and protocol entries carry no
            // entry content. Any other system-use entry
            // (timestamps, device numbers, relocated
            // directories, sparse data) is content the
            // entry list does not carry.
            b"SP" | b"ER" | b"RR" => {}
            _ => *plain_ok = false,
        }
        pos += len;
    }
    if pos < area.len() && area[pos..].iter().any(|b| *b != 0) {
        *plain_ok = false;
    }
    Ok((name, mode, link))
}

// ---- UDF ----
//
// Read-only UDF (ECMA-167 / OSTA): anchor volume descriptor
// pointer, volume descriptor sequence, physical and metadata
// partition maps, file set descriptor, file entries (261)
// and extended file entries (266), directory file identifier
// descriptors, short/long/extended allocation descriptors
// and inline data. Virtual (VAT) and sparable partitions
// are a clear unsupported error.

struct UdfPartition {
    /// Byte offset of partition block 0 for a physical
    /// partition; for a metadata partition, the translated
    /// extents of the metadata file (block -> byte offset
    /// runs of (first_block, byte_offset, byte_len)).
    physical_start: u64,
    metadata_extents: Option<Vec<(u64, u64, u64)>>,
}

struct Udf {
    block_size: u64,
    partitions: Vec<UdfPartition>,
}

impl Udf {
    /// Byte offset of `block` in partition map `part_ref`.
    fn byte_offset(&self, part_ref: u16, block: u32) -> io::Result<u64> {
        let part = self.partitions.get(part_ref as usize).ok_or_else(|| {
            corrupt(Kind::Udf, &format!("unknown partition reference {part_ref}"))
        })?;
        match &part.metadata_extents {
            None => Ok(part.physical_start + block as u64 * self.block_size),
            Some(extents) => {
                for &(first, byte_off, byte_len) in extents {
                    let blocks = byte_len / self.block_size;
                    if (block as u64) >= first && (block as u64) < first + blocks {
                        return Ok(byte_off + (block as u64 - first) * self.block_size);
                    }
                }
                Err(corrupt(Kind::Udf, "metadata partition block out of range"))
            }
        }
    }

    fn read_block(&self, file: &mut File, part_ref: u16, block: u32) -> io::Result<Vec<u8>> {
        let off = self.byte_offset(part_ref, block)?;
        let mut data = vec![0u8; self.block_size as usize];
        read_at(file, off, &mut data)
            .map_err(|_| corrupt(Kind::Udf, "block past end of image"))?;
        Ok(data)
    }
}

fn udf_tag(data: &[u8]) -> u16 {
    if data.len() < 16 {
        return 0;
    }
    u16le(&data[0..2])
}

fn udf_long_ad(data: &[u8]) -> (u32, u32, u16) {
    // length, block, partition reference
    (u32le(&data[0..4]), u32le(&data[4..8]), u16le(&data[8..10]))
}

fn udf_timestamp(data: &[u8]) -> i64 {
    if data.len() < 12 {
        return 0;
    }
    let year = i16::from_le_bytes([data[2], data[3]]) as i64;
    civil_to_unix(
        year,
        data[4] as i64,
        data[5] as i64,
        data[6] as i64,
        data[7] as i64,
        data[8] as i64,
    )
}

struct UdfEntry {
    file_type: u8,
    size: u64,
    mtime: i64,
    mode: u32,
    extents: Vec<(u64, u64)>,
    inline: Option<Vec<u8>>,
    /// Byte ranges this entry's descriptor block and
    /// recorded data account for.
    accounted: Vec<(u64, u64)>,
    plain_ok: bool,
}

/// Parse one file entry at (part_ref, block), resolving its
/// allocation descriptors to byte extents (u64::MAX offset =
/// zero run for unrecorded/unallocated extents).
fn udf_file_entry(
    udf: &Udf,
    file: &mut File,
    part_ref: u16,
    block: u32,
    depth: usize,
) -> io::Result<UdfEntry> {
    if depth > 8 {
        return Err(corrupt(Kind::Udf, "allocation descriptor chain too deep"));
    }
    let data = udf.read_block(file, part_ref, block)?;
    let (size_off, mtime_off, ea_len_off, ad_len_off, ad_off) = match udf_tag(&data) {
        261 => (56usize, 84usize, 168usize, 172usize, 176usize),
        266 => (68, 104, 204, 208, 216),
        tag => {
            return Err(corrupt(
                Kind::Udf,
                &format!("expected file entry, found descriptor tag {tag}"),
            ))
        }
    };
    let file_type = data[27];
    let permissions = u32le(&data[44..48]);
    let size = u64::from_le_bytes(data[size_off..size_off + 8].try_into().unwrap());
    let mtime = udf_timestamp(&data[mtime_off..mtime_off + 12]);
    let ad_type = u16le(&data[34..36]) & 0x0007;
    let ea_len = u32le(&data[ea_len_off..ea_len_off + 4]) as usize;
    let ad_len = u32le(&data[ad_len_off..ad_len_off + 4]) as usize;
    let ad_start = ad_off + ea_len;
    if ad_start + ad_len > data.len() {
        return Err(corrupt(Kind::Udf, "allocation descriptors past end of file entry"));
    }
    let ads = &data[ad_start..ad_start + ad_len];
    let mode = {
        let kind_bits = match file_type {
            4 => 0o040000,
            6 => 0o060000,
            7 => 0o020000,
            9 => 0o010000,
            10 => 0o140000,
            12 => 0o120000,
            _ => 0o100000,
        };
        // UDF permissions: owner/group/other rwx in bits
        // 0-2/5-7/10-12 (delete/attribute bits interleaved).
        let mut perm = 0u32;
        for (shift, out_shift) in [(0u32, 6u32), (5, 3), (10, 0)] {
            let bits = (permissions >> shift) & 0x7;
            // UDF order within a group is execute/write/read
            // from the low bit; POSIX is read/write/execute.
            let posix = ((bits & 0x4) >> 2) | (bits & 0x2) | ((bits & 0x1) << 2);
            perm |= posix << out_shift;
        }
        kind_bits | if perm == 0 { 0o644 } else { perm }
    };
    // Extended attributes, an owner or group, a link
    // count past one, and nonzero bytes past the
    // allocation descriptors are content the entry
    // list does not carry.
    let mut plain_ok = ea_len == 0
        && u32le(&data[36..40]) == 0
        && u32le(&data[40..44]) == 0
        && u16le(&data[48..50]) <= 1
        && data[ad_start + ad_len..].iter().all(|b| *b == 0);
    let fe_offset = udf.byte_offset(part_ref, block)?;
    let mut entry = UdfEntry {
        file_type,
        size,
        mtime,
        mode,
        extents: Vec::new(),
        inline: None,
        accounted: vec![(fe_offset, udf.block_size)],
        plain_ok: true,
    };
    if ad_type == 3 {
        // Inline data in the allocation descriptor area.
        if size > ads.len() as u64 {
            return Err(corrupt(
                Kind::Udf,
                "inline data past end of file entry",
            ));
        }
        if ads[size as usize..].iter().any(|b| *b != 0) {
            plain_ok = false;
        }
        entry.inline = Some(ads[..size as usize].to_vec());
        entry.plain_ok = plain_ok;
        return Ok(entry);
    }
    let ad_size = match ad_type {
        0 => 8,
        1 => 16,
        2 => 20,
        other => {
            return Err(bad(format!(
                "unsupported UDF allocation descriptor type {other}"
            )))
        }
    };
    let mut pos = 0usize;
    let mut remaining = size;
    while pos + ad_size <= ads.len() && remaining > 0 {
        let ad = &ads[pos..pos + ad_size];
        pos += ad_size;
        let (extent_len, extent_block, extent_part) = match ad_type {
            0 => (u32le(&ad[0..4]), u32le(&ad[4..8]), part_ref),
            1 => udf_long_ad(ad),
            _ => (
                u32le(&ad[4..8]), // recorded length
                u32le(&ad[12..16]),
                u16le(&ad[16..18]),
            ),
        };
        let kind = extent_len >> 30;
        let len = (extent_len & 0x3fff_ffff) as u64;
        if len == 0 {
            break;
        }
        if kind == 3 {
            // Next extent holds more allocation descriptors.
            let next = udf_file_entry(udf, file, extent_part, extent_block, depth + 1)?;
            entry.extents.extend(next.extents);
            entry.accounted.extend(next.accounted);
            plain_ok &= next.plain_ok;
            remaining = 0;
            break;
        }
        let take = len.min(remaining);
        if kind == 0 {
            let off = udf.byte_offset(extent_part, extent_block)?;
            entry.extents.push((off, take));
            entry.accounted.push((off, take));
        } else {
            // Allocated-but-not-recorded / not allocated: zeros.
            entry.extents.push((u64::MAX, take));
        }
        remaining -= take;
    }
    // The descriptors must account for the whole file:
    // a short chain would list at full size and extract
    // truncated, or convert a subset as the whole entry.
    let accounted: u64 = entry.extents.iter().map(|(_, len)| *len).sum();
    if accounted < size {
        return Err(corrupt(
            Kind::Udf,
            "allocation descriptors do not cover the file size",
        ));
    }
    if ads[pos..].iter().any(|b| *b != 0) {
        plain_ok = false;
    }
    entry.plain_ok = plain_ok;
    Ok(entry)
}

fn udf_read_entry_data(
    file: &mut File,
    entry: &UdfEntry,
    cap: u64,
) -> io::Result<Vec<u8>> {
    if entry.size > cap {
        return Err(corrupt(Kind::Udf, "directory too large"));
    }
    if let Some(inline) = &entry.inline {
        return Ok(inline.clone());
    }
    let mut out = Vec::with_capacity(entry.size as usize);
    for &(off, len) in &entry.extents {
        if off == u64::MAX {
            out.resize(out.len() + len as usize, 0);
        } else {
            let start = out.len();
            out.resize(start + len as usize, 0);
            read_at(file, off, &mut out[start..])
                .map_err(|_| corrupt(Kind::Udf, "file extent past end of image"))?;
        }
    }
    out.truncate(entry.size as usize);
    Ok(out)
}

fn udf_parse(path: &Path) -> io::Result<Vec<Parsed>> {
    Ok(udf_parse_accounted(path)?.entries)
}

fn udf_parse_accounted(path: &Path) -> io::Result<ImageParse> {
    // The extension alone does not make an image UDF: the
    // recognition sequence must be present and well formed,
    // whichever route selected this reader.
    if !is_udf(path) {
        return Err(corrupt(
            Kind::Udf,
            "no volume recognition sequence (not a UDF image?)",
        ));
    }
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut plain_ok = true;
    // Recognition sequence sectors are structure.
    let (sequence, unjudged) = descriptor_sequence(path);
    if unjudged {
        plain_ok = false;
    }
    for (sector, _, id) in sequence {
        if matches!(&id, b"BEA01" | b"NSR02" | b"NSR03" | b"TEA01") {
            ranges.push((sector * 2048, 2048));
            if &id == b"TEA01" {
                break;
            }
        } else {
            break;
        }
    }
    // Anchor volume descriptor pointer at sector 256 (also
    // allowed at 512 / last sector; 256 is the norm).
    // Every anchor copy with a valid tag checksum is
    // structure, not only the one read here.
    let mut anchor = vec![0u8; 2048];
    let mut vds: Option<(u32, u32, u32, u32)> = None;
    let last_sector = file_len / 2048;
    let mut anchor_sectors = vec![256u64, 512];
    if last_sector > 0 {
        anchor_sectors.push(last_sector - 1);
    }
    if last_sector > 256 {
        anchor_sectors.push(last_sector - 257);
    }
    anchor_sectors.sort_unstable();
    anchor_sectors.dedup();
    for sector in anchor_sectors {
        let mut copy = vec![0u8; 2048];
        if read_at(&mut file, sector * 2048, &mut copy).is_ok()
            && udf_tag(&copy) == 2
            && (sector == 256
                || sector == 512
                || copy[4]
                    == copy[..16]
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| *i != 4)
                        .fold(0u8, |sum, (_, b)| sum.wrapping_add(*b)))
        {
            ranges.push((sector * 2048, 2048));
            if (sector == 256 || sector == 512) && vds.is_none() {
                anchor = copy;
                vds = Some((
                    u32le(&anchor[16..20]),
                    u32le(&anchor[20..24]),
                    u32le(&anchor[24..28]),
                    u32le(&anchor[28..32]),
                ));
            }
        }
    }
    let (vds_len, vds_loc, reserve_len, reserve_loc) = vds.ok_or_else(|| {
        corrupt(Kind::Udf, "no anchor volume descriptor pointer (not a UDF image?)")
    })?;
    // Main and reserve descriptor sequences are
    // structure at their declared extents.
    for (len, loc) in [(vds_len, vds_loc), (reserve_len, reserve_loc)] {
        if len > 0 {
            if len as u64 > 1024 * 2048 {
                plain_ok = false;
            }
            ranges.push((loc as u64 * 2048, len as u64));
        }
    }
    let mut physical: Vec<(u16, u64, u64)> = Vec::new(); // number, start block, blocks
    let mut block_size = 2048u64;
    let mut partition_maps: Vec<Vec<u8>> = Vec::new();
    // The whole declared sequence parses, however long:
    // a partition or logical volume past a scan bound
    // is still described content, and listing only the
    // part that fit would drop it silently. Past a
    // generous bound the sequence refuses whole.
    let vds_blocks = (vds_len as u64).div_ceil(2048);
    if vds_blocks > 1_048_576 {
        return Err(corrupt(
            Kind::Udf,
            "volume descriptor sequence too large",
        ));
    }
    for i in 0..vds_blocks {
        let mut desc = vec![0u8; 2048];
        if read_at(&mut file, (vds_loc as u64 + i) * 2048, &mut desc).is_err() {
            break;
        }
        match udf_tag(&desc) {
            5 => {
                // Partition descriptor.
                let number = u16le(&desc[22..24]);
                let start = u32le(&desc[188..192]) as u64;
                let length = u32le(&desc[192..196]) as u64;
                physical.push((number, start, length));
            }
            6 => {
                // Logical volume descriptor.
                block_size = u32le(&desc[212..216]) as u64;
                // Integrity sequence extent beside it.
                let integrity_len = u32le(&desc[432..436]) as u64;
                let integrity_loc = u32le(&desc[436..440]) as u64;
                if integrity_len > 0 {
                    ranges.push((integrity_loc * 2048, integrity_len));
                }
                let map_count = u32le(&desc[268..272]) as usize;
                let map_len = u32le(&desc[272..276]) as usize;
                let mut pos = 440usize;
                for _ in 0..map_count {
                    if pos + 2 > desc.len() || pos + map_len > desc.len() + 440 {
                        break;
                    }
                    let len = desc[pos + 1] as usize;
                    if len < 2 || pos + len > desc.len() {
                        break;
                    }
                    partition_maps.push(desc[pos..pos + len].to_vec());
                    pos += len;
                }
            }
            8 => break, // terminating descriptor
            _ => {}
        }
    }
    if block_size == 0 || !block_size.is_power_of_two() || block_size > 65536 {
        return Err(corrupt(Kind::Udf, "invalid logical block size"));
    }
    if partition_maps.is_empty() {
        return Err(corrupt(Kind::Udf, "no partition maps in logical volume descriptor"));
    }
    let find_physical = |number: u16| -> io::Result<u64> {
        physical
            .iter()
            .find(|(n, _, _)| *n == number)
            .map(|(_, start, _)| start * block_size)
            .ok_or_else(|| corrupt(Kind::Udf, &format!("partition {number} not described")))
    };
    // First pass: physical partitions, so metadata maps can
    // resolve their metadata file through them.
    let mut partitions: Vec<UdfPartition> = Vec::new();
    for map in &partition_maps {
        match map[0] {
            1 => {
                let number = u16le(&map[4..6]);
                partitions.push(UdfPartition {
                    physical_start: find_physical(number)?,
                    metadata_extents: None,
                });
            }
            2 => partitions.push(UdfPartition {
                physical_start: 0,
                metadata_extents: Some(Vec::new()),
            }),
            other => {
                return Err(bad(format!(
                    "unsupported UDF partition map type {other}"
                )))
            }
        }
    }
    let mut udf = Udf { block_size, partitions };
    for (idx, map) in partition_maps.iter().enumerate() {
        if map[0] != 2 {
            continue;
        }
        let type_id = &map[4..36];
        let id_text = String::from_utf8_lossy(&type_id[1..24]).into_owned();
        if !id_text.starts_with("*UDF Metadata Partition") {
            return Err(bad(format!(
                "unsupported UDF partition type {} (only physical and metadata partitions are supported)",
                id_text.trim_end_matches('\0')
            )));
        }
        if map.len() < 44 {
            return Err(corrupt(Kind::Udf, "short metadata partition map"));
        }
        let partition_number = u16le(&map[38..40]);
        let metadata_location = u32le(&map[40..44]);
        // The metadata file entry lives in the physical
        // partition; read it with a temporary partition view.
        let phys_start = find_physical(partition_number)?;
        let saved = std::mem::replace(
            &mut udf.partitions[idx],
            UdfPartition { physical_start: phys_start, metadata_extents: None },
        );
        let metadata = udf_file_entry(&udf, &mut file, idx as u16, metadata_location, 0);
        udf.partitions[idx] = saved;
        let metadata = metadata?;
        // The metadata file entry block is structure;
        // its data blocks are accounted one by one as
        // entries reference them, so an unreferenced
        // metadata block is not silently carried.
        if let Some(fe_range) = metadata.accounted.first() {
            ranges.push(*fe_range);
        }
        plain_ok &= metadata.plain_ok;
        let mut extents = Vec::new();
        let mut first_block = 0u64;
        for &(off, len) in &metadata.extents {
            if off == u64::MAX {
                return Err(corrupt(Kind::Udf, "metadata file has unrecorded extents"));
            }
            extents.push((first_block, off, len));
            first_block += len / block_size;
        }
        udf.partitions[idx].metadata_extents = Some(extents);
    }

    // File set descriptor: search the logical volume
    // integrity / file set area. The FSD is pointed to by
    // the logical volume descriptor's contents use, but in
    // practice it sits at a partition-relative block named
    // there; simpler and robust: scan the first blocks of
    // each partition for tag 256.
    let mut root: Option<(u16, u32)> = None;
    'scan: for part_ref in 0..udf.partitions.len() {
        for block in 0..64u32 {
            let Ok(data) = udf.read_block(&mut file, part_ref as u16, block) else {
                break;
            };
            if udf_tag(&data) == 256 {
                let (_, root_block, root_part) = udf_long_ad(&data[400..416]);
                if let Ok(off) = udf.byte_offset(part_ref as u16, block) {
                    ranges.push((off, udf.block_size));
                }
                root = Some((root_part, root_block));
                break 'scan;
            }
        }
    }
    let (root_part, root_block) =
        root.ok_or_else(|| corrupt(Kind::Udf, "no file set descriptor found"))?;
    let mut entries = Vec::new();
    let mut visited: HashSet<(u16, u32)> = HashSet::new();
    udf_walk(
        &udf,
        &mut file,
        file_len,
        root_part,
        root_block,
        "",
        0,
        &mut visited,
        &mut entries,
        &mut ranges,
        &mut plain_ok,
    )?;
    if entries.is_empty() {
        return Err(corrupt(Kind::Udf, "no entries found"));
    }
    Ok(ImageParse { entries, ranges, plain_ok })
}

#[allow(clippy::too_many_arguments)]
fn udf_walk(
    udf: &Udf,
    file: &mut File,
    file_len: u64,
    part_ref: u16,
    block: u32,
    dir_path: &str,
    depth: usize,
    visited: &mut HashSet<(u16, u32)>,
    entries: &mut Vec<Parsed>,
    ranges: &mut Vec<(u64, u64)>,
    plain_ok: &mut bool,
) -> io::Result<()> {
    if depth > 64 {
        return Err(corrupt(Kind::Udf, "directory nesting too deep"));
    }
    if !visited.insert((part_ref, block)) {
        return Err(corrupt(Kind::Udf, "directory cycle"));
    }
    let dir = udf_file_entry(udf, file, part_ref, block, 0)?;
    if dir.file_type != 4 {
        return Err(corrupt(Kind::Udf, "root/directory ICB is not a directory"));
    }
    ranges.extend_from_slice(&dir.accounted);
    *plain_ok &= dir.plain_ok;
    let data = udf_read_entry_data(file, &dir, 256 * 1024 * 1024)?;
    let mut pos = 0usize;
    let mut subdirs: Vec<(u16, u32, String)> = Vec::new();
    while pos + 38 <= data.len() {
        let fid = &data[pos..];
        if udf_tag(fid) != 257 {
            // Trailing zero padding ends a directory; any
            // other descriptor where a file identifier
            // belongs is damage, and stopping there would
            // silently drop every entry after it.
            if fid.iter().all(|b| *b == 0) {
                break;
            }
            return Err(corrupt(
                Kind::Udf,
                "expected file identifier in directory",
            ));
        }
        let characteristics = fid[18];
        let name_len = fid[19] as usize;
        let (_, icb_block, icb_part) = udf_long_ad(&fid[20..36]);
        let impl_len = u16le(&fid[36..38]) as usize;
        let name_start = 38 + impl_len;
        if name_start + name_len > fid.len() {
            return Err(corrupt(Kind::Udf, "file identifier past end of directory"));
        }
        let raw_name = &fid[name_start..name_start + name_len];
        let record_len = (name_start + name_len + 3) & !3;
        // Implementation-use bytes, nonzero record
        // padding, and a hidden entry are not carried
        // by the entry list.
        if impl_len > 0
            || characteristics & 0x01 != 0
            || fid[name_start + name_len..record_len.min(fid.len())]
                .iter()
                .any(|b| *b != 0)
        {
            *plain_ok = false;
        }
        pos += record_len;
        if characteristics & 0x08 != 0 {
            continue; // parent entry
        }
        if characteristics & 0x04 != 0 {
            // A deleted entry still names a file entry
            // and data a rewrite would drop.
            *plain_ok = false;
            continue; // deleted
        }
        let name = udf_decode_name(raw_name);
        if name.is_empty() || name.contains('/') || name.contains('\\') {
            return Err(corrupt(Kind::Udf, "invalid entry name"));
        }
        let full = if dir_path.is_empty() {
            name.clone()
        } else {
            format!("{dir_path}/{name}")
        };
        let entry = udf_file_entry(udf, file, icb_part, icb_block, 0)?;
        ranges.extend_from_slice(&entry.accounted);
        *plain_ok &= entry.plain_ok;
        let is_dir = entry.file_type == 4;
        let mut info = LegacyEntry::file(full.clone(), if is_dir { 0 } else { entry.size });
        info.is_dir = is_dir;
        info.mtime = entry.mtime;
        info.mode = entry.mode;
        info.packed = Some(entry.size);
        if entry.file_type == 12 {
            // Symlink: data is path components.
            if let Ok(raw) = udf_read_entry_data(file, &entry, 65536) {
                info.link_target = Some(udf_symlink_target(&raw));
            }
        }
        for &(off, len) in &entry.extents {
            if off != u64::MAX && off + len > file_len {
                return Err(corrupt(Kind::Udf, "file extent past end of image"));
            }
        }
        entries.push(Parsed {
            info,
            data: DataRef::Udf { extents: entry.extents, inline: entry.inline },
        });
        if entries.len() > 1_000_000 {
            return Err(corrupt(Kind::Udf, "too many entries"));
        }
        if is_dir {
            subdirs.push((icb_part, icb_block, full));
        }
    }
    if data[pos.min(data.len())..].iter().any(|b| *b != 0) {
        *plain_ok = false;
    }
    for (part, blk, path) in subdirs {
        udf_walk(
            udf,
            file,
            file_len,
            part,
            blk,
            &path,
            depth + 1,
            visited,
            entries,
            ranges,
            plain_ok,
        )?;
    }
    Ok(())
}

fn udf_decode_name(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    match raw[0] {
        8 => decode_name(&raw[1..]),
        16 => {
            let units: Vec<u16> = raw[1..]
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => decode_name(raw),
    }
}

fn udf_symlink_target(raw: &[u8]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= raw.len() {
        let kind = raw[pos];
        let len = raw[pos + 1] as usize;
        if pos + 4 + len > raw.len() {
            break;
        }
        let name = udf_decode_name(&raw[pos + 4..pos + 4 + len]);
        match kind {
            1 => parts.push("..".into()),
            2 => {}
            3 | 4 => parts.clear(),
            _ => parts.push(name),
        }
        pos += 4 + len;
    }
    parts.join("/")
}

// ---- tests with generated fixtures ----

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_file(name: &str, data: &[u8]) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "rustrar-legacy-{}-{n}-{name}",
            std::process::id()
        ));
        std::fs::write(&path, data).unwrap();
        path
    }

    fn copy_bytes(path: &Path, kind: Kind, index: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        copy_entry(path, kind, index, &mut out)?;
        Ok(out)
    }

    // -- CAB fixture builder --

    fn cab_block(payload: &[u8], uncomp: u16) -> Vec<u8> {
        let mut block = Vec::new();
        let mut covered = Vec::new();
        covered.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        covered.extend_from_slice(&uncomp.to_le_bytes());
        covered.extend_from_slice(payload);
        block.extend_from_slice(&cab_checksum(&covered, 0).to_le_bytes());
        block.extend_from_slice(&covered);
        block
    }

    /// folders: (compression, blocks); files: (name, size, i_folder, offset)
    fn build_cab(
        folders: &[(u16, Vec<Vec<u8>>)],
        files: &[(&str, u32, u16, u32)],
    ) -> Vec<u8> {
        let coff_files = 36 + 8 * folders.len();
        let mut file_table = Vec::new();
        for (name, size, i_folder, offset) in files {
            file_table.extend_from_slice(&size.to_le_bytes());
            file_table.extend_from_slice(&offset.to_le_bytes());
            file_table.extend_from_slice(&i_folder.to_le_bytes());
            file_table.extend_from_slice(&0x5821u16.to_le_bytes()); // date
            file_table.extend_from_slice(&0x4a21u16.to_le_bytes()); // time
            file_table.extend_from_slice(&0x20u16.to_le_bytes()); // archive attr
            file_table.extend_from_slice(name.as_bytes());
            file_table.push(0);
        }
        let data_start = coff_files + file_table.len();
        let mut out = Vec::new();
        out.extend_from_slice(b"MSCF");
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&[0; 4]); // cbCabinet patched below
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(coff_files as u32).to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.push(3); // version minor
        out.push(1); // version major
        out.extend_from_slice(&(folders.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0x1234u16.to_le_bytes()); // setID
        out.extend_from_slice(&0u16.to_le_bytes()); // iCabinet
        let mut folder_data = Vec::new();
        let mut offsets = Vec::new();
        for (_, blocks) in folders {
            offsets.push(data_start + folder_data.len());
            for block in blocks {
                folder_data.extend_from_slice(block);
            }
        }
        for (i, (compression, blocks)) in folders.iter().enumerate() {
            out.extend_from_slice(&(offsets[i] as u32).to_le_bytes());
            out.extend_from_slice(&(blocks.len() as u16).to_le_bytes());
            out.extend_from_slice(&compression.to_le_bytes());
        }
        out.extend_from_slice(&file_table);
        out.extend_from_slice(&folder_data);
        let total = out.len() as u32;
        out[8..12].copy_from_slice(&total.to_le_bytes());
        out
    }

    fn mszip_block(data: &[u8], dictionary: &[u8]) -> Vec<u8> {
        let compressed = if dictionary.is_empty() {
            let mut compressor =
                flate2::Compress::new(flate2::Compression::best(), false);
            // compress_vec writes into spare capacity only.
            let mut compressed = Vec::with_capacity(data.len() + 1024);
            compressor
                .compress_vec(data, &mut compressed, flate2::FlushCompress::Finish)
                .unwrap();
            compressed
        } else {
            // The bundled flate2 backend cannot set a
            // dictionary; hand-encode fixed-Huffman matches at
            // distance 8, which only decode if the decoder
            // really carries the history over. Fixture data is
            // an 8-byte period continuing the dictionary.
            assert!(data.iter().enumerate().all(|(i, &b)| b == data[i % 8]));
            assert_eq!(&dictionary[dictionary.len() - 8..], &data[..8]);
            let mut w = LsbWriter::new();
            w.write(1, 1);
            w.write(1, 2); // fixed
            let mut remaining = data.len();
            while remaining > 0 {
                let len = remaining.min(258);
                if len == 258 {
                    fixed_lit(&mut w, 285);
                } else {
                    // Length symbol via the plain-deflate bases.
                    let mut sym = 257u32;
                    while sym < 284
                        && DEFLATE64_LEN_BASE[(sym - 256) as usize] as usize <= len
                    {
                        sym += 1;
                    }
                    let idx = (sym - 257) as usize;
                    fixed_lit(&mut w, sym);
                    w.write(
                        (len - DEFLATE64_LEN_BASE[idx] as usize) as u32,
                        DEFLATE64_LEN_EXTRA[idx],
                    );
                }
                w.code(5, 5); // distance symbol 5, base 7
                w.write(1, 1); // +1 = distance 8
                remaining -= len;
            }
            fixed_lit(&mut w, 256);
            w.finish()
        };
        let mut payload = b"CK".to_vec();
        payload.extend_from_slice(&compressed);
        cab_block(&payload, data.len() as u16)
    }

    #[test]
    fn cab_stored_and_mszip() {
        let stored_data = b"stored cab contents".to_vec();
        let chunk1: Vec<u8> = (0..4000).map(|i| b"pattern-"[i % 8]).collect();
        let chunk2: Vec<u8> = (0..3000).map(|i| b"pattern-"[i % 8]).collect();
        let folder1 = chunk1.clone();
        let mut folder1_all = chunk1.clone();
        folder1_all.extend_from_slice(&chunk2);
        let cab = build_cab(
            &[
                (0, vec![cab_block(&stored_data, stored_data.len() as u16)]),
                (
                    1,
                    vec![
                        mszip_block(&chunk1, &[]),
                        mszip_block(&chunk2, &folder1),
                    ],
                ),
            ],
            &[
                ("dir\\stored.txt", stored_data.len() as u32, 0, 0),
                ("big.bin", 5000, 1, 1000),
                ("tail.bin", 1000, 1, 6000),
            ],
        );
        let path = temp_file("test.cab", &cab);
        let entries = list(&path, Kind::Cab).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].name, "dir/stored.txt");
        assert_eq!(copy_bytes(&path, Kind::Cab, 0).unwrap(), stored_data);
        assert_eq!(copy_bytes(&path, Kind::Cab, 1).unwrap(), folder1_all[1000..6000]);
        assert_eq!(copy_bytes(&path, Kind::Cab, 2).unwrap(), folder1_all[6000..7000]);
        assert_eq!(test_all(&path, Kind::Cab).unwrap(), 3);
    }

    // -- LZX fixture encoder (verbatim literals/match + uncompressed) --

    struct LzxWriter {
        bytes: Vec<u8>,
        bitbuf: u32,
        bitcnt: u32,
    }

    impl LzxWriter {
        fn new() -> Self {
            Self { bytes: Vec::new(), bitbuf: 0, bitcnt: 0 }
        }
        fn write(&mut self, value: u32, n: u32) {
            for i in (0..n).rev() {
                self.bitbuf = (self.bitbuf << 1) | ((value >> i) & 1);
                self.bitcnt += 1;
                if self.bitcnt == 16 {
                    self.bytes.extend_from_slice(&(self.bitbuf as u16).to_le_bytes());
                    self.bitbuf = 0;
                    self.bitcnt = 0;
                }
            }
        }
        fn align16(&mut self) {
            while self.bitcnt != 0 {
                self.write(0, 1);
            }
        }
        fn raw(&mut self, data: &[u8]) {
            assert_eq!(self.bitcnt, 0);
            self.bytes.extend_from_slice(data);
            if data.len() % 2 == 1 {
                self.bytes.push(0);
            }
        }
        fn finish(mut self) -> Vec<u8> {
            self.align16();
            self.bytes
        }
    }

    fn lzx_write_main_lengths(w: &mut LzxWriter, lengths: &[u8]) {
        // Pretree: symbols 7/8/9/19, all 2-bit codes 00/01/10/11
        // (deltas for code lengths 10/9/8 and the repeat run).
        let mut pretree = [0u8; 20];
        pretree[7] = 2;
        pretree[8] = 2;
        pretree[9] = 2;
        pretree[19] = 2;
        for l in pretree {
            w.write(l as u32, 4);
        }
        let write_delta = |w: &mut LzxWriter, delta: u32| match delta {
            7 => w.write(0b00, 2),
            8 => w.write(0b01, 2),
            9 => w.write(0b10, 2),
            other => panic!("unexpected delta {other}"),
        };
        let deltas: Vec<u32> = lengths.iter().map(|&l| (17 - l as u32) % 17).collect();
        let mut i = 0;
        while i < deltas.len() {
            let mut run = 1;
            while i + run < deltas.len() && deltas[i + run] == deltas[i] {
                run += 1;
            }
            let mut remaining = run;
            while remaining >= 4 {
                let take = remaining.min(19);
                w.write(0b11, 2); // symbol 19
                w.write((take - 4) as u32, 4);
                write_delta(w, deltas[i]);
                remaining -= take;
            }
            for _ in 0..remaining {
                write_delta(w, deltas[i]);
            }
            i += run;
        }
    }

    fn lzx_stream() -> (Vec<u8>, Vec<u8>) {
        // Window 15: 30 slots, 496 main symbols; lengths 8 for the
        // first 16 symbols, 9 for the rest (complete tree).
        let mut main_lengths = vec![9u8; 496];
        for l in main_lengths[..16].iter_mut() {
            *l = 8;
        }
        let code = |sym: usize| -> (u32, u32) {
            if sym < 16 {
                (sym as u32, 8)
            } else {
                (32 + (sym - 16) as u32, 9)
            }
        };
        let mut expected = Vec::new();
        let mut w = LzxWriter::new();
        w.write(0, 1); // no Intel E8 translation
        // Verbatim block: "abc" + match(len 6, offset 3) + "XYZ"
        let block1_len = 12u32;
        w.write(1, 3);
        w.write(block1_len >> 8, 16);
        w.write(block1_len & 0xff, 8);
        lzx_write_main_lengths(&mut w, &main_lengths[..256]);
        lzx_write_main_lengths(&mut w, &main_lengths[256..]);
        // Length tree: 249 zero lengths via symbol-18 runs.
        let mut pretree = [0u8; 20];
        pretree[0] = 1;
        pretree[18] = 1;
        for l in pretree {
            w.write(l as u32, 4);
        }
        let mut remaining = 249;
        while remaining > 0 {
            let take = remaining.min(51);
            w.write(1, 1); // symbol 18 (code 1)
            w.write((take - 20) as u32, 5);
            remaining -= take;
        }
        for &b in b"abc" {
            let (c, n) = code(b as usize);
            w.write(c, n);
            expected.push(b);
        }
        // Match length 6, offset 3: position 5 -> slot 4, extra 1.
        let sym = 256 + 4 * 8 + (6 - 2);
        let (c, n) = code(sym);
        w.write(c, n);
        w.write(1, 1); // extra bit
        expected.extend_from_slice(b"abcabc");
        for &b in b"XYZ" {
            let (c, n) = code(b as usize);
            w.write(c, n);
            expected.push(b);
        }
        // Uncompressed block.
        let raw = b"raw lzx bytes!";
        w.write(3, 3);
        w.write((raw.len() as u32) >> 8, 16);
        w.write((raw.len() as u32) & 0xff, 8);
        w.align16();
        let mut r = Vec::new();
        for _ in 0..3 {
            r.extend_from_slice(&1u32.to_le_bytes());
        }
        w.raw(&r);
        w.raw(raw);
        expected.extend_from_slice(raw);
        (w.finish(), expected)
    }

    #[test]
    fn cab_lzx_verbatim_and_uncompressed() {
        let (stream, expected) = lzx_stream();
        let cab = build_cab(
            &[(3 | (15 << 8), vec![cab_block(&stream, expected.len() as u16)])],
            &[("lzx.txt", expected.len() as u32, 0, 0)],
        );
        let path = temp_file("lzx.cab", &cab);
        assert_eq!(copy_bytes(&path, Kind::Cab, 0).unwrap(), expected);
        assert_eq!(test_all(&path, Kind::Cab).unwrap(), 1);
    }

    #[test]
    fn cab_folder_streams_many_blocks() {
        // Stored: hundreds of blocks, entries sliced across
        // block boundaries.
        let block_len = 8192usize;
        let mut expected = Vec::new();
        let mut blocks = Vec::new();
        for i in 0..400usize {
            let chunk: Vec<u8> = (0..block_len)
                .map(|j| ((i * block_len + j) * 31 + 7) as u8)
                .collect();
            expected.extend_from_slice(&chunk);
            blocks.push(cab_block(&chunk, block_len as u16));
        }
        let cab = build_cab(
            &[(0, blocks)],
            &[
                ("all.bin", expected.len() as u32, 0, 0),
                ("slice.bin", 100_000, 0, 12_345),
            ],
        );
        let path = temp_file("stored-many.cab", &cab);
        assert_eq!(copy_bytes(&path, Kind::Cab, 0).unwrap(), expected);
        assert_eq!(
            copy_bytes(&path, Kind::Cab, 1).unwrap(),
            expected[12_345..112_345]
        );
        assert_eq!(test_all(&path, Kind::Cab).unwrap(), 2);
        // A checksum failure in the last block still fails
        // the copy: streaming validates every block it
        // passes, not only the ones before the slice.
        let mut damaged = cab.clone();
        *damaged.last_mut().unwrap() ^= 0xff;
        let path = temp_file("stored-many-damaged.cab", &damaged);
        let err = copy_bytes(&path, Kind::Cab, 1).unwrap_err().to_string();
        assert!(err.contains("checksum"), "{err}");

        // MSZIP: the dictionary carries across every block
        // boundary in a long folder.
        let chunk: Vec<u8> = (0..4000).map(|i| b"pattern-"[i % 8]).collect();
        let mut blocks = vec![mszip_block(&chunk, &[])];
        for _ in 1..48 {
            blocks.push(mszip_block(&chunk, &chunk));
        }
        let expected: Vec<u8> = chunk.iter().copied().cycle().take(48 * 4000).collect();
        let cab = build_cab(
            &[(1, blocks)],
            &[("big.bin", expected.len() as u32, 0, 0), ("tail.bin", 5000, 0, 187_000)],
        );
        let path = temp_file("mszip-many.cab", &cab);
        assert_eq!(copy_bytes(&path, Kind::Cab, 0).unwrap(), expected);
        assert_eq!(copy_bytes(&path, Kind::Cab, 1).unwrap(), expected[187_000..192_000]);
        assert_eq!(test_all(&path, Kind::Cab).unwrap(), 2);

        // LZX: the compressed stream split into one-byte
        // blocks decodes exactly like one block, and a
        // trailing block past the stream is judged in
        // strict mode without being held whole.
        let (stream, expected) = lzx_stream();
        let blocks: Vec<Vec<u8>> = stream
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let uncomp = if i + 1 == stream.len() {
                    expected.len() as u16
                } else {
                    0
                };
                cab_block(&[*b], uncomp)
            })
            .collect();
        let cab = build_cab(
            &[(3 | (15 << 8), blocks)],
            &[("lzx.txt", expected.len() as u32, 0, 0)],
        );
        let path = temp_file("lzx-many.cab", &cab);
        assert_eq!(copy_bytes(&path, Kind::Cab, 0).unwrap(), expected);
        assert_eq!(test_all(&path, Kind::Cab).unwrap(), 1);

        for (extra, clean) in [([0u8, 0], true), ([0xff, 0], false)] {
            let cab = build_cab(
                &[(
                    3 | (15 << 8),
                    vec![
                        cab_block(&stream, expected.len() as u16),
                        cab_block(&extra, 0),
                    ],
                )],
                &[("lzx.txt", expected.len() as u32, 0, 0)],
            );
            let path = temp_file("lzx-trailing.cab", &cab);
            assert_eq!(copy_bytes(&path, Kind::Cab, 0).unwrap(), expected);
            assert_eq!(
                compressed_content_clean(&path, Kind::Cab, None),
                clean,
                "extra {extra:?}"
            );
        }
    }

    #[test]
    fn cab_lzx_aligned_repeat_e8_and_window21() {
        // Aligned-offset block (type 2) with an extended length,
        // all three repeat-offset slots, Intel E8 translation
        // (in-range rewritten, out-of-range left alone), split
        // across two CFDATA blocks, plus a second file sliced
        // from the same folder.
        let mut main_lengths = vec![9u8; 496];
        for l in main_lengths[..16].iter_mut() {
            *l = 8;
        }
        let code = |sym: usize| -> (u32, u32) {
            if sym < 16 {
                (sym as u32, 8)
            } else {
                (32 + (sym - 16) as u32, 9)
            }
        };
        let mut expected: Vec<u8> = Vec::new();
        let mut copy_match = |expected: &mut Vec<u8>, offset: usize, len: usize| {
            for _ in 0..len {
                let byte = expected[expected.len() - offset];
                expected.push(byte);
            }
        };
        let mut w = LzxWriter::new();
        w.write(1, 1); // Intel E8 translation, file size 1000
        w.write(0, 16);
        w.write(1000, 16);
        // 32 literals + match 22 + repeat 4 + match 3 +
        // repeat-1 5 + repeat-2 2 + two E8 sequences of 5.
        w.write(2, 3); // aligned-offset block
        w.write(0, 16);
        w.write(78, 8);
        for _ in 0..8 {
            w.write(3, 3); // aligned tree: eight 3-bit codes
        }
        lzx_write_main_lengths(&mut w, &main_lengths[..256]);
        lzx_write_main_lengths(&mut w, &main_lengths[256..]);
        lzx_write_main_lengths(&mut w, &vec![8u8; 249]); // length tree
        let literals = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
        for &b in literals {
            let (c, n) = code(b as usize);
            w.write(c, n);
            expected.push(b);
        }
        // Match length 22 (header 7 + length symbol 13),
        // offset 20: slot 8 (base 16), aligned value 6.
        let (c, n) = code(256 + 8 * 8 + 7);
        w.write(c, n);
        w.write(13, 8);
        w.write(6, 3);
        copy_match(&mut expected, 20, 22);
        // Repeat slot 0: offset 20 again, length 4.
        let (c, n) = code(256 + 2);
        w.write(c, n);
        copy_match(&mut expected, 20, 4);
        // Slot 4, offset 3, length 3; repeats become [3, 20, 1].
        let (c, n) = code(256 + 4 * 8 + 1);
        w.write(c, n);
        w.write(1, 1);
        copy_match(&mut expected, 3, 3);
        // Repeat slot 1: offset 20, length 5; repeats [20, 3, 1].
        let (c, n) = code(256 + 8 + 3);
        w.write(c, n);
        copy_match(&mut expected, 20, 5);
        // Repeat slot 2: offset 1, length 2.
        let (c, n) = code(256 + 2 * 8);
        w.write(c, n);
        copy_match(&mut expected, 1, 2);
        assert_eq!(expected.len(), 68);
        // E8 with absolute target 500 at position 68 becomes
        // relative 432; E8 with target 5000 (>= file size)
        // passes through unchanged.
        for (abs, stored) in [(500i32, 432i32), (5000, 5000)] {
            let (c, n) = code(0xe8);
            w.write(c, n);
            for byte in abs.to_le_bytes() {
                let (c, n) = code(byte as usize);
                w.write(c, n);
            }
            expected.push(0xe8);
            expected.extend_from_slice(&stored.to_le_bytes());
        }
        assert_eq!(expected.len(), 78);
        let stream = w.finish();
        let mid = stream.len() / 2;
        let cab = build_cab(
            &[(
                3 | (15 << 8),
                vec![
                    cab_block(&stream[..mid], 39),
                    cab_block(&stream[mid..], 39),
                ],
            )],
            &[("lzx2.txt", 78, 0, 0), ("tail.txt", 10, 0, 68)],
        );
        let path = temp_file("lzx-aligned.cab", &cab);
        assert_eq!(copy_bytes(&path, Kind::Cab, 0).unwrap(), expected);
        assert_eq!(copy_bytes(&path, Kind::Cab, 1).unwrap(), expected[68..]);
        assert_eq!(test_all(&path, Kind::Cab).unwrap(), 2);

        // Largest window (21 bits, 50 slots, 656 main symbols:
        // 16 codes of 8 bits, the rest 10 bits).
        let mut main_lengths = vec![10u8; 656];
        for l in main_lengths[..16].iter_mut() {
            *l = 8;
        }
        let code21 = |sym: usize| -> (u32, u32) {
            if sym < 16 {
                (sym as u32, 8)
            } else {
                (64 + (sym - 16) as u32, 10)
            }
        };
        let mut w = LzxWriter::new();
        w.write(0, 1);
        w.write(1, 3);
        w.write(0, 16);
        w.write(12, 8);
        lzx_write_main_lengths(&mut w, &main_lengths[..256]);
        lzx_write_main_lengths(&mut w, &main_lengths[256..]);
        lzx_write_main_lengths(&mut w, &vec![8u8; 249]);
        for &b in b"abc" {
            let (c, n) = code21(b as usize);
            w.write(c, n);
        }
        let (c, n) = code21(256 + 4 * 8 + 4);
        w.write(c, n);
        w.write(1, 1); // offset 3, length 6
        for &b in b"XYZ" {
            let (c, n) = code21(b as usize);
            w.write(c, n);
        }
        let stream = w.finish();
        let cab = build_cab(
            &[(3 | (21 << 8), vec![cab_block(&stream, 12)])],
            &[("lzx21.txt", 12, 0, 0)],
        );
        let path = temp_file("lzx21.cab", &cab);
        assert_eq!(copy_bytes(&path, Kind::Cab, 0).unwrap(), b"abcabcabcXYZ");

        // Invalid window size and invalid block type are clear
        // errors, never panics or wrong bytes.
        let cab = build_cab(
            &[(3 | (22 << 8), vec![cab_block(&stream, 12)])],
            &[("bad.txt", 12, 0, 0)],
        );
        let path = temp_file("lzx-badwin.cab", &cab);
        let err = copy_bytes(&path, Kind::Cab, 0).unwrap_err().to_string();
        assert!(err.contains("window"), "{err}");
        let mut w = LzxWriter::new();
        w.write(0, 1);
        w.write(7, 3);
        w.write(0, 16);
        w.write(1, 8);
        let stream = w.finish();
        let cab = build_cab(
            &[(3 | (15 << 8), vec![cab_block(&stream, 1)])],
            &[("bad.txt", 1, 0, 0)],
        );
        let path = temp_file("lzx-badblock.cab", &cab);
        let err = copy_bytes(&path, Kind::Cab, 0).unwrap_err().to_string();
        assert!(err.contains("block type"), "{err}");
    }

    /// Plaintext shared by the -lh1-/-lh2-/-lh3- and Quantum
    /// fixtures below (compressed bytes generated from the
    /// format descriptions, then verified byte-exact).
    fn legacy_plain() -> Vec<u8> {
        let mut plain = Vec::new();
        for _ in 0..30 {
            plain.extend_from_slice(b"RustRAR legacy lh1 lh2 lh3 quantum cabinet test. ");
        }
        plain.extend(0u8..=255);
        for _ in 0..10 {
            plain.extend_from_slice(b"RustRAR legacy lh1 lh2 lh3 quantum cabinet test. ");
        }
        plain.extend_from_slice(b"tail!");
        plain
    }

    #[test]
    fn cab_quantum_two_frames_and_continued_error() {
        // Two Quantum frames (18-bit window, level 2): the
        // second frame only decodes if the adaptive models
        // and dictionary persist across the block boundary
        // while the arithmetic coder restarts.
        const Q_FRAME1: &[u8] = &[208,206,238,117,3,167,18,223,97,152,10,28,208,154,150,6,66,96,82,196,201,230,127,192,46,139,205,245,238,237,85,112,39,46,167,132,10,5,14,29,194,1,252,3,7,128,32,137,46,12,49,201,189,48,253,152,73,91,13,10,150,5,164,181,140,29,36,236,83,69,252,128,113,20,199,173,96,100,31,22,183,100,226,87,209,199,46,159,24,50,86,99,67,251,244,49,86,151,111,10,122,119,9,87,255,245,204,213,202,152,1,0,91,231,253,192,65,219,168,64,45,132,189,151,249,71,143,23,238,10,130,106,43,41,159,254,25,48,233,184,152,185,225,231,165,226,162,176,180,237,137,171,30,196,32,247,41,156,55,254,223,27,13,46,32,9,174,135,23,209,69,247,101,15,156,139,87,71,75,51,244,24,167,8,100,108,78,101,64,14,213,65,181,55,129,83,215,235,238,71,36,14,234,125,188,65,0,220,152,143,7,250,121,248,131,201,230,195,220,237,173,95,130,142,69,200,254,109,61,226,84,177,196,98,142,19,3,25,114,114,122,220,243,82,98,179,46,72,165,114,59,60,214,72,159,174,201,55,147,112,5,180,173,52,126,107,73,24,153,2,30,45,110,230,11,117,203,133,32,10,238,155,143,52,31,2,245,66,165,85,244,191,120,133,174,49,24,95,240,173,244,42,254,105,188,247,226,157,110,64,60,68,145,229,124,233,173,234,239,142,89,27,113,237,189,164,148,76,112,14,27,114,141,92,170,197,197,76,241,149,80,223,129,87,239,183,196,69,219,212,110,207,65,119,248,53,115,186,218,116,18,204,127,135,158,50,244,0,198,176,214,121,249,199,47,39,50,110,158,236,81,210,18,153,218,75,137,136,13,64,90,0,0];
        const Q_FRAME2: &[u8] = &[131,217,27,214,27,77,155,80,138,169,109,147,47,19,209,231,165,72,98,247,121,94,216,71,62,164,172,144,96,162,188,190,120,153,127,214,2,171,141,184,253,109,193,170,54,78,153,138,101,47,1,175,27,140,102,29,213,77,128,171,65,109,152,130,88,237,94,186,206,250,51,95,252,234,78,82,163,197,22,0,19,36,233,22,208,28,5,28,99,109,113,15,90,147,154,232,255,232,230,167,143,222,12,218,185,51,127,132,218,197,22,229,104,8,132,92,9,73,51,38,19,131,96,125,143,240,54,3,225,235,248,69,231,115,179,36,251,16,70,8,24,205,103,129,164,149,13,36,64,139,53,240,72,45,56,43,13,18,211,167,47,94,45,41,230,159,202,213,125,5,3,184,20,140,12,53,240,37,230,68,236,126,180,209,148,205,72,217,198,56,80,152,174,0,10,241,109,206,164,96,187,117,219,163,165,42,170,121,166,119,84,139,97,24,116,232,66,63,75,196,97,43,183,141,139,26,42,168,82,254,18,234,237,16,4,104,63,253,69,175,230,23,99,135,95,68,200,226,235,43,150,154,68,235,109,38,69,214,198,226,115,225,228,32,34,0,3,171,102,59,184,26,55,200,70,192,100,35,1,143,209,140,228,37,66,169,210,21,146,203,157,93,24,205,42,231,121,182,19,36,255,29,101,142,25,170,34,117,76,142,171,131,216,245,255,62,255,79,159,155,191,220,238,249,61,224,0,0];
        let first = legacy_plain();
        let mut second = Vec::new();
        for _ in 0..20 {
            second.extend_from_slice(b"second quantum frame, models persist across blocks. ");
        }
        second.extend((0u8..=255).rev());
        let compression = 2 | (2 << 4) | (18 << 8);
        let cab = build_cab(
            &[(
                compression,
                vec![
                    cab_block(Q_FRAME1, first.len() as u16),
                    cab_block(Q_FRAME2, second.len() as u16),
                ],
            )],
            &[
                ("q1.txt", first.len() as u32, 0, 0),
                ("q2.txt", second.len() as u32, 0, first.len() as u32),
                ("cont.bin", 4, 0xFFFD, 0),
            ],
        );
        let path = temp_file("quantum.cab", &cab);
        assert_eq!(copy_bytes(&path, Kind::Cab, 0).unwrap(), first);
        assert_eq!(copy_bytes(&path, Kind::Cab, 1).unwrap(), second);
        let err = copy_bytes(&path, Kind::Cab, 2).unwrap_err().to_string();
        assert!(err.contains("continued"), "{err}");
        // Invalid window exponent is a clear error.
        let cab = build_cab(
            &[(2 | (9 << 8), vec![cab_block(b"xxxx", 4)])],
            &[("q.bin", 4, 0, 0)],
        );
        let path = temp_file("quantum-bad-window.cab", &cab);
        let err = copy_bytes(&path, Kind::Cab, 0).unwrap_err().to_string();
        assert!(err.contains("Quantum window"), "{err}");
    }

    // -- Deflate64 --

    struct LsbWriter {
        bytes: Vec<u8>,
        buf: u32,
        bits: u32,
    }

    impl LsbWriter {
        fn new() -> Self {
            Self { bytes: Vec::new(), buf: 0, bits: 0 }
        }
        /// Extra/header bits, LSB-first.
        fn write(&mut self, value: u32, n: u32) {
            self.buf |= (value & ((1u32 << n) - 1)) << self.bits;
            self.bits += n;
            while self.bits >= 8 {
                self.bytes.push((self.buf & 0xff) as u8);
                self.buf >>= 8;
                self.bits -= 8;
            }
        }
        /// Huffman code, most-significant bit first.
        fn code(&mut self, code: u32, n: u32) {
            let reversed = code.reverse_bits() >> (32 - n);
            self.write(reversed, n);
        }
        fn align(&mut self) {
            if self.bits > 0 {
                self.bytes.push((self.buf & 0xff) as u8);
                self.buf = 0;
                self.bits = 0;
            }
        }
        fn finish(mut self) -> Vec<u8> {
            self.align();
            self.bytes
        }
    }

    fn fixed_lit(w: &mut LsbWriter, sym: u32) {
        match sym {
            0..=143 => w.code(0x30 + sym, 8),
            144..=255 => w.code(0x190 + (sym - 144), 9),
            256..=279 => w.code(sym - 256, 7),
            _ => w.code(0xC0 + (sym - 280), 8),
        }
    }

    fn deflate64_read(data: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        Deflate64Decoder::new(data).read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn deflate64_fixed_long_match() {
        // "abc" + match(len 300 via code 285, dist 3) + end.
        let mut w = LsbWriter::new();
        w.write(1, 1); // final
        w.write(1, 2); // fixed
        for b in b"abc" {
            fixed_lit(&mut w, *b as u32);
        }
        fixed_lit(&mut w, 285);
        w.write(300 - 3, 16);
        w.code(2, 5); // distance symbol 2 = distance 3
        fixed_lit(&mut w, 256);
        let expected: Vec<u8> = b"abc".iter().copied().cycle().take(303).collect();
        assert_eq!(deflate64_read(&w.finish()).unwrap(), expected);

        // Length 258 via code 284 with all 5 extra bits set,
        // maximum length 65538 via code 285.
        let mut w = LsbWriter::new();
        w.write(1, 1);
        w.write(1, 2);
        fixed_lit(&mut w, b'z' as u32);
        fixed_lit(&mut w, 284);
        w.write(31, 5);
        w.code(0, 5); // distance 1
        fixed_lit(&mut w, 285);
        w.write(65535, 16);
        w.code(0, 5);
        fixed_lit(&mut w, 256);
        let out = deflate64_read(&w.finish()).unwrap();
        assert_eq!(out.len(), 1 + 258 + 65538);
        assert!(out.iter().all(|&b| b == b'z'));
    }

    #[test]
    fn deflate64_stored_and_max_distance() {
        // 65536 stored bytes, then a match at distance 65536
        // (symbol 31, 14 extra bits).
        let data: Vec<u8> = (0..65536u32).map(|i| (i * 31 + i / 251) as u8).collect();
        let mut w = LsbWriter::new();
        for chunk in [&data[..65535], &data[65535..]] {
            w.write(0, 1);
            w.write(0, 2);
            w.align();
            w.bytes.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            w.bytes.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
            w.bytes.extend_from_slice(chunk);
        }
        w.write(1, 1);
        w.write(1, 2);
        fixed_lit(&mut w, 264); // length 10 (base 10, no extra)
        w.code(31, 5);
        w.write(65536 - 49153, 14);
        fixed_lit(&mut w, 256);
        let out = deflate64_read(&w.finish()).unwrap();
        assert_eq!(out.len(), 65546);
        assert_eq!(&out[..65536], &data[..]);
        assert_eq!(&out[65536..], &data[..10]);
    }

    #[test]
    fn deflate64_dynamic_header() {
        // Lit tree: 285 len 1 (code 0), 'x' len 2 (code 10),
        // 256 len 2 (code 11). Dist tree: symbol 0 len 1.
        let mut w = LsbWriter::new();
        w.write(1, 1);
        w.write(2, 2); // dynamic
        w.write(286 - 257, 5); // HLIT
        w.write(0, 5); // HDIST = 1
        w.write(18 - 4, 4); // HCLEN = 18
        // Code-length lengths in ORDER; symbols 0,1,2,18 get
        // length 2 (codes 00,01,10,11 by symbol order).
        const ORDER: [usize; 19] = [
            16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
        ];
        for &idx in &ORDER[..18] {
            w.write(if matches!(idx, 0 | 1 | 2 | 18) { 2 } else { 0 }, 3);
        }
        // Lengths: 120 zeros, 'x'=2, 135 zeros, 256=2,
        // 28 zeros, 285=1, dist0=1.
        w.code(3, 2); // symbol 18
        w.write(120 - 11, 7);
        w.code(2, 2); // symbol 2
        w.code(3, 2);
        w.write(135 - 11, 7);
        w.code(2, 2);
        w.code(3, 2);
        w.write(28 - 11, 7);
        w.code(1, 2); // symbol 1
        w.code(1, 2);
        // Data: 'x', match(len 100 via 285, dist 1), end.
        w.code(2, 2);
        w.code(0, 1); // 285
        w.write(100 - 3, 16);
        w.write(0, 1); // single distance code, zero bit
        w.code(3, 2); // 256
        assert_eq!(deflate64_read(&w.finish()).unwrap(), vec![b'x'; 101]);
    }

    #[test]
    fn deflate64_corrupt_and_truncated() {
        assert!(deflate64_read(&[]).is_err());
        // Reserved block type.
        let mut w = LsbWriter::new();
        w.write(1, 1);
        w.write(3, 2);
        assert!(deflate64_read(&w.finish()).is_err());
        // Distance too far back.
        let mut w = LsbWriter::new();
        w.write(1, 1);
        w.write(1, 2);
        fixed_lit(&mut w, b'a' as u32);
        fixed_lit(&mut w, 257);
        w.code(5, 5); // distance 7, only 1 byte produced
        fixed_lit(&mut w, 256);
        assert!(deflate64_read(&w.finish()).is_err());
        // Stored NLEN mismatch.
        let mut w = LsbWriter::new();
        w.write(1, 1);
        w.write(0, 2);
        w.align();
        w.bytes.extend_from_slice(&4u16.to_le_bytes());
        w.bytes.extend_from_slice(&0u16.to_le_bytes());
        w.bytes.extend_from_slice(b"junk");
        assert!(deflate64_read(&w.finish()).is_err());
        // Every truncation of a valid stream: error or the
        // exact bytes, never a panic or wrong output.
        let mut w = LsbWriter::new();
        w.write(1, 1);
        w.write(1, 2);
        for b in b"hello hello" {
            fixed_lit(&mut w, *b as u32);
        }
        fixed_lit(&mut w, 256);
        let full = w.finish();
        for cut in 0..full.len() {
            if let Ok(out) = deflate64_read(&full[..cut]) {
                assert_eq!(out, b"hello hello", "cut {cut}");
            }
        }
        // Byte flips: error or exact bytes, never panic.
        for i in 0..full.len() {
            let mut bad = full.clone();
            bad[i] ^= 0x40;
            let _ = deflate64_read(&bad);
        }
        // Small reads through the streaming interface.
        let mut dec = Deflate64Decoder::new(&full[..]);
        let mut out = Vec::new();
        let mut buf = [0u8; 3];
        loop {
            let n = dec.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, b"hello hello");
    }

    // -- ARJ fixture builder --

    fn arj_header(
        name: &str,
        method: u8,
        file_type: u8,
        flags: u8,
        comp: u32,
        orig: u32,
        crc: u32,
    ) -> Vec<u8> {
        arj_header_full(name, method, file_type, flags, comp, orig, crc, 0, 0, &[])
    }

    #[allow(clippy::too_many_arguments)]
    fn arj_header_full(
        name: &str,
        method: u8,
        file_type: u8,
        flags: u8,
        comp: u32,
        orig: u32,
        crc: u32,
        host_os: u8,
        access_mode: u16,
        extended: &[u8],
    ) -> Vec<u8> {
        let mut basic = vec![0u8; 30];
        basic[0] = 30;
        basic[1] = 11;
        basic[2] = 1;
        basic[3] = host_os;
        basic[4] = flags;
        basic[5] = method;
        basic[6] = file_type;
        let datetime = (0x5821u32 << 16) | 0x4a21;
        basic[8..12].copy_from_slice(&datetime.to_le_bytes());
        basic[12..16].copy_from_slice(&comp.to_le_bytes());
        basic[16..20].copy_from_slice(&orig.to_le_bytes());
        basic[20..24].copy_from_slice(&crc.to_le_bytes());
        basic[26..28].copy_from_slice(&access_mode.to_le_bytes());
        basic.extend_from_slice(name.as_bytes());
        basic.push(0);
        basic.push(0); // comment
        let mut out = vec![0x60, 0xea];
        out.extend_from_slice(&(basic.len() as u16).to_le_bytes());
        out.extend_from_slice(&basic);
        out.extend_from_slice(&crc32(&basic).to_le_bytes());
        if !extended.is_empty() {
            out.extend_from_slice(&(extended.len() as u16).to_le_bytes());
            out.extend_from_slice(extended);
            out.extend_from_slice(&crc32(extended).to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes()); // end of extended headers
        out
    }

    #[test]
    fn arj_stored_dir_and_unsupported_method() {
        let data = b"arj stored payload";
        let mut arj = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
        arj.extend_from_slice(&arj_header("sub/", 0, 3, 0, 0, 0, 0));
        arj.extend_from_slice(&arj_header(
            "sub/file.txt",
            0,
            0,
            0,
            data.len() as u32,
            data.len() as u32,
            crc32(data),
        ));
        arj.extend_from_slice(data);
        arj.extend_from_slice(&arj_header("packed.bin", 9, 0, 0, 4, 100, 0));
        arj.extend_from_slice(b"junk");
        arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
        let path = temp_file("test.arj", &arj);
        let entries = list(&path, Kind::Arj).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries[0].is_dir);
        assert_eq!(copy_bytes(&path, Kind::Arj, 1).unwrap(), data);
        let err = copy_bytes(&path, Kind::Arj, 2).unwrap_err().to_string();
        assert!(err.contains("method 9"), "{err}");
        // SFX prefix is skipped by content search.
        let mut sfx = b"MZ fake dos stub bytes....".to_vec();
        sfx.extend_from_slice(&arj);
        let sfx_path = temp_file("sfx.arj", &sfx);
        assert_eq!(list(&sfx_path, Kind::Arj).unwrap().len(), 3);
        // A prefix packed with forged ARJ candidates spends
        // the validation budget and fails closed instead of
        // CRC-ing every candidate in the scan window.
        let mut flood = Vec::new();
        while flood.len() < 24 * 1024 {
            flood.extend_from_slice(&[0x60, 0xea, 0x28, 0x0a]);
        }
        flood.extend_from_slice(&arj);
        let flood_path = temp_file("flood.arj", &flood);
        assert_eq!(arj_offset(&flood_path), None);
        assert!(list(&flood_path, Kind::Arj).is_err());
    }

    /// ARJ methods 1-4 block: 510 c-symbols of 9 bits, 17
    /// p-symbols of 5 bits (canonical codes = symbol values).
    fn arj_encode(symbols: &[(Option<u8>, usize, usize)]) -> Vec<u8> {
        let mut w = MsbWriter::new();
        arj_encode_block(&mut w, symbols);
        w.finish()
    }

    fn arj_encode_block(w: &mut MsbWriter, symbols: &[(Option<u8>, usize, usize)]) {
        w.write(symbols.len() as u32, 16);
        // pt tree (NT=19, TBIT=5, special 3): lengths[0]=1, [11]=1
        w.write(12, 5);
        for len in [1, 0, 0, 0, 0, 0, 0, 0, 0, 1] {
            w.write(len, 3);
        }
        // c tree lengths: 510 entries of 9, coded as pt symbol 11
        w.write(510, 9);
        for _ in 0..510 {
            w.write(1, 1);
        }
        // p tree (NP=17, PBIT=5): all lengths 5
        w.write(17, 5);
        for _ in 0..17 {
            w.write(5, 3);
        }
        for &(literal, match_len, match_offset) in symbols {
            if let Some(b) = literal {
                w.write(b as u32, 9);
            } else {
                w.write((256 + match_len - 3) as u32, 9);
                let p = match_offset - 1;
                if p == 0 {
                    w.write(0, 5);
                } else {
                    let j = 32 - (p as u32).leading_zeros();
                    w.write(j, 5);
                    w.write((p - (1usize << (j - 1))) as u32, j - 1);
                }
            }
        }
    }

    #[test]
    fn arj_methods_1_to_3() {
        // "hello " + match(11, 6) + "world", plus a leading
        // space-fill match and a maximum-length 256 match.
        let mut symbols: Vec<(Option<u8>, usize, usize)> =
            b"hello ".iter().map(|&b| (Some(b), 0, 0)).collect();
        symbols.push((None, 11, 6));
        symbols.extend(b" world".iter().map(|&b| (Some(b), 0, 0)));
        let expected = b"hello hello hello world";
        let comp = arj_encode(&symbols);
        for method in 1..=3u8 {
            let mut arj = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
            arj.extend_from_slice(&arj_header(
                "packed.txt",
                method,
                0,
                0,
                comp.len() as u32,
                expected.len() as u32,
                crc32(expected),
            ));
            arj.extend_from_slice(&comp);
            let spaces = [b' '; 10];
            let comp2 = arj_encode(&[(None, 10, 1), (Some(b'x'), 0, 0), (None, 256, 1)]);
            let mut expected2 = spaces.to_vec();
            expected2.extend_from_slice(&[b'x'; 257]);
            arj.extend_from_slice(&arj_header(
                "spaces.txt",
                method,
                0,
                0,
                comp2.len() as u32,
                expected2.len() as u32,
                crc32(&expected2),
            ));
            arj.extend_from_slice(&comp2);
            arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
            let path = temp_file(&format!("methods{method}.arj"), &arj);
            assert_eq!(copy_bytes(&path, Kind::Arj, 0).unwrap(), expected, "method {method}");
            assert_eq!(copy_bytes(&path, Kind::Arj, 1).unwrap(), expected2, "method {method}");
            assert_eq!(test_all(&path, Kind::Arj).unwrap(), 2);
        }
        // Garbled without a password and a volume piece whose
        // next volume is missing stay clear errors.
        for (flags, needle) in [(1u8, "password required"), (4, "split across ARJ volumes")] {
            let mut arj = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
            arj.extend_from_slice(&arj_header(
                "packed.txt",
                1,
                0,
                flags,
                comp.len() as u32,
                expected.len() as u32,
                crc32(expected),
            ));
            arj.extend_from_slice(&comp);
            arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
            let path = temp_file(&format!("flags{flags}.arj"), &arj);
            let err = copy_bytes(&path, Kind::Arj, 0).unwrap_err().to_string();
            assert!(err.contains(needle), "{err}");
        }
        // Truncated/corrupt payloads: error, never panic, and
        // never wrong bytes (CRC guards the zero-padding).
        for cut in 0..comp.len() {
            let mut arj = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
            arj.extend_from_slice(&arj_header(
                "packed.txt",
                1,
                0,
                0,
                cut as u32,
                expected.len() as u32,
                crc32(expected),
            ));
            arj.extend_from_slice(&comp[..cut]);
            arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
            let path = temp_file("trunc.arj", &arj);
            if let Ok(bytes) = copy_bytes(&path, Kind::Arj, 0) {
                assert_eq!(bytes, expected, "cut {cut}");
            }
        }
        let mut bad = comp.clone();
        bad[3] ^= 0xFF;
        let mut arj = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
        arj.extend_from_slice(&arj_header(
            "packed.txt",
            1,
            0,
            0,
            bad.len() as u32,
            expected.len() as u32,
            crc32(expected),
        ));
        arj.extend_from_slice(&bad);
        arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
        let path = temp_file("corrupt.arj", &arj);
        assert!(copy_bytes(&path, Kind::Arj, 0).is_err());
    }

    #[test]
    fn arj_methods_2_to_3_multiblock_large_offset_ext_header() {
        // Methods 2-3 share the method-1 bitstream grammar; what
        // still needs evidence per method is a stream spanning
        // two Huffman blocks (dictionary persists across the
        // block boundary, bitstream is not byte-aligned there)
        // and a match at the full 64 KiB window edge. Method 4
        // is a different bit-level coding, tested separately.
        for method in 2..=3u8 {
            let mut w = MsbWriter::new();
            let block1: Vec<(Option<u8>, usize, usize)> =
                b"pattern!".iter().map(|&b| (Some(b), 0, 0)).collect();
            arj_encode_block(&mut w, &block1);
            arj_encode_block(&mut w, &[(None, 16, 8), (Some(b'z'), 0, 0)]);
            let comp = w.finish();
            let expected = b"pattern!pattern!pattern!z";
            let large = arj_encode(&[
                (None, 256, 65536),
                (None, 256, 65536),
                (Some(b'y'), 0, 0),
                (None, 10, 1),
            ]);
            let mut expected_large = vec![b' '; 512];
            expected_large.extend_from_slice(&[b'y'; 11]);
            let mut arj = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
            // Comment and volume-label headers are not entries.
            arj.extend_from_slice(&arj_header("comment", 0, 2, 0, 0, 0, 0));
            arj.extend_from_slice(&arj_header("label", 0, 4, 0, 0, 0, 0));
            arj.extend_from_slice(&arj_header(
                "multi.txt",
                method,
                0,
                0,
                comp.len() as u32,
                expected.len() as u32,
                crc32(expected),
            ));
            arj.extend_from_slice(&comp);
            arj.extend_from_slice(&arj_header(
                "large.txt",
                method,
                0,
                0,
                large.len() as u32,
                expected_large.len() as u32,
                crc32(&expected_large),
            ));
            arj.extend_from_slice(&large);
            // Unix host, executable mode, extended header present.
            let stored = b"unix payload";
            arj.extend_from_slice(&arj_header_full(
                "run.sh",
                0,
                0,
                0,
                stored.len() as u32,
                stored.len() as u32,
                crc32(stored),
                3,
                0o755,
                b"extended-header-bytes",
            ));
            arj.extend_from_slice(stored);
            arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
            let path = temp_file(&format!("multi{method}.arj"), &arj);
            let entries = list(&path, Kind::Arj).unwrap();
            assert_eq!(entries.len(), 3, "method {method}");
            assert_eq!(entries[2].mode, 0o100755, "method {method}");
            assert_eq!(copy_bytes(&path, Kind::Arj, 0).unwrap(), expected);
            assert_eq!(copy_bytes(&path, Kind::Arj, 1).unwrap(), expected_large);
            assert_eq!(copy_bytes(&path, Kind::Arj, 2).unwrap(), stored);
            assert_eq!(test_all(&path, Kind::Arj).unwrap(), 3);
        }
    }

    // -- LZH fixture builders --

    fn lzh_level0(method: &[u8; 5], name: &str, comp: &[u8], orig: u32, crc: u16) -> Vec<u8> {
        let total = 22 + name.len() + 2;
        let mut out = vec![0u8; total];
        out[0] = (total - 2) as u8;
        out[2..7].copy_from_slice(method);
        out[7..11].copy_from_slice(&(comp.len() as u32).to_le_bytes());
        out[11..15].copy_from_slice(&orig.to_le_bytes());
        out[15..17].copy_from_slice(&0x5821u16.to_le_bytes()); // date
        out[17..19].copy_from_slice(&0x4a21u16.to_le_bytes()); // time
        out[20] = 0; // level
        out[21] = name.len() as u8;
        out[22..22 + name.len()].copy_from_slice(name.as_bytes());
        out[22 + name.len()..].copy_from_slice(&crc.to_le_bytes());
        out[1] = out[2..].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        out.extend_from_slice(comp);
        out
    }

    struct MsbWriter {
        bytes: Vec<u8>,
        buf: u32,
        bits: u32,
    }

    impl MsbWriter {
        fn new() -> Self {
            Self { bytes: Vec::new(), buf: 0, bits: 0 }
        }
        fn write(&mut self, value: u32, n: u32) {
            self.buf = (self.buf << n) | (value & ((1 << n) - 1));
            self.bits += n;
            while self.bits >= 8 {
                self.bits -= 8;
                self.bytes.push((self.buf >> self.bits) as u8);
            }
            self.buf &= (1 << self.bits) - 1;
        }
        fn finish(mut self) -> Vec<u8> {
            if self.bits > 0 {
                self.bytes.push((self.buf << (8 - self.bits)) as u8);
            }
            self.bytes
        }
    }

    /// -lh5- block: all c-tree lengths 9, all p-tree lengths 4.
    fn lh5_encode(symbols: &[(Option<u8>, usize, usize)]) -> Vec<u8> {
        // symbols: (literal, match_len, match_offset)
        let mut w = MsbWriter::new();
        w.write(symbols.len() as u32, 16);
        // pt tree (NT=19, TBIT=5, special 3): lengths[0]=1, [11]=1
        w.write(12, 5);
        for len in [1, 0, 0, 0, 0, 0, 0, 0, 0, 1] {
            w.write(len, 3);
        }
        // c tree lengths: 510 entries of 9, coded as pt symbol 11 (code 1)
        w.write(510, 9);
        for _ in 0..510 {
            w.write(1, 1);
        }
        // p tree (NP=14, PBIT=4): all lengths 4
        w.write(14, 4);
        for _ in 0..14 {
            w.write(4, 3);
        }
        for &(literal, match_len, match_offset) in symbols {
            if let Some(b) = literal {
                w.write(b as u32, 9);
            } else {
                w.write((256 + match_len - 3) as u32, 9);
                let p = match_offset - 1;
                if p == 0 {
                    w.write(0, 4);
                } else {
                    let j = 32 - (p as u32).leading_zeros();
                    w.write(j, 4);
                    w.write((p - (1usize << (j - 1))) as u32, j - 1);
                }
            }
        }
        w.finish()
    }

    #[test]
    fn lzh_stored_lh5_and_unsupported() {
        let stored = b"plain lzh data";
        let mut lzh = lzh_level0(
            b"-lh0-",
            "stored.txt",
            stored,
            stored.len() as u32,
            crc16_lha_update(0, stored),
        );
        // "hello " + match(11, 6) + "world" = "hello hello hello world"
        let mut symbols: Vec<(Option<u8>, usize, usize)> =
            b"hello ".iter().map(|&b| (Some(b), 0, 0)).collect();
        symbols.push((None, 11, 6));
        symbols.extend(b" world".iter().map(|&b| (Some(b), 0, 0)));
        let expected = b"hello hello hello world";
        let comp = lh5_encode(&symbols);
        lzh.extend_from_slice(&lzh_level0(
            b"-lh5-",
            "packed.txt",
            &comp,
            expected.len() as u32,
            crc16_lha_update(0, expected),
        ));
        // Leading spaces from the space-filled dictionary.
        let spaces = [b' '; 10];
        let comp = lh5_encode(&[(None, 10, 1)]);
        lzh.extend_from_slice(&lzh_level0(
            b"-lh5-",
            "spaces.txt",
            &comp,
            10,
            crc16_lha_update(0, &spaces),
        ));
        lzh.extend_from_slice(&lzh_level0(b"-pm1-", "old.txt", b"junk", 100, 0));
        lzh.push(0);
        let path = temp_file("test.lzh", &lzh);
        let entries = list(&path, Kind::Lzh).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(copy_bytes(&path, Kind::Lzh, 0).unwrap(), stored);
        assert_eq!(copy_bytes(&path, Kind::Lzh, 1).unwrap(), expected);
        assert_eq!(copy_bytes(&path, Kind::Lzh, 2).unwrap(), spaces);
        let err = copy_bytes(&path, Kind::Lzh, 3).unwrap_err().to_string();
        assert!(err.contains("-pm1-"), "{err}");
    }

    #[test]
    fn lzh_lh1_lh2_lh3_fixtures() {
        // Compressed bytes generated from the format
        // descriptions for legacy_plain(); each entry also
        // carries the member CRC-16, so a wrong tree update,
        // position table or escape handling fails loudly.
        const LH1: &[u8] = &[239,0,255,192,49,121,184,53,159,143,143,207,219,239,5,190,189,250,111,99,0,123,235,80,30,254,207,247,18,235,245,133,87,243,102,230,167,187,235,91,121,74,106,115,176,229,221,77,222,24,79,12,35,140,40,12,34,24,70,48,152,97,56,194,3,8,12,32,48,136,194,67,9,12,36,48,152,193,198,14,48,113,131,140,28,96,227,7,24,126,70,24,204,110,59,31,144,200,228,178,121,76,174,91,47,152,204,230,179,121,204,238,123,63,160,208,232,180,122,77,46,155,79,168,212,234,181,110,107,117,218,253,134,199,101,179,218,109,118,219,125,198,230,143,119,188,182,180,177,224,112,120,92,62,39,23,141,199,228,114,121,92,190,101,255,59,159,208,232,244,186,125,78,175,91,175,216,236,246,187,125,206,238,14,255,131,195,226,241,249,60,190,111,63,163,211,234,245,251,42,212,141,248,82,153,93,219,212,77,166,227,107,3,206,231,150,18,224,196,87,175,87,234,151,21,106,189,146,203,102,179,208,40,52,42,29,178,219,68,162,209,168,246,171,93,194,227,134,195,222,47,54,11,13,106,183,88,172,223,175,245,10,143,10,255,208,172,239,171,124,203,14,234,243,200,195,237,174,60,75,94,202,143,192,162,235,173,187,203,78,170,199,184,189,233,177,59,75,174,139,21,133,194,84,175,151,122,141,66,177,90,188,97,240,215,27,133,174,213,71,163,81,104,150,219,101,166,199,98,189,222,167,51,139,173,210,119,58,154,221,38,115,42,157,74,121,55,155,91,237,213,26,132,254,125,89,172,86,235,82,138,125,134,193,59,157,81,232,212,90,36,246,121,57,156,97,112,224,97,129,134,70,25,24,100,97,145,134,70,20,177,134,43,120,5,219,128];
        const LH2: &[u8] = &[22,57,55,56,225,5,221,228,48,41,43,37,39,61,218,217,44,250,226,7,246,209,15,239,156,215,131,88,203,123,25,142,125,92,68,197,185,59,24,45,195,115,126,207,149,162,220,24,93,112,88,85,224,176,189,192,97,79,1,133,77,174,28,78,47,27,143,200,228,242,185,124,206,111,59,159,208,232,244,186,125,78,175,91,175,216,236,246,187,125,206,239,123,191,224,240,248,188,115,121,124,222,127,71,167,213,235,246,123,125,222,255,135,198,255,231,244,210,208,205,252,126,127,95,191,231,247,253,255,0,1,2,3,4,219,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,220,46,48,50,52,54,56,58,60,62,64,66,68,70,73,143,21,57,70,2,173,125,60,76,54,29,62,66,28,30,115,51,60,125,44,185,44,158,99,83,105,181,200,100,118,219,124,70,39,77,167,215,107,245,90,188,86,47,121,189,225,112,248,98,155,208,44,88,134,175,253,175,12,211,254,177,33,27,127,182,68,19,107,242,204,100,242,90,141,246,142,251,124,208,102,184,26,221,103,15,133,189,222,98,241,90,189,86,191,93,167,196,226,54,251,108,142,67,107,180,204,230,50,121,45,142,195,83,168,223,104,244,87,251,245,246,249,165,210,104,116,25,188,214,3,91,131,193,97,112,152,188,86,175,85,175,215,105,244,216,155,221,235,35,144,188,222,51,57,140,158,75,27,140,206,231,49,120,172,62,26,255,126,190,223,48,56,12,46,19,143,6,37,227,149,176,225,163,109,92,184];
        const LH3: &[u8] = &[1,58,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,241,140,99,24,198,49,140,99,24,198,49,140,99,24,198,49,140,99,24,198,49,140,99,24,198,49,140,99,24,198,49,140,99,24,198,49,140,96,164,234,230,232,164,130,164,64,216,202,206,194,198,242,64,216,208,99,226,3,50,241,1,153,144,56,186,176,183,58,58,182,144,49,176,177,52,183,50,186,16,58,50,185,186,23,16,127,248,12,63,252,6,31,254,3,15,255,1,135,255,128,195,254,218,96,0,2,4,6,8,10,12,14,16,18,20,22,24,26,28,30,32,34,36,38,40,42,44,46,48,50,52,54,56,58,60,62,64,66,68,70,72,74,76,78,80,82,84,86,88,90,92,94,96,98,100,102,104,106,108,110,112,114,116,118,120,122,124,126,128,130,132,134,136,138,140,142,144,146,148,150,152,154,156,158,160,162,164,166,168,170,172,174,176,178,180,182,184,186,188,190,192,194,196,198,200,202,204,206,208,210,212,214,216,218,220,222,224,226,228,230,232,234,236,238,240,242,244,246,248,250,252,255,1,3,5,7,9,11,13,15,17,19,21,23,25,27,29,31,33,35,37,39,41,43,45,47,49,51,53,55,57,59,61,63,65,67,69,71,73,75,77,79,81,83,85,87,89,91,93,95,97,99,101,103,105,107,109,111,113,115,117,119,121,123,125,127,129,131,133,135,137,139,141,143,145,147,149,151,153,155,157,159,161,163,165,167,169,171,173,175,177,179,181,183,185,187,189,191,193,195,196,226,241,184,252,142,79,43,151,204,230,243,185,253,14,143,75,167,212,234,245,186,253,142,207,107,183,220,238,247,187,254,15,15,255,130,9,127,249,70,14,140,45,45,132,32];
        const LH3_P: &[u8] = &[1,58,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,239,123,222,247,189,241,140,99,24,198,49,140,99,24,198,49,140,99,24,198,49,140,99,24,198,49,140,99,24,198,49,140,99,24,198,49,140,99,24,198,49,140,98,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,238,164,234,230,232,164,130,164,64,216,202,206,194,198,242,64,216,208,99,226,0,25,151,136,0,102,100,14,46,172,45,206,142,173,164,12,108,44,77,45,204,174,132,14,140,174,110,133,196,31,254,0,24,127,248,0,97,255,224,1,135,255,128,6,31,254,0,24,127,219,64,96,0,2,4,6,8,10,12,14,16,18,20,22,24,26,28,30,32,34,36,38,40,42,44,46,48,50,52,54,56,58,60,62,64,66,68,70,72,74,76,78,80,82,84,86,88,90,92,94,96,98,100,102,104,106,108,110,112,114,116,118,120,122,124,126,128,130,132,134,136,138,140,142,144,146,148,150,152,154,156,158,160,162,164,166,168,170,172,174,176,178,180,182,184,186,188,190,192,194,196,198,200,202,204,206,208,210,212,214,216,218,220,222,224,226,228,230,232,234,236,238,240,242,244,246,248,250,252,255,1,3,5,7,9,11,13,15,17,19,21,23,25,27,29,31,33,35,37,39,41,43,45,47,49,51,53,55,57,59,61,63,65,67,69,71,73,75,77,79,81,83,85,87,89,91,93,95,97,99,101,103,105,107,109,111,113,115,117,119,121,123,125,127,129,131,133,135,137,139,141,143,145,147,149,151,153,155,157,159,161,163,165,167,169,171,173,175,177,179,181,183,185,187,189,191,193,195,196,226,241,184,252,142,79,43,151,204,230,243,185,253,14,143,75,167,212,234,245,186,253,142,207,107,183,220,238,247,187,254,15,15,255,128,68,191,252,160,24,58,48,180,182,16,128];
        let plain = legacy_plain();
        let crc = crc16_lha_update(0, &plain);
        let mut lzh = Vec::new();
        for (method, name, comp) in [
            (b"-lh1-", "lh1.txt", LH1),
            (b"-lh2-", "lh2.txt", LH2),
            (b"-lh3-", "lh3.txt", LH3),
            (b"-lh3-", "lh3p.txt", LH3_P),
        ] {
            lzh.extend_from_slice(&lzh_level0(
                method,
                name,
                comp,
                plain.len() as u32,
                crc,
            ));
        }
        lzh.push(0);
        let path = temp_file("old-methods.lzh", &lzh);
        for index in 0..4 {
            assert_eq!(copy_bytes(&path, Kind::Lzh, index).unwrap(), plain, "entry {index}");
        }
        assert_eq!(test_all(&path, Kind::Lzh).unwrap(), 4);
    }

    #[test]
    fn lzh_level1_extended_name() {
        let data = b"level one";
        let mut ext = Vec::new();
        for (etype, payload) in [(0x01u8, &b"real.txt"[..]), (0x02, &b"a\xffb"[..])] {
            ext.extend_from_slice(&((payload.len() + 3) as u16).to_le_bytes());
            ext.push(etype);
            ext.extend_from_slice(payload);
        }
        ext.extend_from_slice(&0u16.to_le_bytes());
        let name = "x.txt";
        let basic_total = 22 + name.len() + 2 + 1;
        let mut out = vec![0u8; basic_total];
        out[0] = (basic_total - 2) as u8;
        out[2..7].copy_from_slice(b"-lh0-");
        out[7..11].copy_from_slice(&((data.len() + ext.len()) as u32).to_le_bytes());
        out[11..15].copy_from_slice(&(data.len() as u32).to_le_bytes());
        out[15..19].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        out[20] = 1; // level
        out[21] = name.len() as u8;
        out[22..22 + name.len()].copy_from_slice(name.as_bytes());
        out[22 + name.len()..24 + name.len()]
            .copy_from_slice(&crc16_lha_update(0, data).to_le_bytes());
        out[24 + name.len()] = b'U';
        out[1] = out[2..].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        out.extend_from_slice(&ext);
        out.extend_from_slice(data);
        out.push(0);
        let path = temp_file("level1.lzh", &out);
        let entries = list(&path, Kind::Lzh).unwrap();
        assert_eq!(entries[0].name, "a/b/real.txt");
        assert_eq!(entries[0].mtime, 1_700_000_000);
        assert_eq!(copy_bytes(&path, Kind::Lzh, 0).unwrap(), data);
    }

    // -- UUE --

    fn uuencode(data: &[u8]) -> String {
        let mut out = String::new();
        for chunk in data.chunks(45) {
            out.push((chunk.len() as u8 + 32) as char);
            for triple in chunk.chunks(3) {
                let mut vals = [0u8; 3];
                vals[..triple.len()].copy_from_slice(triple);
                let enc = [
                    vals[0] >> 2,
                    ((vals[0] & 3) << 4) | (vals[1] >> 4),
                    ((vals[1] & 15) << 2) | (vals[2] >> 6),
                    vals[2] & 63,
                ];
                for v in enc {
                    out.push(if v == 0 { '`' } else { (v + 32) as char });
                }
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn uue_multiple_and_base64() {
        let data1: Vec<u8> = (0..200u8).collect();
        let mut text = String::from("some mail preamble\n");
        text.push_str("begin 755 first.bin\n");
        text.push_str(&uuencode(&data1));
        text.push_str("`\nend\n");
        text.push_str("begin-base64 644 second.txt\n");
        text.push_str("SGVsbG8sIGJhc2U2NCE=\n====\n");
        let path = temp_file("mail.uue", text.as_bytes());
        let entries = list(&path, Kind::Uue).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].mode & 0o777, 0o755);
        assert_eq!(copy_bytes(&path, Kind::Uue, 0).unwrap(), data1);
        assert_eq!(copy_bytes(&path, Kind::Uue, 1).unwrap(), b"Hello, base64!");
        assert_eq!(test_all(&path, Kind::Uue).unwrap(), 2);
    }

    #[test]
    fn uue_strict_lines_and_padding() {
        // Junk after the characters a line needs, data
        // after the zero-length line, and base64 padding
        // that does not complete its group are damage,
        // not data a lenient decoder reinterprets.
        for (label, text) in [
            ("junk.uue", "begin 644 x.txt\n#0V%TZZZZ\n`\nend\n"),
            ("after-zero.uue", "begin 644 x.txt\n`\n#0V%T\nend\n"),
            ("bad-char.uue", "begin 644 x.txt\n#0V%\x7f\n`\nend\n"),
            // A count byte outside the alphabet aliases to
            // a plausible count through the mask.
            ("bad-count.uue", "begin 644 x.txt\n\x7f0V%T\n`\nend\n"),
            (
                "pad-data.uue",
                "begin-base64 644 x.txt\naGVsbG8=AAAA\n====\n",
            ),
            (
                "pad-group.uue",
                "begin-base64 644 x.txt\naGVsbG8==\n====\n",
            ),
            (
                "pad-bits.uue",
                "begin-base64 644 x.txt\naGVsbG9=\n====\n",
            ),
        ] {
            let path = temp_file(label, text.as_bytes());
            assert!(list(&path, Kind::Uue).is_err(), "{label}");
        }
        // The trimmed-trailing-spaces form and a tab
        // separator stay legal.
        let path = temp_file(
            "trimmed.uue",
            b"begin\t0644 x.txt\n#0V%T\n`\nend\n",
        );
        assert_eq!(copy_bytes(&path, Kind::Uue, 0).unwrap(), b"Cat");
        // A terminator padded by mail transport is still
        // the terminator, in both forms, and a legacy
        // encoded name is an entry name, not a reason to
        // miss the entry detection already accepted.
        let path = temp_file(
            "padded-end.uue",
            b"begin 644 x.txt\n#0V%T\n` \nend \t\n",
        );
        assert_eq!(copy_bytes(&path, Kind::Uue, 0).unwrap(), b"Cat");
        let path = temp_file(
            "padded-base64.uue",
            b"begin-base64 644 x.txt\nQ2F0\n====  \n",
        );
        assert_eq!(copy_bytes(&path, Kind::Uue, 0).unwrap(), b"Cat");
        let mut legacy_name = b"begin 644 caf".to_vec();
        legacy_name.push(0xe9);
        legacy_name.extend_from_slice(b".txt\n#0V%T\n`\nend\n");
        let path = temp_file("legacy-name.uue", &legacy_name);
        let entries = list(&path, Kind::Uue).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].name.ends_with(".txt"), "{}", entries[0].name);
        assert_eq!(copy_bytes(&path, Kind::Uue, 0).unwrap(), b"Cat");
    }

    // -- Z fixture encoder (ncompress block rules) --

    fn z_encode(data: &[u8], maxbits: u32, block_mode: bool, clear_after: Option<usize>) -> Vec<u8> {
        use std::collections::HashMap;
        let mut out = vec![0x1f, 0x9d, (maxbits as u8) | if block_mode { 0x80 } else { 0 }];
        let mut width = 9u32;
        let mut maxcode = (1u32 << width) - 1;
        let mut free_ent = if block_mode { 257 } else { 256 };
        let mut table: HashMap<(u32, u8), u32> = HashMap::new();
        let mut block = vec![0u8; width as usize];
        let mut bit_pos = 0usize;
        let mut outputs = 0usize;
        let mut cleared = false;

        // Closures can't easily share all state; inline via macro.
        macro_rules! flush_full {
            () => {
                if bit_pos > 0 {
                    out.extend_from_slice(&block);
                    block = vec![0u8; width as usize];
                    bit_pos = 0;
                }
            };
        }
        macro_rules! output {
            ($code:expr) => {{
                if free_ent > maxcode && width < maxbits {
                    flush_full!();
                    width += 1;
                    maxcode = (1u32 << width) - 1;
                    block = vec![0u8; width as usize];
                }
                let code = $code;
                for i in 0..width as usize {
                    if (code >> i) & 1 != 0 {
                        let bit = bit_pos + i;
                        block[bit / 8] |= 1 << (bit % 8);
                    }
                }
                bit_pos += width as usize;
                outputs += 1;
                if bit_pos == width as usize * 8 {
                    out.extend_from_slice(&block);
                    block = vec![0u8; width as usize];
                    bit_pos = 0;
                }
            }};
        }

        let mut ent = data[0] as u32;
        for &c in &data[1..] {
            if block_mode && !cleared && clear_after == Some(outputs) {
                // Pending string first, then the clear code.
                output!(ent);
                output!(256);
                flush_full!();
                width = 9;
                maxcode = (1u32 << width) - 1;
                block = vec![0u8; width as usize];
                free_ent = 257;
                table.clear();
                cleared = true;
                ent = c as u32;
                continue;
            }
            if let Some(&code) = table.get(&(ent, c)) {
                ent = code;
            } else {
                output!(ent);
                if free_ent < (1u32 << maxbits) {
                    table.insert((ent, c), free_ent);
                    free_ent += 1;
                }
                ent = c as u32;
            }
        }
        output!(ent);
        if bit_pos > 0 {
            out.extend_from_slice(&block[..bit_pos.div_ceil(8)]);
        }
        out
    }

    #[test]
    fn z_roundtrip_width_growth_and_clear() {
        // Pseudo-random data forces dictionary growth past several
        // code widths; a forced clear exercises block realignment.
        let mut data = Vec::new();
        let mut state = 0x12345678u32;
        for _ in 0..30000 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            data.push((state >> 24) as u8);
        }
        data.extend_from_slice(&[b'x'; 5000]);
        for (block_mode, clear_after) in [(true, None), (true, Some(1000)), (false, None)] {
            let encoded = z_encode(&data, 16, block_mode, clear_after);
            let path = temp_file("data.Z", &encoded);
            let entries = list(&path, Kind::Z).unwrap();
            assert_eq!(
                entries[0].size,
                data.len() as u64,
                "block_mode={block_mode} clear_after={clear_after:?}"
            );
            assert_eq!(copy_bytes(&path, Kind::Z, 0).unwrap(), data);
        }
        // Small maxbits: table fills completely.
        let text = b"the quick brown fox jumps over the lazy dog. ".repeat(200);
        let encoded = z_encode(&text, 9, true, None);
        let path = temp_file("text.Z", &encoded);
        assert_eq!(copy_bytes(&path, Kind::Z, 0).unwrap(), text);
    }

    // -- ISO fixture builder --

    fn iso_record(name: &[u8], extent: u32, size: u32, flags: u8, su: &[u8]) -> Vec<u8> {
        let pad = if name.len() % 2 == 0 { 1 } else { 0 };
        let len = 33 + name.len() + pad + su.len();
        let mut rec = vec![0u8; len];
        rec[0] = len as u8;
        rec[2..6].copy_from_slice(&extent.to_le_bytes());
        rec[6..10].copy_from_slice(&extent.to_be_bytes());
        rec[10..14].copy_from_slice(&size.to_le_bytes());
        rec[14..18].copy_from_slice(&size.to_be_bytes());
        rec[18..25].copy_from_slice(&[124, 1, 2, 3, 4, 5, 0]);
        rec[25] = flags;
        rec[28..30].copy_from_slice(&1u16.to_le_bytes());
        rec[30..32].copy_from_slice(&1u16.to_be_bytes());
        rec[32] = name.len() as u8;
        rec[33..33 + name.len()].copy_from_slice(name);
        rec[33 + name.len() + pad..].copy_from_slice(su);
        rec
    }

    fn iso_descriptor(kind: u8, root_extent: u32, joliet: bool) -> Vec<u8> {
        let mut desc = vec![0u8; 2048];
        desc[0] = kind;
        desc[1..6].copy_from_slice(b"CD001");
        desc[6] = 1;
        if joliet {
            desc[88..91].copy_from_slice(b"%/@");
        }
        desc[128..130].copy_from_slice(&2048u16.to_le_bytes());
        desc[130..132].copy_from_slice(&2048u16.to_be_bytes());
        let root = iso_record(&[0], root_extent, 2048, 2, &[]);
        desc[156..156 + root.len()].copy_from_slice(&root);
        desc
    }

    fn iso_image(sectors: &[(usize, Vec<u8>)]) -> Vec<u8> {
        let count = sectors.iter().map(|(i, _)| i + 1).max().unwrap_or(0);
        let mut image = vec![0u8; count * 2048];
        for (index, data) in sectors {
            image[index * 2048..index * 2048 + data.len()].copy_from_slice(data);
        }
        image
    }

    fn dir_sector(records: &[Vec<u8>]) -> Vec<u8> {
        let mut sector = Vec::new();
        for rec in records {
            sector.extend_from_slice(rec);
        }
        sector.resize(2048, 0);
        sector
    }

    #[test]
    fn iso_joliet_and_multi_extent() {
        let utf16 = |s: &str| -> Vec<u8> {
            s.encode_utf16().flat_map(|u| u.to_be_bytes()).collect()
        };
        let root = dir_sector(&[
            iso_record(&[0], 20, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
            iso_record(&utf16("Long File Name.txt;1"), 22, 5, 0, &[]),
            iso_record(&utf16("Sub Dir"), 21, 2048, 2, &[]),
            iso_record(&utf16("multi.bin;1"), 23, 3, 128, &[]),
            iso_record(&utf16("multi.bin;1"), 24, 4, 0, &[]),
        ]);
        let sub = dir_sector(&[
            iso_record(&[0], 21, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
            iso_record(&utf16("inner.bin;1"), 25, 4, 0, &[]),
        ]);
        let image = iso_image(&[
            (16, iso_descriptor(1, 20, false)),
            (17, iso_descriptor(2, 20, true)),
            (18, iso_descriptor(255, 0, false)),
            (20, root),
            (21, sub),
            (22, b"hello".to_vec()),
            (23, b"abc".to_vec()),
            (24, b"defg".to_vec()),
            (25, b"data".to_vec()),
        ]);
        let path = temp_file("test.iso", &image);
        let entries = list(&path, Kind::Iso).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            ["Long File Name.txt", "Sub Dir", "multi.bin", "Sub Dir/inner.bin"]
        );
        assert_eq!(copy_bytes(&path, Kind::Iso, 0).unwrap(), b"hello");
        assert_eq!(copy_bytes(&path, Kind::Iso, 2).unwrap(), b"abcdefg");
        assert_eq!(copy_bytes(&path, Kind::Iso, 3).unwrap(), b"data");
        assert_eq!(test_all(&path, Kind::Iso).unwrap(), 3);
    }

    #[test]
    fn forged_image_descriptors_refuse() {
        // A Joliet descriptor with no primary descriptor
        // is not an image whose tree may be listed.
        let root = dir_sector(&[
            iso_record(&[0], 20, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
        ]);
        let image = iso_image(&[
            (16, iso_descriptor(2, 20, true)),
            (17, iso_descriptor(255, 0, false)),
            (20, root.clone()),
        ]);
        let path = temp_file("joliet-only.iso", &image);
        assert!(list(&path, Kind::Iso).is_err());

        // A descriptor at a forged version refuses too.
        let mut primary = iso_descriptor(1, 20, false);
        primary[6] = 2;
        let image = iso_image(&[
            (16, primary),
            (17, iso_descriptor(255, 0, false)),
            (20, root),
        ]);
        let path = temp_file("bad-version.iso", &image);
        assert!(list(&path, Kind::Iso).is_err());
        assert!(!is_iso(&path));

        // An NSR identifier without the BEA01 that opens
        // the volume recognition sequence is not UDF.
        let mut sector = vec![0u8; 2048];
        sector[1..6].copy_from_slice(b"NSR03");
        sector[6] = 1;
        let image = iso_image(&[(16, sector)]);
        let path = temp_file("nsr-only.udf", &image);
        assert!(!is_udf(&path));
        assert!(list(&path, Kind::Udf).is_err());
    }

    #[test]
    fn iso_rock_ridge_names_mode_symlink() {
        let nm = |name: &str| -> Vec<u8> {
            let mut su = vec![b'N', b'M', (5 + name.len()) as u8, 1, 0];
            su.extend_from_slice(name.as_bytes());
            su
        };
        let px = |mode: u32| -> Vec<u8> {
            let mut su = vec![b'P', b'X', 44, 1];
            for value in [mode, 1, 1000, 1000, 0] {
                su.extend_from_slice(&value.to_le_bytes());
                su.extend_from_slice(&value.to_be_bytes());
            }
            su
        };
        let sl = |target: &str| -> Vec<u8> {
            let mut su = vec![b'S', b'L', (7 + target.len()) as u8, 1, 0, 0, target.len() as u8];
            su.extend_from_slice(target.as_bytes());
            su
        };
        let mut readme_su = nm("ReadMeLong.txt");
        readme_su.extend_from_slice(&px(0o100755));
        let mut link_su = nm("link");
        link_su.extend_from_slice(&px(0o120777));
        link_su.extend_from_slice(&sl("target.txt"));
        let root = dir_sector(&[
            iso_record(&[0], 20, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
            iso_record(b"README.TXT;1", 22, 2, 0, &readme_su),
            iso_record(b"LINK;1", 0, 0, 0, &link_su),
        ]);
        let image = iso_image(&[
            (16, iso_descriptor(1, 20, false)),
            (17, iso_descriptor(255, 0, false)),
            (20, root),
            (22, b"hi".to_vec()),
        ]);
        let path = temp_file("rr.iso", &image);
        let entries = list(&path, Kind::Iso).unwrap();
        assert_eq!(entries[0].name, "ReadMeLong.txt");
        assert_eq!(entries[0].mode, 0o100755);
        assert_eq!(entries[1].name, "link");
        assert_eq!(entries[1].link_target.as_deref(), Some("target.txt"));
        assert_eq!(copy_bytes(&path, Kind::Iso, 0).unwrap(), b"hi");
    }

    #[test]
    fn iso_joliet_rock_ridge_combined_and_ce_continuation() {
        let utf16 = |s: &str| -> Vec<u8> {
            s.encode_utf16().flat_map(|u| u.to_be_bytes()).collect()
        };
        // Combined image: primary tree carries Rock Ridge names,
        // Joliet tree (escape %/E, surrogate-pair name) wins.
        let primary_root = dir_sector(&[
            iso_record(&[0], 20, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
            iso_record(b"PLAIN.TXT;1", 22, 5, 0, &[]),
        ]);
        let joliet_root = dir_sector(&[
            iso_record(&[0], 21, 2048, 2, &[]),
            iso_record(&[1], 21, 2048, 2, &[]),
            iso_record(&utf16("Music \u{1d11e}.txt;1"), 22, 5, 0, &[]),
        ]);
        let mut joliet_desc = iso_descriptor(2, 21, true);
        joliet_desc[88..91].copy_from_slice(b"%/E");
        let image = iso_image(&[
            (16, iso_descriptor(1, 20, false)),
            (17, joliet_desc),
            (18, iso_descriptor(255, 0, false)),
            (20, primary_root),
            (21, joliet_root),
            (22, b"hello".to_vec()),
        ]);
        let path = temp_file("combined.iso", &image);
        let entries = list(&path, Kind::Iso).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "Music \u{1d11e}.txt");
        assert_eq!(copy_bytes(&path, Kind::Iso, 0).unwrap(), b"hello");

        // Rock Ridge continuation area (CE): the NM name is split
        // between the directory record and a continuation block
        // that also carries PX; SL targets cover ../ and /.
        let nm = |name: &str, flags: u8| -> Vec<u8> {
            let mut su = vec![b'N', b'M', (5 + name.len()) as u8, 1, flags];
            su.extend_from_slice(name.as_bytes());
            su
        };
        let px = |mode: u32| -> Vec<u8> {
            let mut su = vec![b'P', b'X', 44, 1];
            for value in [mode, 1, 1000, 1000, 0] {
                su.extend_from_slice(&value.to_le_bytes());
                su.extend_from_slice(&value.to_be_bytes());
            }
            su
        };
        let sl = |components: &[(u8, &str)]| -> Vec<u8> {
            let body: usize = components.iter().map(|(_, c)| 2 + c.len()).sum();
            let mut su = vec![b'S', b'L', (5 + body) as u8, 1, 0];
            for (flags, comp) in components {
                su.push(*flags);
                su.push(comp.len() as u8);
                su.extend_from_slice(comp.as_bytes());
            }
            su
        };
        let mut continuation = nm("Name.txt", 0);
        continuation.extend_from_slice(&px(0o100755));
        let mut ce = vec![b'C', b'E', 28, 1];
        for value in [30u32, 0, continuation.len() as u32] {
            ce.extend_from_slice(&value.to_le_bytes());
            ce.extend_from_slice(&value.to_be_bytes());
        }
        let mut file_su = nm("VeryLong", 1); // CONTINUE flag
        file_su.extend_from_slice(&ce);
        let mut up_su = nm("up-link", 0);
        up_su.extend_from_slice(&px(0o120777));
        up_su.extend_from_slice(&sl(&[(4, ""), (0, "target.txt")]));
        let mut abs_su = nm("abs-link", 0);
        abs_su.extend_from_slice(&px(0o120777));
        abs_su.extend_from_slice(&sl(&[(8, ""), (0, "etc"), (0, "passwd")]));
        let root = dir_sector(&[
            iso_record(&[0], 20, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
            iso_record(b"VERYLONG.TXT;1", 22, 2, 0, &file_su),
            iso_record(b"UPLINK;1", 0, 0, 0, &up_su),
            iso_record(b"ABSLINK;1", 0, 0, 0, &abs_su),
        ]);
        let image = iso_image(&[
            (16, iso_descriptor(1, 20, false)),
            (17, iso_descriptor(255, 0, false)),
            (20, root),
            (22, b"hi".to_vec()),
            (30, continuation),
        ]);
        let path = temp_file("ce.iso", &image);
        let entries = list(&path, Kind::Iso).unwrap();
        assert_eq!(entries[0].name, "VeryLongName.txt");
        assert_eq!(entries[0].mode, 0o100755);
        assert_eq!(entries[1].link_target.as_deref(), Some("../target.txt"));
        assert_eq!(entries[2].link_target.as_deref(), Some("/etc/passwd"));
        assert_eq!(copy_bytes(&path, Kind::Iso, 0).unwrap(), b"hi");

        // Directory spanning two sectors: records resume after
        // the zero padding at the logical-block boundary.
        let mut primary_desc = iso_descriptor(1, 20, false);
        primary_desc[156 + 10..156 + 14].copy_from_slice(&4096u32.to_le_bytes());
        primary_desc[156 + 14..156 + 18].copy_from_slice(&4096u32.to_be_bytes());
        let first = dir_sector(&[
            iso_record(&[0], 20, 4096, 2, &[]),
            iso_record(&[1], 20, 4096, 2, &[]),
            iso_record(b"A.TXT;1", 22, 1, 0, &[]),
        ]);
        let second = dir_sector(&[iso_record(b"B.TXT;1", 23, 1, 0, &[])]);
        let image = iso_image(&[
            (16, primary_desc),
            (17, iso_descriptor(255, 0, false)),
            (20, first),
            (21, second),
            (22, b"a".to_vec()),
            (23, b"b".to_vec()),
        ]);
        let path = temp_file("twosector.iso", &image);
        let entries = list(&path, Kind::Iso).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["A.TXT", "B.TXT"]);
        assert_eq!(copy_bytes(&path, Kind::Iso, 1).unwrap(), b"b");
    }

    #[test]
    fn empty_and_corrupt_are_errors_not_empty_success() {
        // CAB with zero files, ARJ with only a main header, ISO
        // with an empty root, LZH terminator only, UUE without a
        // begin line, Z without the magic: all must error.
        let cab = temp_file("empty.cab", &build_cab(&[], &[]));
        assert!(list(&cab, Kind::Cab).is_err());
        assert!(test_all(&cab, Kind::Cab).is_err());

        let mut arj = arj_header("empty.arj", 0, 2, 0, 0, 0, 0);
        arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
        let arj = temp_file("empty.arj", &arj);
        assert!(list(&arj, Kind::Arj).is_err());

        let root = dir_sector(&[
            iso_record(&[0], 20, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
        ]);
        let image = iso_image(&[
            (16, iso_descriptor(1, 20, false)),
            (17, iso_descriptor(255, 0, false)),
            (20, root),
        ]);
        let iso = temp_file("empty.iso", &image);
        assert!(list(&iso, Kind::Iso).is_err());

        let lzh = temp_file("empty.lzh", &[0]);
        assert!(list(&lzh, Kind::Lzh).is_err());

        let uue = temp_file("empty.uue", b"no begin line here\n");
        assert!(list(&uue, Kind::Uue).is_err());

        let z = temp_file("bad.Z", b"not a compress stream");
        assert!(list(&z, Kind::Z).is_err());
    }

    #[test]
    fn sniffing_by_content() {
        let cab = temp_file("renamed.bin", b"MSCF....................");
        assert_eq!(sniff(&cab, b"MSCF...."), Some(Kind::Cab));
        let lzh = temp_file("renamed2.bin", &[0, 0, b'-', b'l', b'h', b'5', b'-', 0]);
        assert_eq!(sniff(&lzh, &[0, 0, b'-', b'l', b'h', b'5', b'-', 0]), Some(Kind::Lzh));
        let z = temp_file("renamed3.bin", &[0x1f, 0x9d, 0x90, 65]);
        assert_eq!(sniff(&z, &[0x1f, 0x9d, 0x90]), Some(Kind::Z));
        let uu = temp_file("renamed4.bin", b"begin 644 x.txt\n`\nend\n");
        assert_eq!(sniff(&uu, b"begin 64"), Some(Kind::Uue));
        let plain = temp_file("plain.bin", b"just some text, no archive here");
        assert_eq!(sniff(&plain, b"just som"), None);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "rustrar-legacy-{}-{n}-{tag}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // -- multi-cabinet CAB --

    fn build_cab_linked(
        folders: &[(u16, Vec<Vec<u8>>)],
        files: &[(&str, u32, u16, u32)],
        prev: Option<&str>,
        next: Option<&str>,
    ) -> Vec<u8> {
        let mut strings = Vec::new();
        let mut flags = 0u16;
        if let Some(prev) = prev {
            flags |= 0x0001;
            strings.extend_from_slice(prev.as_bytes());
            strings.push(0);
            strings.extend_from_slice(b"disk\0");
        }
        if let Some(next) = next {
            flags |= 0x0002;
            strings.extend_from_slice(next.as_bytes());
            strings.push(0);
            strings.extend_from_slice(b"disk\0");
        }
        let coff_files = 36 + strings.len() + 8 * folders.len();
        let mut file_table = Vec::new();
        for (name, size, i_folder, offset) in files {
            file_table.extend_from_slice(&size.to_le_bytes());
            file_table.extend_from_slice(&offset.to_le_bytes());
            file_table.extend_from_slice(&i_folder.to_le_bytes());
            file_table.extend_from_slice(&0x5821u16.to_le_bytes());
            file_table.extend_from_slice(&0x4a21u16.to_le_bytes());
            file_table.extend_from_slice(&0x20u16.to_le_bytes());
            file_table.extend_from_slice(name.as_bytes());
            file_table.push(0);
        }
        let data_start = coff_files + file_table.len();
        let mut out = Vec::new();
        out.extend_from_slice(b"MSCF");
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(coff_files as u32).to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.push(3);
        out.push(1);
        out.extend_from_slice(&(folders.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&0x1234u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&strings);
        let mut folder_data = Vec::new();
        let mut offsets = Vec::new();
        for (_, blocks) in folders {
            offsets.push(data_start + folder_data.len());
            for block in blocks {
                folder_data.extend_from_slice(block);
            }
        }
        for (i, (compression, blocks)) in folders.iter().enumerate() {
            out.extend_from_slice(&(offsets[i] as u32).to_le_bytes());
            out.extend_from_slice(&(blocks.len() as u16).to_le_bytes());
            out.extend_from_slice(&compression.to_le_bytes());
        }
        out.extend_from_slice(&file_table);
        out.extend_from_slice(&folder_data);
        let total = out.len() as u32;
        out[8..12].copy_from_slice(&total.to_le_bytes());
        out
    }

    #[test]
    fn cab_multi_cabinet_split_folder() {
        // One stored folder split across two cabinets: first
        // block in part1, second in part2. The file spanning
        // the split is listed in both (0xFFFE / 0xFFFD); a
        // whole file lives only in part2.
        let dir = temp_dir("cabset");
        let part1_data = b"first half of the folder stream, ".to_vec();
        let part2_data = b"second half here.".to_vec();
        let whole = b"whole file in second cabinet".to_vec();
        let split_size = (part1_data.len() + part2_data.len()) as u32;
        let cab1 = build_cab_linked(
            &[(0, vec![cab_block(&part1_data, part1_data.len() as u16)])],
            &[("split.txt", split_size, 0xFFFE, 0)],
            None,
            Some("set2.cab"),
        );
        let mut cab2 = build_cab_linked(
            &[
                (0, vec![cab_block(&part2_data, part2_data.len() as u16)]),
                (0, vec![cab_block(&whole, whole.len() as u16)]),
            ],
            &[
                ("split.txt", split_size, 0xFFFD, 0),
                ("whole.txt", whole.len() as u32, 1, 0),
            ],
            Some("set1.cab"),
            None,
        );
        cab2[34..36].copy_from_slice(&1u16.to_le_bytes()); // iCabinet
        std::fs::write(dir.join("set1.cab"), &cab1).unwrap();
        std::fs::write(dir.join("set2.cab"), &cab2).unwrap();
        let mut expected = part1_data.clone();
        expected.extend_from_slice(&part2_data);
        for start in ["set1.cab", "set2.cab"] {
            let path = dir.join(start);
            let entries = list(&path, Kind::Cab).unwrap();
            assert_eq!(entries.len(), 2, "{start}");
            assert_eq!(copy_bytes(&path, Kind::Cab, 0).unwrap(), expected, "{start}");
            assert_eq!(copy_bytes(&path, Kind::Cab, 1).unwrap(), whole, "{start}");
            assert_eq!(test_all(&path, Kind::Cab).unwrap(), 2, "{start}");
        }
        // Missing second cabinet: listing works, the split
        // file fails naming the missing cabinet.
        std::fs::remove_file(dir.join("set2.cab")).unwrap();
        let path = dir.join("set1.cab");
        assert_eq!(list(&path, Kind::Cab).unwrap().len(), 1);
        let err = copy_bytes(&path, Kind::Cab, 0).unwrap_err().to_string();
        assert!(err.contains("set2.cab"), "{err}");
        // A spliced set identity refuses the chain whole.
        let mut spliced = cab2.clone();
        spliced[32..34].copy_from_slice(&0x9999u16.to_le_bytes());
        std::fs::write(dir.join("set2.cab"), &spliced).unwrap();
        assert!(list(&path, Kind::Cab).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cab_overlap_and_later_cabinet_are_not_plain() {
        let dir = temp_dir("cabplain");
        let data = b"0123456789".to_vec();
        // Two entries claiming overlapping folder ranges.
        let overlap = build_cab(
            &[(0, vec![cab_block(&data, data.len() as u16)])],
            &[("a.txt", 6, 0, 0), ("b.txt", 6, 0, 4)],
        );
        let path = dir.join("overlap.cab");
        std::fs::write(&path, &overlap).unwrap();
        assert!(!plain_archive(&path, Kind::Cab));
        // A hole between entries is not plain either.
        let hole = build_cab(
            &[(0, vec![cab_block(&data, data.len() as u16)])],
            &[("a.txt", 4, 0, 0), ("b.txt", 4, 0, 6)],
        );
        std::fs::write(&path, &hole).unwrap();
        assert!(!plain_archive(&path, Kind::Cab));
        // Exact tiling is plain; the same file claiming to
        // be a later cabinet of a set is not.
        let exact = build_cab(
            &[(0, vec![cab_block(&data, data.len() as u16)])],
            &[("a.txt", 4, 0, 0), ("b.txt", 6, 0, 4)],
        );
        std::fs::write(&path, &exact).unwrap();
        assert!(plain_archive(&path, Kind::Cab));
        let mut later = exact.clone();
        later[34..36].copy_from_slice(&1u16.to_le_bytes());
        std::fs::write(&path, &later).unwrap();
        assert!(!plain_archive(&path, Kind::Cab));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -- ARJ method 4 / garble / volumes --

    fn arj_method4_encode(items: &[(Option<u8>, usize, usize)]) -> Vec<u8> {
        fn code(w: &mut MsbWriter, value: u32, max_ones: u32, base_bits: u32) {
            let mut ones = 0u32;
            loop {
                let (base, next) = if base_bits == 0 {
                    ((1u32 << ones) - 1, (1u32 << (ones + 1)) - 1)
                } else {
                    (
                        (0..ones).map(|i| 1u32 << (base_bits + i)).sum(),
                        (0..=ones).map(|i| 1u32 << (base_bits + i)).sum(),
                    )
                };
                if value < next || ones == max_ones {
                    for _ in 0..ones {
                        w.write(1, 1);
                    }
                    if ones < max_ones {
                        w.write(0, 1);
                    }
                    let payload = if base_bits == 0 { ones } else { base_bits + ones };
                    if payload > 0 {
                        w.write(value - base, payload);
                    }
                    return;
                }
                ones += 1;
            }
        }
        let mut w = MsbWriter::new();
        for &(literal, match_len, match_offset) in items {
            if let Some(b) = literal {
                code(&mut w, 0, 7, 0);
                w.write(b as u32, 8);
            } else {
                code(&mut w, (match_len - 2) as u32, 7, 0);
                code(&mut w, match_offset as u32, 4, 9);
            }
        }
        w.finish()
    }

    #[test]
    fn arj_method4_garble_and_volumes() {
        // Method 4: literals, a match, a max-length match at
        // offset 0, and a far match.
        let mut items: Vec<(Option<u8>, usize, usize)> =
            b"abcabcab".iter().map(|&b| (Some(b), 0, 0)).collect();
        items.push((None, 10, 2)); // distance 3: repeats "cab"
        items.push((Some(b'!'), 0, 0));
        items.push((None, 256, 0)); // repeat '!'
        let mut expected = b"abcabcab".to_vec();
        expected.extend_from_slice(b"cabcabcabc");
        expected.push(b'!');
        expected.extend_from_slice(&[b'!'; 256]);
        let comp = arj_method4_encode(&items);
        let mut arj = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
        arj.extend_from_slice(&arj_header(
            "fast.txt",
            4,
            0,
            0,
            comp.len() as u32,
            expected.len() as u32,
            crc32(&expected),
        ));
        arj.extend_from_slice(&comp);
        arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
        let path = temp_file("method4.arj", &arj);
        assert_eq!(copy_bytes(&path, Kind::Arj, 0).unwrap(), expected);

        // Garbled stored entry: XOR password + modifier.
        let plain = b"secret arj payload, garbled";
        let password = b"hunter2";
        let modifier = 0x5au8;
        let garbled: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ password[i % password.len()] ^ modifier)
            .collect();
        let mut header = arj_header(
            "secret.txt",
            0,
            0,
            1,
            garbled.len() as u32,
            plain.len() as u32,
            crc32(plain),
        );
        let basic_size = u16le(&header[2..4]) as usize;
        header[4 + 7] = modifier;
        let crc = crc32(&header[4..4 + basic_size]);
        header[4 + basic_size..8 + basic_size].copy_from_slice(&crc.to_le_bytes());
        let mut arj = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
        arj.extend_from_slice(&header);
        arj.extend_from_slice(&garbled);
        arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
        let path = temp_file("garbled.arj", &arj);
        let mut out = Vec::new();
        copy_entry_pw(&path, Kind::Arj, 0, &mut out, Some("hunter2")).unwrap();
        assert_eq!(out, plain);
        let err = copy_bytes(&path, Kind::Arj, 0).unwrap_err().to_string();
        assert!(err.contains("password required"), "{err}");
        let mut out = Vec::new();
        let err = copy_entry_pw(&path, Kind::Arj, 0, &mut out, Some("wrong"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("wrong password"), "{err}");

        // Multi-volume: split stored file across .arj + .a01,
        // plus a whole file in the second volume.
        let dir = temp_dir("arjvol");
        let mut vol1 = arj_header("set.arj", 0, 2, 0x04, 0, 0, 0);
        vol1.extend_from_slice(&arj_header(
            "split.txt",
            0,
            0,
            0x04,
            6,
            6,
            crc32(b"hello "),
        ));
        vol1.extend_from_slice(b"hello ");
        vol1.extend_from_slice(&[0x60, 0xea, 0, 0]);
        let mut vol2 = arj_header("set.arj", 0, 2, 0, 0, 0, 0);
        vol2.extend_from_slice(&arj_header(
            "split.txt",
            0,
            0,
            0x08,
            5,
            5,
            crc32(b"world"),
        ));
        vol2.extend_from_slice(b"world");
        vol2.extend_from_slice(&arj_header(
            "whole.txt",
            0,
            0,
            0,
            4,
            4,
            crc32(b"done"),
        ));
        vol2.extend_from_slice(b"done");
        vol2.extend_from_slice(&[0x60, 0xea, 0, 0]);
        std::fs::write(dir.join("set.arj"), &vol1).unwrap();
        std::fs::write(dir.join("set.a01"), &vol2).unwrap();
        for start in ["set.arj", "set.a01"] {
            let path = dir.join(start);
            let entries = list(&path, Kind::Arj).unwrap();
            assert_eq!(entries.len(), 2, "{start}");
            assert_eq!(entries[0].size, 11, "{start}");
            assert_eq!(copy_bytes(&path, Kind::Arj, 0).unwrap(), b"hello world");
            assert_eq!(copy_bytes(&path, Kind::Arj, 1).unwrap(), b"done");
        }
        // Missing second volume: clear error naming it.
        std::fs::remove_file(dir.join("set.a01")).unwrap();
        let path = dir.join("set.arj");
        let err = copy_bytes(&path, Kind::Arj, 0).unwrap_err().to_string();
        assert!(err.contains("set.a01"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn iso_interleaved_file() {
        // Unit 1 block, gap 1 block: data at sectors 30/32/34,
        // junk in the gap sectors 31/33.
        let mut record = iso_record(b"INTER.TXT;1", 30, 5000, 0, &[]);
        record[26] = 1;
        record[27] = 1;
        let root = dir_sector(&[
            iso_record(&[0], 20, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
            record,
        ]);
        let unit = |byte: u8, len: usize| vec![byte; len];
        let image = iso_image(&[
            (16, iso_descriptor(1, 20, false)),
            (17, iso_descriptor(255, 0, false)),
            (20, root),
            (30, unit(b'A', 2048)),
            (31, unit(b'X', 2048)),
            (32, unit(b'B', 2048)),
            (33, unit(b'Y', 2048)),
            (34, unit(b'C', 904)),
        ]);
        let path = temp_file("interleaved.iso", &image);
        let mut expected = unit(b'A', 2048);
        expected.extend_from_slice(&unit(b'B', 2048));
        expected.extend_from_slice(&unit(b'C', 904));
        assert_eq!(copy_bytes(&path, Kind::Iso, 0).unwrap(), expected);
        assert_eq!(test_all(&path, Kind::Iso).unwrap(), 1);
    }

    // -- UDF fixture builder --

    fn udf_sector(tag: u16) -> Vec<u8> {
        let mut sector = vec![0u8; 2048];
        sector[0..2].copy_from_slice(&tag.to_le_bytes());
        sector[4] = sector[..16]
            .iter()
            .enumerate()
            .fold(0u8, |sum, (i, b)| {
                sum.wrapping_add(if i == 4 { 0 } else { *b })
            });
        sector
    }

    fn udf_fe(file_type: u8, size: u64, ad_type: u16, ads: &[u8]) -> Vec<u8> {
        let mut fe = udf_sector(261);
        fe[27] = file_type;
        fe[34..36].copy_from_slice(&ad_type.to_le_bytes());
        fe[44..48].copy_from_slice(&0x0000_15a5u32.to_le_bytes()); // permissions
        fe[56..64].copy_from_slice(&size.to_le_bytes());
        fe[84..96].copy_from_slice(&[0, 0, 0xea, 0x07, 1, 2, 3, 4, 5, 0, 0, 0]);
        fe[172..176].copy_from_slice(&(ads.len() as u32).to_le_bytes());
        fe[176..176 + ads.len()].copy_from_slice(ads);
        fe
    }

    fn udf_short_ad(len: u32, block: u32) -> Vec<u8> {
        let mut ad = Vec::new();
        ad.extend_from_slice(&len.to_le_bytes());
        ad.extend_from_slice(&block.to_le_bytes());
        ad
    }

    fn udf_fid(name: &str, characteristics: u8, icb_block: u32) -> Vec<u8> {
        let mut raw_name = vec![8u8];
        raw_name.extend_from_slice(name.as_bytes());
        let len = (38 + raw_name.len() + 3) & !3;
        let mut fid = vec![0u8; len];
        fid[0..2].copy_from_slice(&257u16.to_le_bytes());
        fid[18] = characteristics;
        fid[19] = raw_name.len() as u8;
        fid[20..24].copy_from_slice(&2048u32.to_le_bytes());
        fid[24..28].copy_from_slice(&icb_block.to_le_bytes());
        fid[38..38 + raw_name.len()].copy_from_slice(&raw_name);
        fid
    }

    fn udf_image(metadata: bool) -> Vec<u8> {
        // Partition starts at sector 40. Physical layout
        // (partition blocks): 0 FSD, 1 root FE, 2 root dir
        // data, 3 file FE, 4 sub FE, 5 inline FE, 6 file
        // data, 7 sub dir data, 8 inner FE, 9 inner data.
        // Metadata layout: metadata FE at physical block 20,
        // metadata extents at physical blocks 21.., holding
        // the same 0..9 layout shifted by 21.
        let shift = if metadata { 21usize } else { 0 };
        let file_data = b"udf file contents here";
        let inner_data = b"inner udf data";
        let mut root_dir = Vec::new();
        root_dir.extend_from_slice(&udf_fid("", 0x0a, 1));
        root_dir.extend_from_slice(&udf_fid("file.txt", 0, 3));
        root_dir.extend_from_slice(&udf_fid("sub", 0x02, 4));
        root_dir.extend_from_slice(&udf_fid("inline.txt", 0, 5));
        let mut sub_dir = Vec::new();
        sub_dir.extend_from_slice(&udf_fid("", 0x0a, 4));
        sub_dir.extend_from_slice(&udf_fid("inner.txt", 0, 8));

        let mut fsd = udf_sector(256);
        fsd[400..404].copy_from_slice(&2048u32.to_le_bytes());
        fsd[404..408].copy_from_slice(&1u32.to_le_bytes()); // root block, part 0

        let mut sectors: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut recognition = |sector: usize, id: &[u8]| {
            let mut data = vec![0u8; 2048];
            data[1..6].copy_from_slice(id);
            data[6] = 1;
            sectors.push((sector, data));
        };
        recognition(16, b"BEA01");
        recognition(17, b"NSR03");
        recognition(18, b"TEA01");
        // VDS at sector 32: partition, logical volume, terminator.
        let mut partition = udf_sector(5);
        partition[22..24].copy_from_slice(&0u16.to_le_bytes());
        partition[188..192].copy_from_slice(&40u32.to_le_bytes());
        partition[192..196].copy_from_slice(&200u32.to_le_bytes());
        sectors.push((32, partition));
        let mut lvd = udf_sector(6);
        lvd[212..216].copy_from_slice(&2048u32.to_le_bytes());
        lvd[268..272].copy_from_slice(&1u32.to_le_bytes());
        if metadata {
            lvd[272..276].copy_from_slice(&64u32.to_le_bytes());
            let map = &mut lvd[440..440 + 64];
            map[0] = 2;
            map[1] = 64;
            map[4] = 0;
            map[5..5 + 23].copy_from_slice(b"*UDF Metadata Partition");
            map[38..40].copy_from_slice(&0u16.to_le_bytes());
            map[40..44].copy_from_slice(&20u32.to_le_bytes());
        } else {
            lvd[272..276].copy_from_slice(&6u32.to_le_bytes());
            let map = &mut lvd[440..446];
            map[0] = 1;
            map[1] = 6;
            map[4..6].copy_from_slice(&0u16.to_le_bytes());
        }
        sectors.push((33, lvd));
        sectors.push((34, udf_sector(8)));
        let mut anchor = udf_sector(2);
        anchor[16..20].copy_from_slice(&(3u32 * 2048).to_le_bytes());
        anchor[20..24].copy_from_slice(&32u32.to_le_bytes());
        sectors.push((256, anchor));
        if metadata {
            // Metadata file FE at physical block 20 (sector
            // 60), extent covering physical blocks 21..31.
            let fe = udf_fe(5, 10 * 2048, 0, &udf_short_ad(10 * 2048, 21));
            sectors.push((60, fe));
        }
        let at = |block: usize| 40 + shift + block;
        sectors.push((at(0), fsd));
        sectors.push((at(1), udf_fe(4, root_dir.len() as u64, 0, &udf_short_ad(2048, 2))));
        let mut root_sector = root_dir.clone();
        root_sector.resize(2048, 0);
        sectors.push((at(2), root_sector));
        sectors.push((
            at(3),
            udf_fe(5, file_data.len() as u64, 0, &udf_short_ad(2048, 6)),
        ));
        sectors.push((at(4), udf_fe(4, sub_dir.len() as u64, 0, &udf_short_ad(2048, 7))));
        sectors.push((at(5), udf_fe(5, 5, 3, b"hello")));
        let mut data_sector = file_data.to_vec();
        data_sector.resize(2048, 0);
        sectors.push((at(6), data_sector));
        let mut sub_sector = sub_dir.clone();
        sub_sector.resize(2048, 0);
        sectors.push((at(7), sub_sector));
        sectors.push((
            at(8),
            udf_fe(5, inner_data.len() as u64, 0, &udf_short_ad(2048, 9)),
        ));
        let mut inner_sector = inner_data.to_vec();
        inner_sector.resize(2048, 0);
        sectors.push((at(9), inner_sector));
        iso_image(&sectors)
    }

    #[test]
    fn udf_physical_and_metadata_partitions() {
        for metadata in [false, true] {
            let image = udf_image(metadata);
            let path = temp_file(
                if metadata { "meta.udf" } else { "plain.udf" },
                &image,
            );
            assert_eq!(sniff(&path, &image[..8]), Some(Kind::Udf));
            let entries = list(&path, Kind::Udf).unwrap();
            let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(
                names,
                ["file.txt", "sub", "inline.txt", "sub/inner.txt"],
                "metadata={metadata}"
            );
            assert_eq!(copy_bytes(&path, Kind::Udf, 0).unwrap(), b"udf file contents here");
            assert_eq!(copy_bytes(&path, Kind::Udf, 2).unwrap(), b"hello");
            assert_eq!(copy_bytes(&path, Kind::Udf, 3).unwrap(), b"inner udf data");
            assert_eq!(test_all(&path, Kind::Udf).unwrap(), 3);
        }
    }

    #[test]
    fn forged_iso_udf_images_refuse() {
        // A multi-extent ISO file whose continuation record
        // names a different file is truncated, not two
        // entries; a second primary descriptor cannot
        // silently replace the first tree.
        let root = dir_sector(&[
            iso_record(&[0], 20, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
            iso_record(b"MULTI.BIN;1", 22, 3, 128, &[]),
            iso_record(b"OTHER.BIN;1", 23, 4, 0, &[]),
        ]);
        let image = iso_image(&[
            (16, iso_descriptor(1, 20, false)),
            (17, iso_descriptor(255, 0, false)),
            (20, root),
            (22, b"abc".to_vec()),
            (23, b"defg".to_vec()),
        ]);
        let path = temp_file("multi.iso", &image);
        assert!(list(&path, Kind::Iso).is_err());
        let image = iso_image(&[
            (16, iso_descriptor(1, 20, false)),
            (17, iso_descriptor(1, 20, false)),
            (18, iso_descriptor(255, 0, false)),
            (20, dir_sector(&[
                iso_record(&[0], 20, 2048, 2, &[]),
                iso_record(&[1], 20, 2048, 2, &[]),
                iso_record(b"FILE.TXT;1", 22, 5, 0, &[]),
            ])),
            (22, b"hello".to_vec()),
        ]);
        let path = temp_file("dup.iso", &image);
        assert!(list(&path, Kind::Iso).is_err());

        // UDF: an invalid entry name, a non-FID descriptor
        // in a directory, inline data past the entry, and
        // allocation descriptors short of the file size
        // all refuse instead of dropping or truncating.
        let base = udf_image(false);
        let find = |image: &[u8], needle: &[u8]| {
            image
                .windows(needle.len())
                .position(|w| w == needle)
                .unwrap()
        };
        let mut image = base.clone();
        let at = find(&image, b"file.txt");
        image[at] = b'/';
        let path = temp_file("slash.udf", &image);
        assert!(list(&path, Kind::Udf).is_err());
        let mut image = base.clone();
        let at = find(&image, b"file.txt") - 39;
        image[at..at + 2].copy_from_slice(&999u16.to_le_bytes());
        let path = temp_file("tag.udf", &image);
        assert!(list(&path, Kind::Udf).is_err());
        let mut image = base.clone();
        image[45 * 2048 + 56..45 * 2048 + 64]
            .copy_from_slice(&9999u64.to_le_bytes());
        let path = temp_file("inline.udf", &image);
        assert!(list(&path, Kind::Udf).is_err());
        let mut image = base;
        image[43 * 2048 + 176..43 * 2048 + 180]
            .copy_from_slice(&2u32.to_le_bytes());
        let path = temp_file("short.udf", &image);
        assert!(list(&path, Kind::Udf).is_err());
    }

    #[test]
    fn archive_end_and_plain_archive_measure_appended_data() {
        // CAB: the declared cabinet size is the end.
        let cab = build_cab(
            &[(0, vec![cab_block(b"cab payload", 11)])],
            &[("a.txt", 11, 0, 0)],
        );
        let path = temp_file("plain.cab", &cab);
        assert_eq!(archive_end(&path, Kind::Cab), Some(cab.len() as u64));
        assert!(plain_archive(&path, Kind::Cab));
        let appended = [cab.clone(), b"APPENDED-MARKER".to_vec()].concat();
        let path = temp_file("appended.cab", &appended);
        assert_eq!(archive_end(&path, Kind::Cab), Some(cab.len() as u64));
        assert!(!plain_archive(&path, Kind::Cab));

        // ISO: the declared volume space is the end; a
        // Joliet tree beside the primary is not plain.
        let root = dir_sector(&[
            iso_record(&[0], 20, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
            iso_record(b"A.TXT;1", 21, 5, 0, &[]),
        ]);
        let mut desc = iso_descriptor(1, 20, false);
        desc[80..84].copy_from_slice(&22u32.to_le_bytes());
        desc[84..88].copy_from_slice(&22u32.to_be_bytes());
        let image = iso_image(&[
            (16, desc),
            (17, iso_descriptor(255, 0, false)),
            (20, root),
            (21, b"hello".to_vec()),
        ]);
        let path = temp_file("plain.iso", &image);
        assert_eq!(
            archive_end(&path, Kind::Iso),
            Some(image.len() as u64)
        );
        assert!(plain_archive(&path, Kind::Iso));
        let appended =
            [image.clone(), b"APPENDED-MARKER".to_vec()].concat();
        let path = temp_file("appended.iso", &appended);
        assert_eq!(
            archive_end(&path, Kind::Iso),
            Some(image.len() as u64)
        );
        assert!(!plain_archive(&path, Kind::Iso));

        // UDF: the trailing anchor proves the end;
        // appended bytes move it and the end is unproven.
        let image = udf_image(false);
        let path = temp_file("plain.udf", &image);
        assert_eq!(
            archive_end(&path, Kind::Udf),
            Some(image.len() as u64)
        );
        assert!(plain_archive(&path, Kind::Udf));
        let appended =
            [image.clone(), b"APPENDED-MARKER".to_vec()].concat();
        let path = temp_file("appended.udf", &appended);
        assert_eq!(archive_end(&path, Kind::Udf), None);
        assert!(!plain_archive(&path, Kind::Udf));

        // A .Z stream carries no terminator or checksum,
        // so its end is unprovable and it is never plain;
        // the stream itself still decodes as a layer.
        let z = z_encode(b"hello z", 16, true, None);
        let path = temp_file("plain.Z", &z);
        assert_eq!(archive_end(&path, Kind::Z), None);
        assert!(!plain_archive(&path, Kind::Z));
        assert!(z_stream_decodes(&path, 0, z.len() as u64));
        assert!(!z_stream_decodes(&path, 0, 4));

        // A stream followed by junk still decodes as a
        // layer: the failure lands in the junk, after
        // the stream's own output.
        let z_junk = [
            z_encode(b"hello z layer, hello z layer", 16, true, None),
            b"\xff\xff\xff\xff".to_vec(),
        ]
        .concat();
        let path = temp_file("junk.Z", &z_junk);
        assert!(z_stream_decodes(&path, 0, z_junk.len() as u64));
    }

    #[test]
    fn udf_sector_aligned_append_and_supplementary_tree() {
        // Appending 255 whole sectors leaves the
        // original trailing anchor 256 sectors before
        // the new end; the described structures do not
        // account for the appended sectors, so the end
        // is unproven and the image is not plain. Zero
        // reserve sectors past the described image are
        // alignment and stay plain.
        let image = udf_image(false);
        let mut junked = image.clone();
        junked.resize(image.len() + 255 * 2048, 0);
        let marker = image.len() + 100 * 2048;
        junked[marker..marker + 15].copy_from_slice(b"APPENDED-MARKER");
        let path = temp_file("sector-appended.udf", &junked);
        assert_eq!(archive_end(&path, Kind::Udf), None);
        assert!(!plain_archive(&path, Kind::Udf));
        let mut padded = image.clone();
        padded.resize(image.len() + 255 * 2048, 0);
        let path = temp_file("sector-padded.udf", &padded);
        assert_eq!(
            archive_end(&path, Kind::Udf),
            Some(padded.len() as u64)
        );
        assert!(plain_archive(&path, Kind::Udf));

        // A supplementary descriptor without Joliet
        // escape sequences is still an alternate tree
        // the listing omits, as is a boot record.
        let root = dir_sector(&[
            iso_record(&[0], 20, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
            iso_record(b"A.TXT;1", 21, 5, 0, &[]),
        ]);
        for (label, extra) in [
            ("supplementary", iso_descriptor(2, 20, false)),
            ("boot", iso_descriptor(0, 20, false)),
        ] {
            let mut desc = iso_descriptor(1, 20, false);
            desc[80..84].copy_from_slice(&22u32.to_le_bytes());
            desc[84..88].copy_from_slice(&22u32.to_be_bytes());
            let mut extra = extra;
            extra[80..84].copy_from_slice(&22u32.to_le_bytes());
            extra[84..88].copy_from_slice(&22u32.to_be_bytes());
            let image = iso_image(&[
                (16, desc),
                (17, extra),
                (18, iso_descriptor(255, 0, false)),
                (20, root.clone()),
                (21, b"hello".to_vec()),
            ]);
            let path = temp_file("alternate.iso", &image);
            assert_eq!(
                alternate_tree(&path, Kind::Iso),
                Some(label),
                "{label}"
            );
            assert!(!plain_archive(&path, Kind::Iso), "{label}");
        }
    }

    #[test]
    fn legacy_first_entry_tiling_and_hybrid_variants() {
        // ARJ with no main header: the first header is a
        // file entry and must list and decode.
        let data = b"first entry payload";
        let mut arj = arj_header(
            "first.txt",
            0,
            0,
            0,
            data.len() as u32,
            data.len() as u32,
            crc32(data),
        );
        arj.extend_from_slice(data);
        let data2 = b"second";
        arj.extend_from_slice(&arj_header(
            "second.txt",
            0,
            0,
            0,
            data2.len() as u32,
            data2.len() as u32,
            crc32(data2),
        ));
        arj.extend_from_slice(data2);
        arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
        let path = temp_file("no-main.arj", &arj);
        let names: Vec<String> = list(&path, Kind::Arj)
            .unwrap()
            .iter()
            .map(|e| e.name.clone())
            .collect();
        assert_eq!(names, ["first.txt", "second.txt"]);
        assert_eq!(copy_bytes(&path, Kind::Arj, 0).unwrap(), data);
        assert!(plain_archive(&path, Kind::Arj));
        // The same archive without its end marker is
        // truncated, not plain.
        let path = temp_file("no-end.arj", &arj[..arj.len() - 4]);
        assert!(!plain_archive(&path, Kind::Arj));
        // A damaged extended-header CRC refuses.
        let mut bad_ext = arj_header_full(
            "x.txt",
            0,
            0,
            0,
            1,
            1,
            crc32(b"x"),
            0,
            0,
            b"extension",
        );
        let ext_crc_at = bad_ext.len() - 6;
        bad_ext[ext_crc_at] ^= 0xff;
        bad_ext.extend_from_slice(b"x");
        bad_ext.extend_from_slice(&[0x60, 0xea, 0, 0]);
        let path = temp_file("bad-ext.arj", &bad_ext);
        assert!(list(&path, Kind::Arj).is_err());

        // CAB with a junk gap between the file table and
        // the folder data lists, but is not plain: a
        // rebuild would drop the gap bytes. The gap is
        // inserted and every offset that names it is
        // shifted, so only the tiling is broken.
        let cab = build_cab(
            &[(0, vec![cab_block(b"cab payload", 11)])],
            &[("a.txt", 11, 0, 0)],
        );
        let path = temp_file("tile.cab", &cab);
        assert!(plain_archive(&path, Kind::Cab));
        let data_at = cab.len() - (8 + 11);
        let mut gapped = cab[..data_at].to_vec();
        gapped.extend_from_slice(b"JUNKJUNK");
        gapped.extend_from_slice(&cab[data_at..]);
        let declared = gapped.len() as u32;
        gapped[8..12].copy_from_slice(&declared.to_le_bytes());
        // Folder data offset is the first folder entry,
        // right after the 36-byte header.
        let folder_off = u32le(&gapped[36..40]) + 8;
        gapped[36..40].copy_from_slice(&folder_off.to_le_bytes());
        let path = temp_file("gapped.cab", &gapped);
        assert_eq!(list(&path, Kind::Cab).unwrap().len(), 1);
        assert!(!plain_archive(&path, Kind::Cab));
        // A cabinet whose entry runs past its folder
        // span is not plain either.
        let mut overrun = cab.clone();
        overrun[44..48].copy_from_slice(&999u32.to_le_bytes());
        let path = temp_file("overrun.cab", &overrun);
        assert!(!plain_archive(&path, Kind::Cab));

        // Hybrid ISO/UDF: the recognition sequence
        // behind the ISO terminator, and a partial
        // sequence with no BEA01 opener, are both an
        // alternate tree.
        let root = dir_sector(&[
            iso_record(&[0], 30, 2048, 2, &[]),
            iso_record(&[1], 30, 2048, 2, &[]),
            iso_record(b"A.TXT;1", 31, 5, 0, &[]),
        ]);
        let recognition = |id: &[u8; 5]| {
            let mut sector = vec![0u8; 2048];
            sector[1..6].copy_from_slice(id);
            sector[6] = 1;
            sector
        };
        let mut desc = iso_descriptor(1, 30, false);
        desc[80..84].copy_from_slice(&32u32.to_le_bytes());
        desc[84..88].copy_from_slice(&32u32.to_be_bytes());
        for (label, sectors) in [
            (
                "sequence behind terminator",
                vec![
                    (16, desc.clone()),
                    (17, iso_descriptor(255, 0, false)),
                    (18, recognition(b"BEA01")),
                    (19, recognition(b"NSR03")),
                    (20, recognition(b"TEA01")),
                ],
            ),
            (
                "partial sequence",
                vec![(16, desc.clone()), (17, recognition(b"NSR02"))],
            ),
            (
                "second descriptor run",
                vec![
                    (16, desc.clone()),
                    (17, iso_descriptor(255, 0, false)),
                    (18, iso_descriptor(1, 30, false)),
                ],
            ),
        ] {
            let mut sectors = sectors;
            sectors.push((30, root.clone()));
            sectors.push((31, b"hello".to_vec()));
            let image = iso_image(&sectors);
            let path = temp_file("hybrid.iso", &image);
            assert!(
                alternate_tree(&path, Kind::Iso).is_some(),
                "{label}"
            );
            assert!(!plain_archive(&path, Kind::Iso), "{label}");
        }

        // LZH without its terminator, and with junk
        // inside the basic header, is not plain; a
        // stored size mismatch refuses.
        let payload = b"lzh payload";
        let crc = crc16_lha_update(0, payload);
        let mut lzh = lzh_level0(
            b"-lh0-",
            "a.txt",
            payload,
            payload.len() as u32,
            crc,
        );
        let path = temp_file("no-term.lzh", &lzh);
        assert_eq!(list(&path, Kind::Lzh).unwrap().len(), 1);
        assert!(!plain_archive(&path, Kind::Lzh));
        lzh.push(0);
        let path = temp_file("plain.lzh", &lzh);
        assert!(plain_archive(&path, Kind::Lzh));
        let bad_size = lzh_level0(b"-lh0-", "a.txt", payload, 999, crc);
        let path = temp_file("bad-size.lzh", &bad_size);
        assert!(list(&path, Kind::Lzh).is_err());

        // UUE with a blank line inside the data decodes
        // but does not tile.
        let text = format!(
            "begin 644 a.txt\n{}\n{}\nend\n",
            uuencode(b"hello").trim_end(),
            uuencode(b"world").trim_end()
        );
        let path = temp_file("blank.uue", text.as_bytes());
        assert!(plain_archive(&path, Kind::Uue));
        let blanked = text.replacen("\n", "\n\n", 1);
        let path = temp_file("blanked.uue", blanked.as_bytes());
        assert_eq!(list(&path, Kind::Uue).unwrap().len(), 1);
        assert!(!plain_archive(&path, Kind::Uue));

        // ISO directory record whose endian halves
        // disagree, and nonzero directory padding,
        // refuse instead of listing one reader's tree.
        let mut bad_rec = iso_record(b"A.TXT;1", 21, 5, 0, &[]);
        bad_rec[6] ^= 0xff;
        let root = dir_sector(&[
            iso_record(&[0], 20, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
            bad_rec,
        ]);
        let image = iso_image(&[
            (16, iso_descriptor(1, 20, false)),
            (17, iso_descriptor(255, 0, false)),
            (20, root),
            (21, b"hello".to_vec()),
        ]);
        let path = temp_file("endian.iso", &image);
        assert!(list(&path, Kind::Iso).is_err());
    }

    #[test]
    fn compressed_trailing_junk_inside_declared_size_is_not_plain() {
        // Junk past a compressed stream's end but inside
        // the declared compressed size lists and extracts
        // cleanly, yet no entry accounts for it: the
        // archive is not plain, so a rebuild refuses or
        // reports incomplete instead of dropping it with
        // a success exit. Zero padding there is alignment
        // and stays plain.
        let payload = b"hello hello hello world, compressible payload";
        // CAB MSZIP block with junk after the deflate
        // stream, counted in the block's data size.
        let clean_block = mszip_block(payload, &[]);
        let clean_payload = clean_block[8..].to_vec();
        for (label, tail, plain) in [
            ("junk", b"JUNKJUNK".as_slice(), false),
            ("zero", b"\0\0\0\0".as_slice(), true),
        ] {
            let mut block_payload = clean_payload.clone();
            block_payload.extend_from_slice(tail);
            let cab = build_cab(
                &[(1, vec![cab_block(&block_payload, payload.len() as u16)])],
                &[("a.txt", payload.len() as u32, 0, 0)],
            );
            let path = temp_file(&format!("mszip-{label}.cab"), &cab);
            assert_eq!(copy_bytes(&path, Kind::Cab, 0).unwrap(), payload);
            assert_eq!(plain_archive(&path, Kind::Cab), plain, "cab {label}");
        }
        // ARJ method 1 with junk after the Huffman stream,
        // counted in the entry's compressed size.
        let symbols: Vec<(Option<u8>, usize, usize)> =
            payload.iter().map(|&b| (Some(b), 0, 0)).collect();
        let clean_comp = arj_encode(&symbols);
        for (label, tail, plain) in [
            ("junk", b"JUNKJUNK".as_slice(), false),
            ("zero", b"\0\0\0\0".as_slice(), true),
        ] {
            let mut comp = clean_comp.clone();
            comp.extend_from_slice(tail);
            let mut arj = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
            arj.extend_from_slice(&arj_header(
                "a.txt",
                1,
                0,
                0,
                comp.len() as u32,
                payload.len() as u32,
                crc32(payload),
            ));
            arj.extend_from_slice(&comp);
            arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
            let path = temp_file(&format!("method1-{label}.arj"), &arj);
            assert_eq!(copy_bytes(&path, Kind::Arj, 0).unwrap(), payload);
            assert_eq!(plain_archive(&path, Kind::Arj), plain, "arj {label}");
        }
        // An ARJ payload behind a stub larger than the
        // scan chunk is still found and listed; the stub
        // keeps it from being plain.
        {
            let mut arj = vec![0u8; (1 << 20) + 100];
            arj.extend_from_slice(&arj_header("test.arj", 0, 2, 0, 0, 0, 0));
            arj.extend_from_slice(&arj_header(
                "a.txt",
                0,
                0,
                0,
                payload.len() as u32,
                payload.len() as u32,
                crc32(payload),
            ));
            arj.extend_from_slice(payload);
            arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
            let path = temp_file("big-stub.arj", &arj);
            assert_eq!(copy_bytes(&path, Kind::Arj, 0).unwrap(), payload);
            assert!(!plain_archive(&path, Kind::Arj));
        }
        // LZH -lh5- with junk after the Huffman stream,
        // counted in the entry's compressed size.
        let clean_comp = lh5_encode(&symbols);
        for (label, tail, plain) in [
            ("junk", b"JUNKJUNK".as_slice(), false),
            ("zero", b"\0\0\0\0".as_slice(), true),
        ] {
            let mut comp = clean_comp.clone();
            comp.extend_from_slice(tail);
            let mut lzh = lzh_level0(
                b"-lh5-",
                "a.txt",
                &comp,
                payload.len() as u32,
                crc16_lha_update(0, payload),
            );
            lzh.push(0);
            let path = temp_file(&format!("lh5-{label}.lzh"), &lzh);
            assert_eq!(copy_bytes(&path, Kind::Lzh, 0).unwrap(), payload);
            assert_eq!(plain_archive(&path, Kind::Lzh), plain, "lzh {label}");
        }
    }

    #[test]
    fn legacy_tiling_unaccounted_ranges_are_not_plain() {
        // CAB reserve areas are bytes no entry accounts
        // for: nonzero header, folder, or data reserve
        // content is not plain, however cleanly the
        // cabinet lists. A folder span no entry covers,
        // a directory entry carrying data, and a stored
        // block longer than its uncompressed size are
        // the same dropped range in other shapes.
        let cab_with_reserve = |header_reserve: &[u8],
                                folder_reserve: &[u8],
                                data_reserve: &[u8]|
         -> Vec<u8> {
            let payload = b"cab payload";
            let coff_files = 36
                + 4
                + header_reserve.len()
                + 8
                + folder_reserve.len();
            let mut file_table = Vec::new();
            file_table.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            file_table.extend_from_slice(&0u32.to_le_bytes());
            file_table.extend_from_slice(&0u16.to_le_bytes());
            file_table.extend_from_slice(&0x5821u16.to_le_bytes());
            file_table.extend_from_slice(&0x4a21u16.to_le_bytes());
            file_table.extend_from_slice(&0x20u16.to_le_bytes());
            file_table.extend_from_slice(b"a.txt\0");
            let data_start = coff_files + file_table.len();
            let mut block = Vec::new();
            let mut covered = Vec::new();
            covered.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            covered.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            covered.extend_from_slice(data_reserve);
            covered.extend_from_slice(payload);
            block.extend_from_slice(&cab_checksum(&covered, 0).to_le_bytes());
            block.extend_from_slice(&covered);
            let mut out = Vec::new();
            out.extend_from_slice(b"MSCF");
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&(coff_files as u32).to_le_bytes());
            out.extend_from_slice(&[0; 4]);
            out.push(3);
            out.push(1);
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&0x0004u16.to_le_bytes());
            out.extend_from_slice(&0x1234u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&(header_reserve.len() as u16).to_le_bytes());
            out.push(folder_reserve.len() as u8);
            out.push(data_reserve.len() as u8);
            out.extend_from_slice(header_reserve);
            out.extend_from_slice(&(data_start as u32).to_le_bytes());
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(folder_reserve);
            out.extend_from_slice(&file_table);
            out.extend_from_slice(&block);
            let total = out.len() as u32;
            out[8..12].copy_from_slice(&total.to_le_bytes());
            out
        };
        for (label, cab) in [
            ("zero reserve", cab_with_reserve(&[0; 4], &[0; 2], &[0; 3])),
            ("header reserve", cab_with_reserve(b"JUNK", &[], &[])),
            ("folder reserve", cab_with_reserve(&[], b"JK", &[])),
            ("data reserve", cab_with_reserve(&[], &[], b"JNK")),
        ] {
            let path = temp_file("reserve.cab", &cab);
            assert_eq!(list(&path, Kind::Cab).unwrap().len(), 1, "{label}");
            assert_eq!(
                plain_archive(&path, Kind::Cab),
                label == "zero reserve",
                "{label}"
            );
        }
        let gap = build_cab(
            &[(0, vec![cab_block(b"cab payload", 11)])],
            &[("a.txt", 6, 0, 5)],
        );
        let path = temp_file("folder-gap.cab", &gap);
        assert!(!plain_archive(&path, Kind::Cab), "folder gap");
        let dir_data = build_cab(
            &[(0, vec![cab_block(b"cab payload", 11)])],
            &[("sub/", 11, 0, 0)],
        );
        let path = temp_file("dir-data.cab", &dir_data);
        assert!(!plain_archive(&path, Kind::Cab), "directory data");
        let stored_extra = build_cab(
            &[(0, vec![cab_block(b"cab payloadJUNK", 11)])],
            &[("a.txt", 11, 0, 0)],
        );
        let path = temp_file("stored-extra.cab", &stored_extra);
        assert!(!plain_archive(&path, Kind::Cab), "stored extra");

        // ARJ comment and label headers, extended
        // headers, header comments, and directory or
        // empty-entry data are content the entry list
        // does not carry.
        let data = b"arj payload";
        let plain_arj = |extra: Vec<u8>| -> Vec<u8> {
            let mut arj = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
            arj.extend_from_slice(&extra);
            arj.extend_from_slice(&arj_header(
                "a.txt",
                0,
                0,
                0,
                data.len() as u32,
                data.len() as u32,
                crc32(data),
            ));
            arj.extend_from_slice(data);
            arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
            arj
        };
        let path = temp_file("plain.arj", &plain_arj(Vec::new()));
        assert!(plain_archive(&path, Kind::Arj), "plain arj");
        for (label, extra) in [
            ("comment header", arj_header("note", 0, 2, 0, 4, 4, 0)),
            ("volume label", arj_header("label", 0, 4, 0, 4, 4, 0)),
            ("chapter label", arj_header("label", 0, 5, 0, 4, 4, 0)),
        ] {
            let mut extra = extra;
            extra.extend_from_slice(b"JUNK");
            let path = temp_file("extra.arj", &plain_arj(extra));
            assert_eq!(list(&path, Kind::Arj).unwrap().len(), 1, "{label}");
            assert!(!plain_archive(&path, Kind::Arj), "{label}");
        }
        let mut ext_entry = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
        ext_entry.extend_from_slice(&arj_header_full(
            "a.txt",
            0,
            0,
            0,
            data.len() as u32,
            data.len() as u32,
            crc32(data),
            0,
            0,
            b"extension payload",
        ));
        ext_entry.extend_from_slice(data);
        ext_entry.extend_from_slice(&[0x60, 0xea, 0, 0]);
        let path = temp_file("ext.arj", &ext_entry);
        assert_eq!(list(&path, Kind::Arj).unwrap().len(), 1);
        assert!(!plain_archive(&path, Kind::Arj), "extended header");
        // A comment after the entry name, a comment on
        // the main header, directory data, and data
        // behind a zero-size entry.
        let commented = |main: bool| -> Vec<u8> {
            let mut basic = vec![0u8; 30];
            basic[0] = 30;
            basic[6] = if main { 2 } else { 0 };
            if !main {
                basic[12..16]
                    .copy_from_slice(&(data.len() as u32).to_le_bytes());
                basic[16..20]
                    .copy_from_slice(&(data.len() as u32).to_le_bytes());
                basic[20..24].copy_from_slice(&crc32(data).to_le_bytes());
            }
            basic.extend_from_slice(b"a.txt\0comment payload\0");
            let mut out = vec![0x60, 0xea];
            out.extend_from_slice(&(basic.len() as u16).to_le_bytes());
            out.extend_from_slice(&basic);
            out.extend_from_slice(&crc32(&basic).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            if main {
                out.extend_from_slice(&arj_header(
                    "a.txt",
                    0,
                    0,
                    0,
                    data.len() as u32,
                    data.len() as u32,
                    crc32(data),
                ));
            }
            out.extend_from_slice(data);
            out.extend_from_slice(&[0x60, 0xea, 0, 0]);
            out
        };
        for (label, arj) in [
            ("entry comment", commented(false)),
            ("main comment", commented(true)),
        ] {
            let path = temp_file("comment.arj", &arj);
            assert_eq!(list(&path, Kind::Arj).unwrap().len(), 1, "{label}");
            assert!(!plain_archive(&path, Kind::Arj), "{label}");
        }
        let mut dir_arj = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
        dir_arj.extend_from_slice(&arj_header(
            "sub/",
            0,
            3,
            0,
            data.len() as u32,
            data.len() as u32,
            crc32(data),
        ));
        dir_arj.extend_from_slice(data);
        dir_arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
        let path = temp_file("dir.arj", &dir_arj);
        assert!(!plain_archive(&path, Kind::Arj), "directory data");
        let mut empty_arj = arj_header("test.arj", 0, 2, 0, 0, 0, 0);
        empty_arj.extend_from_slice(&arj_header("a.txt", 0, 0, 0, 4, 0, 0));
        empty_arj.extend_from_slice(b"JUNK");
        empty_arj.extend_from_slice(&[0x60, 0xea, 0, 0]);
        let path = temp_file("empty-data.arj", &empty_arj);
        assert!(!plain_archive(&path, Kind::Arj), "empty entry data");

        // LZH extended headers the reader does not
        // carry, duplicate or over-long known headers,
        // and directory or empty-entry data.
        let lzh_level1 = |exts: &[(u8, &[u8])], method: &[u8; 5], orig: u32| -> Vec<u8> {
            let mut ext = Vec::new();
            for (etype, payload) in exts {
                ext.extend_from_slice(&((payload.len() + 3) as u16).to_le_bytes());
                ext.push(*etype);
                ext.extend_from_slice(payload);
            }
            ext.extend_from_slice(&0u16.to_le_bytes());
            let name = "a.txt";
            let basic_total = 22 + name.len() + 2 + 1;
            let mut out = vec![0u8; basic_total];
            out[0] = (basic_total - 2) as u8;
            out[2..7].copy_from_slice(method);
            out[7..11]
                .copy_from_slice(&((data.len() + ext.len()) as u32).to_le_bytes());
            out[11..15].copy_from_slice(&orig.to_le_bytes());
            out[15..19].copy_from_slice(&1_700_000_000u32.to_le_bytes());
            out[20] = 1;
            out[21] = name.len() as u8;
            out[22..22 + name.len()].copy_from_slice(name.as_bytes());
            out[22 + name.len()..24 + name.len()]
                .copy_from_slice(&crc16_lha_update(0, data).to_le_bytes());
            out[24 + name.len()] = b'U';
            out[1] = out[2..].iter().fold(0u8, |a, &b| a.wrapping_add(b));
            out.extend_from_slice(&ext);
            out.extend_from_slice(data);
            out.push(0);
            out
        };
        for (label, lzh, plain) in [
            (
                "known ext",
                lzh_level1(&[(0x01, b"a.txt")], b"-lh0-", data.len() as u32),
                true,
            ),
            (
                "unknown ext",
                lzh_level1(
                    &[(0x01, b"a.txt"), (0x03, b"comment payload")],
                    b"-lh0-",
                    data.len() as u32,
                ),
                false,
            ),
            (
                "duplicate ext",
                lzh_level1(
                    &[(0x01, b"first.txt"), (0x01, b"a.txt")],
                    b"-lh0-",
                    data.len() as u32,
                ),
                false,
            ),
            (
                "over-long ext",
                lzh_level1(
                    &[(0x01, b"a.txt"), (0x54, b"\x00\x00\x00\x00JUNK")],
                    b"-lh0-",
                    data.len() as u32,
                ),
                false,
            ),
            (
                "directory data",
                lzh_level1(&[(0x01, b"sub/")], b"-lhd-", data.len() as u32),
                false,
            ),
            (
                "empty entry data",
                lzh_level1(&[(0x01, b"a.txt")], b"-lh5-", 0),
                false,
            ),
        ] {
            let path = temp_file("ext.lzh", &lzh);
            assert_eq!(list(&path, Kind::Lzh).unwrap().len(), 1, "{label}");
            assert_eq!(plain_archive(&path, Kind::Lzh), plain, "{label}");
        }

        // UUE tiling: whitespace, blank lines, and
        // ragged lines inside a base64 section, and
        // unused-bit or padding-space payload in a
        // plain section, decode but do not tile.
        for (label, text, plain) in [
            (
                "base64 plain",
                "begin-base64 644 a.txt\nQ2F0\n====\n",
                true,
            ),
            (
                "base64 blank",
                "begin-base64 644 a.txt\nQ2F0\n\n====\n",
                false,
            ),
            (
                "base64 spaces",
                "begin-base64 644 a.txt\nQ2 F0\n====\n",
                false,
            ),
            (
                "base64 ragged",
                "begin-base64 644 a.txt\nQ2\nF0\n====\n",
                false,
            ),
            (
                "base64 trailing",
                "begin-base64 644 a.txt\nQ2F0  \n====\n",
                false,
            ),
            ("plain plain", "begin 644 a.txt\n#0V%T\n`\nend\n", true),
            (
                "plain extra spaces",
                "begin 644 a.txt\n#0V%T   \n`\nend\n",
                false,
            ),
            // One byte in the line: the low bits of the
            // second encoded character and the last two
            // characters carry no data.
            (
                "plain unused bits",
                "begin 644 a.txt\n!0V%T\n`\nend\n",
                false,
            ),
        ] {
            let path = temp_file("tile.uue", text.as_bytes());
            assert_eq!(list(&path, Kind::Uue).unwrap().len(), 1, "{label}");
            assert_eq!(plain_archive(&path, Kind::Uue), plain, "{label}");
        }

        // ISO and UDF images: a nonzero sector no
        // descriptor, directory, or entry references
        // is content a rebuild drops, including a
        // second descriptor tree past the old scan
        // area or behind a run of terminators.
        let root = dir_sector(&[
            iso_record(&[0], 20, 2048, 2, &[]),
            iso_record(&[1], 20, 2048, 2, &[]),
            iso_record(b"A.TXT;1", 21, 5, 0, &[]),
        ]);
        let iso_with = |extra: &[(usize, Vec<u8>)], space: u32| -> Vec<u8> {
            let mut desc = iso_descriptor(1, 20, false);
            desc[80..84].copy_from_slice(&space.to_le_bytes());
            desc[84..88].copy_from_slice(&space.to_be_bytes());
            let mut sectors = vec![
                (16, desc),
                (17, iso_descriptor(255, 0, false)),
                (20, root.clone()),
                (21, b"hello".to_vec()),
            ];
            sectors.extend_from_slice(extra);
            let mut image = iso_image(&sectors);
            image.resize(space as usize * 2048, 0);
            image
        };
        let path = temp_file("plain.iso", &iso_with(&[], 22));
        assert!(plain_archive(&path, Kind::Iso), "plain iso");
        let path = temp_file(
            "gap-sector.iso",
            &iso_with(&[(19, b"UNREFERENCED".to_vec())], 22),
        );
        assert_eq!(list(&path, Kind::Iso).unwrap().len(), 1);
        assert!(!plain_archive(&path, Kind::Iso), "gap sector");
        let path = temp_file(
            "system-area.iso",
            &iso_with(&[(0, b"BOOT".to_vec())], 22),
        );
        assert!(!plain_archive(&path, Kind::Iso), "system area");
        let mut joliet = iso_descriptor(2, 20, true);
        joliet[80..84].copy_from_slice(&66u32.to_le_bytes());
        joliet[84..88].copy_from_slice(&66u32.to_be_bytes());
        let path = temp_file("far-tree.iso", &iso_with(&[(64, joliet)], 66));
        assert_eq!(list(&path, Kind::Iso).unwrap().len(), 1);
        assert!(!plain_archive(&path, Kind::Iso), "far second tree");
        // A descriptor sequence that runs past sector
        // 64 behind terminators still names its tree.
        let mut sectors: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut desc = iso_descriptor(1, 80, false);
        desc[80..84].copy_from_slice(&82u32.to_le_bytes());
        desc[84..88].copy_from_slice(&82u32.to_be_bytes());
        sectors.push((16, desc));
        for sector in 17..64 {
            sectors.push((sector, iso_descriptor(255, 0, false)));
        }
        let mut joliet = iso_descriptor(2, 80, true);
        joliet[80..84].copy_from_slice(&82u32.to_le_bytes());
        joliet[84..88].copy_from_slice(&82u32.to_be_bytes());
        sectors.push((64, joliet));
        sectors.push((65, iso_descriptor(255, 0, false)));
        let far_root = dir_sector(&[
            iso_record(&[0], 80, 2048, 2, &[]),
            iso_record(&[1], 80, 2048, 2, &[]),
            iso_record(b"A.TXT;1", 81, 5, 0, &[]),
        ]);
        sectors.push((80, far_root));
        sectors.push((81, b"hello".to_vec()));
        let path = temp_file("long-sequence.iso", &iso_image(&sectors));
        assert!(alternate_tree(&path, Kind::Iso).is_some());
        assert!(!plain_archive(&path, Kind::Iso), "long sequence");

        let image = udf_image(false);
        let path = temp_file("plain.udf", &image);
        assert!(plain_archive(&path, Kind::Udf), "plain udf");
        let mut gap = image.clone();
        gap[55 * 2048..55 * 2048 + 12].copy_from_slice(b"UNREFERENCED");
        let path = temp_file("gap-sector.udf", &gap);
        assert_eq!(list(&path, Kind::Udf).unwrap().len(), 4);
        assert!(!plain_archive(&path, Kind::Udf), "udf gap sector");
        let mut system = image;
        system[..4].copy_from_slice(b"BOOT");
        let path = temp_file("system-area.udf", &system);
        assert!(!plain_archive(&path, Kind::Udf), "udf system area");
    }
}
