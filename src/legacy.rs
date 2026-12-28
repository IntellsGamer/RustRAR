//! Unpack-only legacy archive formats: CAB, ARJ, LZH/LZ, UUE,
//! compress (.Z) and ISO 9660 (Joliet / Rock Ridge).
//!
//! These formats are read-only here, matching the original's
//! unpack-only support. Every parser is a real decoder; a
//! compression method we cannot decode (CAB Quantum, LZH
//! dynamic-Huffman -lh1-/-lh2-/-lh3-, ...) is a clear error,
//! never a silent empty success. Also hosts the Deflate64
//! decoder (ZIP method 9), which is not a legacy container but
//! shares the Huffman machinery.
//!
//! Wiring status: only Deflate64 is dispatched by the
//! application today. The CAB/ARJ/LZH/UUE/Z/ISO parsers below
//! (`sniff`/`list`/`copy_entry`/`test_all`) are implemented
//! modules, not supported application functionality: the
//! `Format` enum and `detect()` in main.rs do not route to
//! them, so those archives do not open in the GUI or CLI yet.
//! Do not describe them as supported until dispatch is wired
//! and interop-tested.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Cab,
    Arj,
    Lzh,
    Uue,
    Z,
    Iso,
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
    bad(format!("corrupt {} archive: {what}", kind.label()))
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
    counts: [u16; 16],
    symbols: Vec<u16>,
    single: Option<u16>,
}

impl Huffman {
    fn from_lengths(lengths: &[u8]) -> io::Result<Self> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err(bad("Huffman code length over 15"));
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        // Over-subscription check (incomplete trees are tolerated:
        // LZH/LZX encoders emit them).
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(bad("over-subscribed Huffman tree"));
            }
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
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
        Self { counts: [0; 16], symbols: Vec::new(), single: Some(sym) }
    }

    fn decode(&self, next_bit: &mut dyn FnMut() -> io::Result<u32>) -> io::Result<u16> {
        if let Some(sym) = self.single {
            return Ok(sym);
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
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
}

impl<R: Read> BitReaderMsb<R> {
    fn new(inner: R) -> Self {
        Self { inner, buf: 0, bits: 0, eof: false }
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
/// little-endian words.
struct BitReaderLzx<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    bits: u32,
}

impl<'a> BitReaderLzx<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, buf: 0, bits: 0 }
    }
    fn fill(&mut self) {
        while self.bits <= 16 {
            let lo = self.data.get(self.pos).copied().unwrap_or(0) as u32;
            let hi = self.data.get(self.pos + 1).copied().unwrap_or(0) as u32;
            self.pos += 2;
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
    /// LZX blocks are byte aligned this way).
    fn align16(&mut self) {
        let drop = self.bits % 16;
        self.buf <<= drop;
        self.bits -= drop;
        // Any whole buffered words belong to the raw data: step
        // the byte position back over them.
        self.pos -= (self.bits / 8) as usize;
        self.buf = 0;
        self.bits = 0;
    }
    fn read_raw(&mut self, out: &mut [u8]) -> io::Result<()> {
        debug_assert_eq!(self.bits, 0);
        if self.pos + out.len() > self.data.len() {
            return Err(bad("truncated LZX uncompressed block"));
        }
        out.copy_from_slice(&self.data[self.pos..self.pos + out.len()]);
        self.pos += out.len();
        if out.len() % 2 == 1 {
            self.pos += 1; // padded to an even boundary
        }
        Ok(())
    }
    fn exhausted(&self) -> bool {
        self.pos >= self.data.len() + 2 && self.bits == 0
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
}

impl<R: Read> BitReaderLsb<R> {
    fn new(inner: R) -> Self {
        Self { inner, buf: 0, cnt: 0 }
    }
    fn bits(&mut self, n: u32) -> io::Result<u32> {
        while self.cnt < n {
            let mut b = [0u8; 1];
            if self.inner.read(&mut b)? == 0 {
                return Err(bad("truncated Deflate64 stream"));
            }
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
            done += self.inner.read(&mut out[done..])?;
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

fn is_iso(path: &Path) -> bool {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut buf = [0u8; 6];
    read_at(&mut f, 32768, &mut buf).is_ok()
        && matches!(buf[0], 0 | 1 | 2 | 3 | 255)
        && &buf[1..6] == b"CD001"
}

// ---- dispatch ----

pub fn list(path: &Path, kind: Kind) -> io::Result<Vec<LegacyEntry>> {
    Ok(parse(path, kind)?.into_iter().map(|e| e.info).collect())
}

/// Decode entry `index` to `out`, verifying size and checksum
/// where the format stores one. Returns bytes written.
pub fn copy_entry(path: &Path, kind: Kind, index: usize, out: &mut dyn Write) -> io::Result<u64> {
    let entries = parse(path, kind)?;
    let entry = entries
        .get(index)
        .ok_or_else(|| bad(format!("entry index {index} out of range")))?;
    if entry.info.is_dir {
        return Err(bad(format!("entry {} is a directory", entry.info.name)));
    }
    copy_parsed(path, kind, entry, out)
}

/// Test every file entry (full decode + checksum). Returns the
/// number of files tested.
pub fn test_all(path: &Path, kind: Kind) -> io::Result<usize> {
    let entries = parse(path, kind)?;
    let mut files = 0;
    for entry in &entries {
        if entry.info.is_dir {
            continue;
        }
        files += 1;
        copy_parsed(path, kind, entry, &mut io::sink())
            .map_err(|e| bad(format!("{}: {e}", entry.info.name)))?;
    }
    Ok(files)
}

struct Parsed {
    info: LegacyEntry,
    data: DataRef,
}

enum DataRef {
    Cab { folder: Option<usize>, offset: u64 },
    Arj { offset: u64, comp: u64, method: u8, garbled: bool, volume: bool },
    Lzh { offset: u64, comp: u64, method: [u8; 5], crc16: Option<u16> },
    Uue { start: u64, end: u64, base64: bool },
    Z,
    Iso { extents: Vec<(u64, u64)> },
}

fn parse(path: &Path, kind: Kind) -> io::Result<Vec<Parsed>> {
    match kind {
        Kind::Cab => cab_parse(path).map(|c| c.entries),
        Kind::Arj => arj_parse(path),
        Kind::Lzh => lzh_parse(path),
        Kind::Uue => uue_parse(path),
        Kind::Z => z_parse(path),
        Kind::Iso => iso_parse(path),
    }
}

fn copy_parsed(path: &Path, kind: Kind, entry: &Parsed, out: &mut dyn Write) -> io::Result<u64> {
    // Symlink entries (ISO Rock Ridge) carry their target as data.
    if let Some(target) = &entry.info.link_target {
        out.write_all(target.as_bytes())?;
        return Ok(target.len() as u64);
    }
    let written = match (&entry.data, kind) {
        (DataRef::Cab { folder, offset }, _) => {
            let folder = folder.ok_or_else(|| {
                bad(format!(
                    "{} is continued in another cabinet part; multi-cabinet sets are not supported",
                    entry.info.name
                ))
            })?;
            cab_copy(path, folder, *offset, entry.info.size, out)?
        }
        (DataRef::Arj { .. }, _) => arj_copy(path, entry, out)?,
        (DataRef::Lzh { .. }, _) => lzh_copy(path, entry, out)?,
        (DataRef::Uue { start, end, base64 }, _) => uue_copy(path, *start, *end, *base64, out)?,
        (DataRef::Z, _) => {
            let mut reader = z_reader(path)?;
            io::copy(&mut reader, out)?
        }
        (DataRef::Iso { extents }, _) => {
            let mut file = File::open(path)?;
            let mut total = 0u64;
            for &(off, size) in extents {
                file.seek(SeekFrom::Start(off))?;
                total += io::copy(&mut Read::by_ref(&mut file).take(size), out)?;
            }
            total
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

struct Cab {
    folders: Vec<CabFolder>,
    entries: Vec<Parsed>,
    data_reserve: usize,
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

fn cab_parse(path: &Path) -> io::Result<Cab> {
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
    if flags & 0x0004 != 0 {
        let mut reserve = [0u8; 4];
        read_at(&mut file, pos, &mut reserve)?;
        let header_reserve = u16le(&reserve[0..2]) as u64;
        folder_reserve = reserve[2] as usize;
        data_reserve = reserve[3] as usize;
        pos += 4 + header_reserve;
    }
    if flags & 0x0001 != 0 {
        cab_read_cstring(&mut file, &mut pos)?; // previous cabinet
        cab_read_cstring(&mut file, &mut pos)?; // previous disk
    }
    if flags & 0x0002 != 0 {
        cab_read_cstring(&mut file, &mut pos)?; // next cabinet
        cab_read_cstring(&mut file, &mut pos)?; // next disk
    }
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
        let folder = match i_folder {
            0xFFFD | 0xFFFE | 0xFFFF => None, // continued across cabinets
            i if (i as usize) < folders.len() => Some(i as usize),
            i => {
                return Err(corrupt(
                    Kind::Cab,
                    &format!("file references missing folder {i}"),
                ))
            }
        };
        entries.push(Parsed {
            info,
            data: DataRef::Cab { folder, offset: folder_offset },
        });
    }
    let _ = file_len;
    if entries.is_empty() {
        return Err(corrupt(Kind::Cab, "no entries found"));
    }
    Ok(Cab { folders, entries, data_reserve })
}

/// Read one folder's CFDATA blocks: (compressed payload, uncompressed size).
fn cab_blocks(path: &Path, cab: &Cab, folder: &CabFolder) -> io::Result<Vec<(Vec<u8>, u16)>> {
    let mut file = File::open(path)?;
    let mut pos = folder.data_offset;
    let mut blocks = Vec::new();
    for _ in 0..folder.blocks {
        let mut dh = [0u8; 8];
        read_at(&mut file, pos, &mut dh)
            .map_err(|_| corrupt(Kind::Cab, "truncated data block header"))?;
        let csum = u32le(&dh[0..4]);
        let cb_data = u16le(&dh[4..6]) as usize;
        let cb_uncomp = u16le(&dh[6..8]);
        let mut payload = vec![0u8; cab.data_reserve + cb_data];
        read_at(&mut file, pos + 8, &mut payload)
            .map_err(|_| corrupt(Kind::Cab, "truncated data block"))?;
        if csum != 0 {
            // Checksum covers cbData..end of block.
            let mut covered = Vec::with_capacity(4 + payload.len());
            covered.extend_from_slice(&dh[4..8]);
            covered.extend_from_slice(&payload);
            if cab_checksum(&covered, 0) != csum {
                return Err(corrupt(Kind::Cab, "data block checksum mismatch"));
            }
        }
        blocks.push((payload[cab.data_reserve..].to_vec(), cb_uncomp));
        pos += 8 + payload.len() as u64;
    }
    Ok(blocks)
}

fn cab_copy(
    path: &Path,
    folder_index: usize,
    offset: u64,
    size: u64,
    out: &mut dyn Write,
) -> io::Result<u64> {
    let cab = cab_parse(path)?;
    let folder = &cab.folders[folder_index];
    let blocks = cab_blocks(path, &cab, folder)?;
    let total_uncomp: u64 = blocks.iter().map(|(_, n)| *n as u64).sum();
    if offset + size > total_uncomp {
        return Err(corrupt(Kind::Cab, "file extends past end of its folder"));
    }
    let mut sink = SkipTake::new(out, offset, size);
    let compression = folder.compression;
    match compression & 0x000f {
        0 => {
            for (payload, cb_uncomp) in &blocks {
                if payload.len() < *cb_uncomp as usize {
                    return Err(corrupt(Kind::Cab, "stored block shorter than declared"));
                }
                sink.write_all(&payload[..*cb_uncomp as usize])?;
            }
        }
        1 => {
            // MSZIP: each block is 'CK' + raw deflate; the 32 KiB
            // dictionary carries over between blocks in a folder.
            let mut history: Vec<u8> = Vec::new();
            for (payload, cb_uncomp) in &blocks {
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
                    .take(*cb_uncomp as u64 + 1)
                    .read_to_end(&mut chunk)
                    .map_err(|e| corrupt(Kind::Cab, &format!("MSZIP deflate error: {e}")))?;
                if chunk.len() != *cb_uncomp as usize {
                    return Err(corrupt(Kind::Cab, "MSZIP block size mismatch"));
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
            let stream: Vec<u8> = blocks.iter().flat_map(|(p, _)| p.iter().copied()).collect();
            lzx_decompress(&stream, window_bits, total_uncomp, &mut sink)?;
        }
        2 => {
            return Err(bad(
                "CAB Quantum compression is not supported (stored, MSZIP and LZX are)",
            ))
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

// ---- LZX (CAB) ----

const LZX_POSITION_SLOTS: [usize; 7] = [30, 32, 34, 36, 38, 42, 50];
const LZX_EXTRA_BITS: [u32; 50] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
];

fn lzx_read_lengths(
    br: &mut BitReaderLzx,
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

fn lzx_decompress(
    stream: &[u8],
    window_bits: u32,
    expected: u64,
    out: &mut dyn Write,
) -> io::Result<()> {
    let slots = LZX_POSITION_SLOTS[(window_bits - 15) as usize];
    let main_symbols = 256 + slots * 8;
    let mut position_base = [0u32; 50];
    for i in 1..50 {
        position_base[i] = position_base[i - 1] + (1u32 << LZX_EXTRA_BITS[i - 1]);
    }
    let mut br = BitReaderLzx::new(stream);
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
                    br.read_raw(&mut buf[..n])?;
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
    Ok(())
}

// ---- ARJ ----

/// Offset of the first ARJ header, searching past a possible
/// self-extracting prefix. A candidate must have a sane basic
/// header size and a matching header CRC.
fn arj_offset(path: &Path) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    let mut data = vec![0u8; 1 << 20];
    let n = file.read(&mut data).ok()?;
    data.truncate(n);
    let mut i = 0;
    while i + 4 <= data.len() {
        if data[i] == 0x60 && data[i + 1] == 0xea {
            let basic_size = u16le(&data[i + 2..i + 4]) as usize;
            if (30..=2600).contains(&basic_size)
                && i + 4 + basic_size + 4 <= data.len()
                && crc32(&data[i + 4..i + 4 + basic_size])
                    == u32le(&data[i + 4 + basic_size..i + 8 + basic_size])
            {
                return Some(i as u64);
            }
        }
        i += 1;
    }
    None
}

fn arj_parse(path: &Path) -> io::Result<Vec<Parsed>> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut pos = arj_offset(path)
        .ok_or_else(|| corrupt(Kind::Arj, "no ARJ header found"))?;
    let mut entries = Vec::new();
    let mut first = true;
    loop {
        let mut magic = [0u8; 4];
        if read_at(&mut file, pos, &mut magic).is_err() {
            if first {
                return Err(corrupt(Kind::Arj, "truncated header"));
            }
            break; // EOF where the end marker should be: tolerated
        }
        if magic[0] != 0x60 || magic[1] != 0xea {
            return Err(corrupt(Kind::Arj, "bad header magic"));
        }
        let basic_size = u16le(&magic[2..4]) as usize;
        if basic_size == 0 {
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
        // Extended headers: size, data, CRC; zero size ends.
        loop {
            let mut ext = [0u8; 2];
            read_at(&mut file, data_pos, &mut ext)
                .map_err(|_| corrupt(Kind::Arj, "truncated extended header"))?;
            let ext_size = u16le(&ext) as u64;
            data_pos += 2;
            if ext_size == 0 {
                break;
            }
            data_pos += ext_size + 4;
            if data_pos > file_len {
                return Err(corrupt(Kind::Arj, "extended header past end of file"));
            }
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
        if first {
            first = false; // main header: archive name/comment only
        } else if file_type == 4 || file_type == 5 {
            // volume / chapter label: not a file entry
        } else if file_type == 2 {
            // comment header: not a file entry
        } else {
            let name_start = first_hdr_size.min(basic_size);
            let name_bytes = &basic[name_start..];
            let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
            let name = decode_name(&name_bytes[..name_end]).replace('\\', "/");
            let is_dir = file_type == 3 || name.ends_with('/');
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
            entries.push(Parsed {
                info,
                data: DataRef::Arj {
                    offset: data_pos,
                    comp: comp_size,
                    method,
                    garbled: flags & 0x01 != 0,
                    volume: flags & 0x02 != 0,
                },
            });
        }
        if data_pos + comp_size > file_len {
            return Err(corrupt(Kind::Arj, "entry data past end of file"));
        }
        pos = data_pos + comp_size;
    }
    if entries.is_empty() {
        return Err(corrupt(Kind::Arj, "no entries found"));
    }
    Ok(entries)
}

fn arj_copy(path: &Path, entry: &Parsed, out: &mut dyn Write) -> io::Result<u64> {
    let DataRef::Arj { offset, comp, method, garbled, volume } = entry.data else {
        return Err(bad("internal error: ARJ entry expected"));
    };
    if garbled {
        return Err(bad(format!(
            "{} is password-encrypted (ARJ garbled); decryption is not supported",
            entry.info.name
        )));
    }
    if volume {
        return Err(bad(format!(
            "{} continues in another ARJ volume; multi-volume ARJ is not supported",
            entry.info.name
        )));
    }
    if entry.info.size == 0 {
        return Ok(0);
    }
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let reader = file.take(comp);
    let mut crc = Crc32::new();
    let mut total = 0u64;
    let mut write_chunk = |chunk: &[u8], out: &mut dyn Write| -> io::Result<()> {
        crc.update(chunk);
        out.write_all(chunk)?;
        total += chunk.len() as u64;
        Ok(())
    };
    match method {
        0 => {
            if comp != entry.info.size {
                return Err(corrupt(Kind::Arj, "stored entry size mismatch"));
            }
            let mut reader = reader;
            let mut buf = [0u8; 65536];
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                write_chunk(&buf[..n], out)?;
            }
        }
        // Methods 1-4 share the static-Huffman LZSS coding
        // (510 character/length symbols, 17 position symbols,
        // 64 KiB dictionary, space-filled); they differ in
        // encoder search effort and effective window, neither
        // of which changes the bitstream grammar. Decoding
        // with the full 64 KiB window is exact for the smaller
        // method-4 window too: the encoder never references
        // past its own window, and the space-filled prefix
        // reads identically at any window size.
        1..=4 => {
            static_huffman_decode(reader, Kind::Arj, 16, entry.info.size, &mut |chunk| {
                write_chunk(chunk, out)
            })?;
        }
        _ => {
            return Err(bad(format!(
                "ARJ compression method {method} for {} is not supported (stored method 0 and methods 1-4 are)",
                entry.info.name
            )))
        }
    }
    if let Some(expected) = entry.info.crc {
        if crc.finish() != expected {
            return Err(corrupt(Kind::Arj, &format!("CRC mismatch for {}", entry.info.name)));
        }
    }
    Ok(total)
}

// ---- LZH ----

fn lzh_parse(path: &Path) -> io::Result<Vec<Parsed>> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut pos = 0u64;
    let mut entries = Vec::new();
    loop {
        if pos >= file_len {
            break;
        }
        let mut first = [0u8; 1];
        read_at(&mut file, pos, &mut first)?;
        if first[0] == 0 {
            break; // archive terminator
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
                if level == 1 {
                    // Extended headers follow the basic header
                    // (rest..basic_total holds the OS id byte).
                    let (ext, ext_name, ext_dir, ext_crc, ext_mtime, ext_mode) =
                        lzh_ext_headers(&mut file, pos + basic_total, file_len, None)?;
                    ext_total = ext;
                    if let Some(n) = ext_name {
                        name = n;
                    }
                    if let Some(d) = ext_dir {
                        name = format!("{}/{}", d.trim_end_matches('/'), name);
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
                let _ = rest;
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
                // Extended headers fill the rest of the header;
                // the chain is bounded by the header size.
                let (ext, ext_name, ext_dir, _c, ext_mtime, ext_mode) =
                    lzh_ext_headers(&mut file, pos + 24, pos + total, Some(total - 24))?;
                ext_total = ext;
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
        let is_dir = &method == b"-lhd-" || name.ends_with('/');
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
    Ok(entries)
}

/// Parse an extended-header chain. Returns (total bytes consumed
/// including the terminating zero size, filename, dirname, crc16,
/// mtime, mode). `bounded` is the chain's byte budget (level 2).
#[allow(clippy::type_complexity)]
fn lzh_ext_headers(
    file: &mut File,
    start: u64,
    limit: u64,
    bounded: Option<u64>,
) -> io::Result<(u64, Option<String>, Option<String>, Option<u16>, Option<i64>, Option<u32>)> {
    let mut pos = start;
    let (mut name, mut dir, mut crc, mut mtime, mut mode) = (None, None, None, None, None);
    loop {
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
        match etype {
            0x01 => name = Some(decode_name(data)),
            0x02 => dir = Some(decode_name(data).replace('\u{ff}', "/")),
            0x00 => {
                // Common header: optional CRC16 of the file data.
                if data.len() >= 2 {
                    crc = Some(u16le(&data[0..2]));
                }
            }
            0x50 if data.len() >= 2 => {
                mode = Some(0o100000 | (u16le(&data[0..2]) as u32 & 0o7777));
            }
            0x54 if data.len() >= 4 => mtime = Some(u32le(&data[0..4]) as i64),
            _ => {}
        }
        if let Some(budget) = bounded {
            if pos - start > budget {
                return Err(corrupt(Kind::Lzh, "extended headers overflow header"));
            }
        }
    }
    Ok((pos - start, name, dir, crc, mtime, mode))
}

fn lzh_copy(path: &Path, entry: &Parsed, out: &mut dyn Write) -> io::Result<u64> {
    let DataRef::Lzh { offset, comp, method, crc16 } = entry.data else {
        return Err(bad("internal error: LZH entry expected"));
    };
    let method_str = String::from_utf8_lossy(&method).into_owned();
    let mut file = File::open(path)?;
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
    match &method {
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
            })?;
        }
        b"-lhd-" => return Ok(0),
        _ => {
            return Err(bad(format!(
                "LZH method {method_str} for {} is not supported (stored -lh0- and static-Huffman -lh4- to -lh7- are)",
                entry.info.name
            )))
        }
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
) -> io::Result<()> {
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
    Ok(())
}

// ---- UUE ----

/// Parse a "begin <octal mode> <name>" / "begin-base64 ..." line.
fn uue_parse_begin(line: &[u8]) -> Option<(u32, String, bool)> {
    let text = std::str::from_utf8(line).ok()?.trim_end();
    let (rest, base64) = if let Some(r) = text.strip_prefix("begin-base64 ") {
        (r, true)
    } else if let Some(r) = text.strip_prefix("begin ") {
        (r, false)
    } else {
        return None;
    };
    let (mode_str, name) = rest.split_once(char::is_whitespace)?;
    if mode_str.is_empty()
        || mode_str.len() > 4
        || !mode_str.bytes().all(|b| (b'0'..=b'7').contains(&b))
    {
        return None;
    }
    let mode = u32::from_str_radix(mode_str, 8).ok()?;
    let name = name.trim().trim_matches('"').to_string();
    if name.is_empty() {
        return None;
    }
    Some((mode, name, base64))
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

fn uue_parse(path: &Path) -> io::Result<Vec<Parsed>> {
    let data = std::fs::read(path)?;
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let line_end = data[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| pos + i)
            .unwrap_or(data.len());
        let line = &data[pos..line_end];
        if let Some((mode, name, base64)) = uue_parse_begin(line) {
            let data_start = (line_end + 1).min(data.len());
            // Find the terminator line and measure decoded size.
            let mut scan = data_start;
            let mut size = 0u64;
            let mut data_end = None;
            while scan < data.len() {
                let end = data[scan..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|i| scan + i)
                    .unwrap_or(data.len());
                let l = &data[scan..end];
                let l = if l.last() == Some(&b'\r') { &l[..l.len() - 1] } else { l };
                if base64 {
                    if l == b"====" {
                        data_end = Some(scan);
                        break;
                    }
                    // Exact size is measured by decoding below.
                    let _ = l;
                } else {
                    if l == b"end" {
                        data_end = Some(scan);
                        break;
                    }
                    if !l.is_empty() {
                        let count = ((l[0].wrapping_sub(32)) & 63) as u64;
                        if count > 45 {
                            return Err(corrupt(Kind::Uue, "line length over 45"));
                        }
                        size += count;
                    }
                }
                scan = end + 1;
            }
            let data_end = data_end
                .ok_or_else(|| corrupt(Kind::Uue, "missing end marker"))?;
            if base64 {
                // Exact size via a decode count (padding aware).
                let mut sink = io::sink();
                size = uue_copy(path, data_start as u64, data_end as u64, true, &mut sink)?;
            }
            let name = name.replace('\\', "/");
            let mut info = LegacyEntry::file(name, size);
            info.mode = 0o100000 | (mode & 0o7777);
            info.packed = Some((data_end - data_start) as u64);
            entries.push(Parsed {
                info,
                data: DataRef::Uue {
                    start: data_start as u64,
                    end: data_end as u64,
                    base64,
                },
            });
            pos = data_end;
        } else {
            pos = line_end + 1;
        }
    }
    if entries.is_empty() {
        return Err(corrupt(Kind::Uue, "no begin line found"));
    }
    Ok(entries)
}

fn uue_copy(
    path: &Path,
    start: u64,
    end: u64,
    base64: bool,
    out: &mut dyn Write,
) -> io::Result<u64> {
    let data = std::fs::read(path)?;
    let section = data
        .get(start as usize..end as usize)
        .ok_or_else(|| corrupt(Kind::Uue, "data section out of range"))?;
    let mut total = 0u64;
    if base64 {
        let mut acc: u32 = 0;
        let mut acc_bits = 0u32;
        for &b in section {
            let value = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' | b'\n' | b'\r' | b' ' | b'\t' => continue,
                _ => return Err(corrupt(Kind::Uue, "invalid base64 character")),
            };
            acc = (acc << 6) | value as u32;
            acc_bits += 6;
            if acc_bits >= 8 {
                acc_bits -= 8;
                out.write_all(&[(acc >> acc_bits) as u8])?;
                total += 1;
            }
        }
        return Ok(total);
    }
    for line in section.split(|&b| b == b'\n') {
        let line = if line.last() == Some(&b'\r') { &line[..line.len() - 1] } else { line };
        if line.is_empty() {
            continue;
        }
        let count = ((line[0].wrapping_sub(32)) & 63) as usize;
        if count == 0 {
            continue; // zero-length line before "end"
        }
        if count > 45 {
            return Err(corrupt(Kind::Uue, "line length over 45"));
        }
        let encoded = &line[1..];
        let mut produced = 0usize;
        let mut i = 0;
        while produced < count {
            let mut vals = [0u8; 4];
            for (j, slot) in vals.iter_mut().enumerate() {
                let c = encoded.get(i + j).copied().unwrap_or(b' ');
                if !(32..=96).contains(&c) {
                    return Err(corrupt(Kind::Uue, "invalid uuencoded character"));
                }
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
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut primary: Option<(u64, u64, u64)> = None; // block size, root extent, root size
    let mut joliet: Option<(u64, u64, u64)> = None;
    for sector in 16..64u64 {
        let mut desc = [0u8; 2048];
        if read_at(&mut file, sector * 2048, &mut desc).is_err() {
            break;
        }
        if &desc[1..6] != b"CD001" {
            break;
        }
        let block_size = u16le(&desc[128..130]) as u64;
        let root = &desc[156..156 + 34];
        let root_extent = u32le(&root[2..6]) as u64;
        let root_size = u32le(&root[10..14]) as u64;
        match desc[0] {
            1 => primary = Some((block_size, root_extent, root_size)),
            2 => {
                // Joliet escape sequences %/@, %/C, %/E.
                let esc = &desc[88..120];
                if esc.windows(3).any(|w| w == b"%/@" || w == b"%/C" || w == b"%/E") {
                    joliet = Some((block_size, root_extent, root_size));
                }
            }
            255 => break,
            _ => {}
        }
    }
    let (block_size, root_extent, root_size, use_joliet) = match (joliet, primary) {
        (Some((b, e, s)), _) => (b, e, s, true),
        (None, Some((b, e, s))) => (b, e, s, false),
        (None, None) => return Err(corrupt(Kind::Iso, "no primary volume descriptor")),
    };
    if block_size == 0 || !block_size.is_power_of_two() {
        return Err(corrupt(Kind::Iso, "invalid logical block size"));
    }
    let mut entries = Vec::new();
    let mut visited: HashSet<u64> = HashSet::new();
    iso_walk(
        &mut file,
        file_len,
        block_size,
        use_joliet,
        IsoDir { extent: root_extent, size: root_size, path: String::new() },
        0,
        &mut visited,
        &mut entries,
    )?;
    if entries.is_empty() {
        return Err(corrupt(Kind::Iso, "no entries found"));
    }
    Ok(entries)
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
            // Padding to the next logical block boundary.
            pos = (pos / block_size as usize + 1) * block_size as usize;
            continue;
        }
        if record_len < 34 || pos + record_len > data.len() {
            return Err(corrupt(Kind::Iso, "invalid directory record length"));
        }
        let rec = &data[pos..pos + record_len];
        pos += record_len;
        let extent = u32le(&rec[2..6]) as u64;
        let size = u32le(&rec[10..14]) as u64;
        let flags = rec[25];
        let is_dir = flags & 2 != 0;
        let multi = flags & 128 != 0;
        if rec[26] != 0 || rec[27] != 0 {
            return Err(bad("interleaved ISO 9660 files are not supported"));
        }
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
                let (rr_name, rr_mode, rr_link) =
                    iso_rock_ridge(file, block_size, &rec[su_start..], 0)?;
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
        if name.is_empty() || name.contains('/') {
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
            let mut info = LegacyEntry::file(full.clone(), 0);
            info.is_dir = true;
            info.mtime = mtime;
            info.mode = mode;
            entries.push(Parsed { info, data: DataRef::Iso { extents: Vec::new() } });
            subdirs.push(IsoDir { extent, size, path: full });
            continuing = None;
        } else if let Some((prev_name, idx)) = &continuing {
            if *prev_name == full {
                // Next extent of the same multi-extent file.
                if extent * block_size + size > file_len {
                    return Err(corrupt(Kind::Iso, "file extent past end of image"));
                }
                entries[*idx].info.size += size;
                if let DataRef::Iso { extents } = &mut entries[*idx].data {
                    extents.push((extent * block_size, size));
                }
                if !multi {
                    continuing = None;
                }
                continue;
            }
            continuing = None;
            iso_push_file(entries, full, size, extent, block_size, file_len, mtime, mode, link_target, multi, &mut continuing)?;
        } else {
            iso_push_file(entries, full, size, extent, block_size, file_len, mtime, mode, link_target, multi, &mut continuing)?;
        }
        if entries.len() > 1_000_000 {
            return Err(corrupt(Kind::Iso, "too many entries"));
        }
    }
    for sub in subdirs {
        iso_walk(file, file_len, block_size, joliet, sub, depth + 1, visited, entries)?;
    }
    Ok(())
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
    continuing: &mut Option<(String, usize)>,
) -> io::Result<()> {
    if extent * block_size + size > file_len && size > 0 {
        return Err(corrupt(Kind::Iso, "file extent past end of image"));
    }
    let mut info = LegacyEntry::file(full.clone(), size);
    info.packed = Some(size);
    info.mtime = mtime;
    info.mode = mode;
    info.link_target = link_target;
    let extents = if size == 0 && extent == 0 {
        Vec::new()
    } else {
        vec![(extent * block_size, size)]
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
) -> io::Result<(Option<String>, Option<u32>, Option<String>)> {
    let (mut name, mut mode, mut link) = (None::<String>, None, None);
    let mut pos = 0usize;
    while pos + 4 <= area.len() {
        let sig = &area[pos..pos + 2];
        let len = area[pos + 2] as usize;
        if len < 4 || pos + len > area.len() {
            break;
        }
        let entry = &area[pos..pos + len];
        match sig {
            b"NM" if len >= 5 => {
                let flags = entry[4];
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
            b"CE" if len >= 28 && depth < 8 => {
                let block = u32le(&entry[4..8]) as u64;
                let offset = u32le(&entry[12..16]) as u64;
                let length = u32le(&entry[20..24]) as u64;
                if length <= 1024 * 1024 {
                    let mut cont = vec![0u8; length as usize];
                    if read_at(file, block * block_size + offset, &mut cont).is_ok() {
                        let (n, m, l) =
                            iso_rock_ridge(file, block_size, &cont, depth + 1)?;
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
            b"ST" => break,
            _ => {}
        }
        pos += len;
    }
    Ok((name, mode, link))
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
        // Pretree: symbol 8 -> code 0 (1 bit), 9 -> 10, 19 -> 11.
        let mut pretree = [0u8; 20];
        pretree[8] = 1;
        pretree[9] = 2;
        pretree[19] = 2;
        for l in pretree {
            w.write(l as u32, 4);
        }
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
                // delta symbol
                match deltas[i] {
                    8 => w.write(0, 1),
                    9 => w.write(0b10, 2),
                    other => panic!("unexpected delta {other}"),
                }
                remaining -= take;
            }
            for _ in 0..remaining {
                match deltas[i] {
                    8 => w.write(0, 1),
                    9 => w.write(0b10, 2),
                    other => panic!("unexpected delta {other}"),
                }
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
    fn cab_quantum_and_continued_are_clear_errors() {
        let cab = build_cab(
            &[(2 | (21 << 8), vec![cab_block(b"xxxx", 4)])],
            &[("q.bin", 4, 0, 0), ("cont.bin", 4, 0xFFFD, 0)],
        );
        let path = temp_file("quantum.cab", &cab);
        let err = copy_bytes(&path, Kind::Cab, 0).unwrap_err().to_string();
        assert!(err.contains("Quantum"), "{err}");
        let err = copy_bytes(&path, Kind::Cab, 1).unwrap_err().to_string();
        assert!(err.contains("continued"), "{err}");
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
        let mut basic = vec![0u8; 30];
        basic[0] = 30;
        basic[1] = 11;
        basic[2] = 1;
        basic[3] = 0; // host MS-DOS
        basic[4] = flags;
        basic[5] = method;
        basic[6] = file_type;
        let datetime = (0x5821u32 << 16) | 0x4a21;
        basic[8..12].copy_from_slice(&datetime.to_le_bytes());
        basic[12..16].copy_from_slice(&comp.to_le_bytes());
        basic[16..20].copy_from_slice(&orig.to_le_bytes());
        basic[20..24].copy_from_slice(&crc.to_le_bytes());
        basic.extend_from_slice(name.as_bytes());
        basic.push(0);
        basic.push(0); // comment
        let mut out = vec![0x60, 0xea];
        out.extend_from_slice(&(basic.len() as u16).to_le_bytes());
        out.extend_from_slice(&basic);
        out.extend_from_slice(&crc32(&basic).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // no extended header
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
    }

    /// ARJ methods 1-4 block: 510 c-symbols of 9 bits, 17
    /// p-symbols of 5 bits (canonical codes = symbol values).
    fn arj_encode(symbols: &[(Option<u8>, usize, usize)]) -> Vec<u8> {
        let mut w = MsbWriter::new();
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
        w.finish()
    }

    #[test]
    fn arj_methods_1_to_4() {
        // "hello " + match(11, 6) + "world", plus a leading
        // space-fill match and a maximum-length 256 match.
        let mut symbols: Vec<(Option<u8>, usize, usize)> =
            b"hello ".iter().map(|&b| (Some(b), 0, 0)).collect();
        symbols.push((None, 11, 6));
        symbols.extend(b" world".iter().map(|&b| (Some(b), 0, 0)));
        let expected = b"hello hello hello world";
        let comp = arj_encode(&symbols);
        for method in 1..=4u8 {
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
        // Garbled and multi-volume stay clear errors.
        for (flags, needle) in [(1u8, "garbled"), (2, "volume")] {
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
        lzh.extend_from_slice(&lzh_level0(b"-lh1-", "old.txt", b"junk", 100, 0));
        lzh.push(0);
        let path = temp_file("test.lzh", &lzh);
        let entries = list(&path, Kind::Lzh).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(copy_bytes(&path, Kind::Lzh, 0).unwrap(), stored);
        assert_eq!(copy_bytes(&path, Kind::Lzh, 1).unwrap(), expected);
        assert_eq!(copy_bytes(&path, Kind::Lzh, 2).unwrap(), spaces);
        let err = copy_bytes(&path, Kind::Lzh, 3).unwrap_err().to_string();
        assert!(err.contains("-lh1-"), "{err}");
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
}
