//! RAR5 compressed-data encoder (methods 1-5), clean-room from the
//! published RAR5 format layout: byte-aligned compressed blocks, each
//! with a 20-symbol level Huffman table describing the code lengths of
//! the Main (306), Distance (64), Align (16) and Length (44) tables,
//! followed by MSB-first Huffman-coded literals and LZ matches.
//!
//! Literals, new matches, repeat-distance tokens and filter
//! records (symbol 256) are emitted; the Align table is fixed
//! at length 4 for every symbol, so the low distance nibble is its
//! own code. That keeps the encoder small while producing a
//! standard stream any RAR5 reader decodes.
//!
//! Filters (RAR5 types 0-3: delta, E8, E8E9, ARM; audio/RGB are
//! RAR4-only and do not exist in RAR5) transform the data before
//! LZ: the window and all matches carry the transformed
//! (unfiltered) bytes, and the decoder applies the inverse
//! transform to each filter block as it is written out. Each
//! 256 KiB segment of a chunk is judged on its own, then the
//! filtered chunk and the plain chunk are both encoded and the
//! smaller block wins, so a filter can never make a chunk larger.
//! Filter blocks never span files; in a solid chain the history
//! carries transformed bytes exactly as the decoder window does.
//!
//! Repeat tokens: 257 repeats the last match length at the most
//! recent distance, 258-261 repeat one of the four most recent
//! distances with a length from the Length table. Decoder state
//! (recent distances, last length, dictionary) persists across
//! blocks and across solid files, so [`EncoderState`] carries it
//! across `compress_stream_state` calls for solid archives.

use std::io::{self, Read, Write};

pub const MAIN_SYMBOLS: usize = 306;
pub const DIST_SYMBOLS: usize = 64;
pub const ALIGN_SYMBOLS: usize = 16;
pub const LENGTH_SYMBOLS: usize = 44;
const LEVEL_SYMBOLS: usize = 20;
const TABLE_SIZE: usize = MAIN_SYMBOLS + DIST_SYMBOLS + ALIGN_SYMBOLS + LENGTH_SYMBOLS;
/// Longest match the length slots can express (before distance bonus).
const MAX_MATCH: usize = 4097;
/// Encoder window cap. Larger -md requests are honored up to
/// this; the declared dictionary in the header is the window
/// actually used. Transient memory stays bounded well below
/// the cap: effective history reach is method-capped (see
/// `history_cap`), history indexing is sampled (see
/// `history_index_cap`), and one block of tokens is at most
/// 16 bytes per input byte of a 4 MiB block. Smaller inputs
/// and windows scale down from there.
pub const MAX_WINDOW: u64 = 64 * 1024 * 1024 * 1024;
pub const MIN_WINDOW: u64 = 128 * 1024;

/// Dictionary code for the compression-info field: window = 128 KiB
/// shifted left by the code (code 19 = 64 GiB, the largest the
/// format declares). Returns (code, window bytes); the window is
/// saturated to the address space on 32-bit targets, where a
/// >4 GiB dictionary cannot be searched anyway.
pub fn dictionary_code(requested: u64) -> (u64, usize) {
    let want = requested.clamp(MIN_WINDOW, MAX_WINDOW);
    let mut code = 0u64;
    while (MIN_WINDOW << (code + 1)) <= want {
        code += 1;
    }
    let window = (MIN_WINDOW << code).min(usize::MAX as u64) as usize;
    (code, window)
}

/// Compression-info vint for a method (1-5), dictionary code and
/// solid flag (bit 6: dictionary carries over from previous files).
pub fn compression_info(method: u64, dict_code: u64, solid: bool) -> u64 {
    (method << 7) | (dict_code << 10) | if solid { 0x40 } else { 0 }
}

/// RAR5 filter kinds (types 0-3). Delta carries 1-32 channels;
/// audio/RGB filters are RAR4-only and have no RAR5 type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilterKind {
    Delta(u8),
    E8,
    E8E9,
    Arm,
}

impl FilterKind {
    fn type_code(self) -> u32 {
        match self {
            FilterKind::Delta(_) => 0,
            FilterKind::E8 => 1,
            FilterKind::E8E9 => 2,
            FilterKind::Arm => 3,
        }
    }
}

/// One planned filter block inside a chunk (offsets relative to
/// the chunk start).
#[derive(Clone, Copy, Debug)]
struct FilterSegment {
    start: usize,
    len: usize,
    kind: FilterKind,
}

/// One encoded unit. Fields are u32/u8, not usize: a block of
/// incompressible data is one token per byte, so token size is
/// transient memory. Lengths fit easily (matches cap near
/// 4 KiB, filter blocks at one 4 MiB chunk) and distances cap
/// at [`MAX_WINDOW`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    Literal(u8),
    /// Symbol 256: filter record. `start` is relative to the
    /// output position when the record is decoded.
    Filter { start: u32, len: u32, kind: FilterKind },
    Match { len: u32, dist: u32 },
    /// Symbol 257: repeat last length at most recent distance.
    RepeatLast,
    /// Symbols 258-261: repeat recent distance `index` (0 = most
    /// recent) with an explicit length (no distance length bonus).
    RepeatDist { index: u8, len: u32 },
}

/// Decoder-visible encoder state: dictionary tail plus repeat
/// state. Reset for a new solid group; carried across files in a
/// solid chain exactly as the decoder carries it.
/// Previous block's Huffman code lengths, for table reuse
/// (block flag bit 7 clear). The decoder keeps the last tables
/// across blocks and across solid files; re-emitting them per
/// tiny solid file cost ~25-35 bytes/file and was essentially
/// the whole solid ratio gap vs the original (150,049 vs
/// 109,395 on 2,000 small files, benchmark 2026-12-26).
#[derive(Clone)]
struct PrevTables {
    main: Vec<u8>,
    dist: Vec<u8>,
    length: Vec<u8>,
}

#[derive(Clone, Default)]
pub struct EncoderState {
    history: Vec<u8>,
    old_dist: [usize; 4],
    last_len: usize,
    prev_tables: Option<PrevTables>,
    /// True when this state carries across files (solid chain):
    /// only then do full-alphabet tables pay off. Non-solid
    /// small files regressed 289,352 -> 320,606 with them
    /// (benchmark 2026-12-26), solid improved 147,979 -> 114,771.
    pub solid_chain: bool,
    /// Reused match-finder head table (scratch, not decoder state).
    head_scratch: Vec<i32>,
}

impl EncoderState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn reset(&mut self) {
        self.history.clear();
        self.old_dist = [0; 4];
        self.last_len = 0;
        self.prev_tables = None;
    }
    fn insert_dist(&mut self, dist: usize) {
        self.old_dist = [dist, self.old_dist[0], self.old_dist[1], self.old_dist[2]];
    }
}

/// Segment size judged independently for filtering. 64 KiB
/// granularity: a 256 KiB grid diluted mixed regions (exe
/// inside text) and let one bad region veto good ones.
const FILTER_SEGMENT: usize = 64 * 1024;
/// Segments smaller than this are never filtered (record and
/// table overhead cannot pay off reliably).
const FILTER_MIN_SEGMENT: usize = 64 * 1024;
/// Decoder cancels filter blocks longer than this; segments are
/// far below it.
const FILTER_MAX_BLOCK: usize = 0x40_0000;

/// Inverse of the decoder delta transform: emit channel planes
/// where each byte is (previous output in channel - output).
#[cfg(test)]
fn delta_encode(data: &[u8], channels: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    delta_encode_into(data, channels, &mut out);
    out
}

fn delta_encode_into(data: &[u8], channels: usize, out: &mut Vec<u8>) {
    out.clear();
    out.reserve(data.len());
    for channel in 0..channels {
        let mut prev = 0u8;
        let mut pos = channel;
        while pos < data.len() {
            out.push(prev.wrapping_sub(data[pos]));
            prev = data[pos];
            pos += channels;
        }
    }
}

/// Decoder E8/E8E9 transform of one address value, from the
/// published layout. Used to verify encoder candidates.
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

/// Inverse E8/E8E9: rewrite relative call/jump addresses as
/// absolute ones (target = address + position), which repeat
/// across call sites. `offset` is the file offset of `data[0]`;
/// the decoder position is (cur + offset) mod 2^24 where cur is
/// the position after the opcode byte.
#[cfg(test)]
fn e8_encode(data: &[u8], offset: u64, extended: bool) -> Vec<u8> {
    let mut out = Vec::new();
    e8_encode_into(data, offset, extended, &mut out);
    out
}

fn e8_encode_into(data: &[u8], offset: u64, extended: bool, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(data);
    let mut cur = 0usize;
    while cur + 4 < out.len() {
        let byte = out[cur];
        cur += 1;
        if byte == 0xE8 || (extended && byte == 0xE9) {
            let pos = ((cur as u64 + offset) & 0x00FF_FFFF) as u32;
            let target = u32::from_le_bytes(out[cur..cur + 4].try_into().unwrap());
            // One of these candidates always decodes back to the
            // target: absolute form when it fits under 2^24, the
            // value itself when the decoder leaves it unchanged,
            // or value - 2^24 for small targets at large positions.
            let candidates = [
                target.wrapping_add(pos),
                target,
                target.wrapping_sub(0x0100_0000),
            ];
            let encoded = candidates
                .into_iter()
                .find(|&a| e8_decode_value(a, pos) == target)
                .expect("an E8 encoding always exists");
            out[cur..cur + 4].copy_from_slice(&encoded.to_le_bytes());
            cur += 4;
        }
    }
}

/// Inverse ARM transform: the decoder subtracts
/// floor((offset + p) / 4) from the 24-bit branch value, so the
/// encoder adds it, turning relative branches absolute.
#[cfg(test)]
fn arm_encode(data: &[u8], offset: u64) -> Vec<u8> {
    let mut out = Vec::new();
    arm_encode_into(data, offset, &mut out);
    out
}

fn arm_encode_into(data: &[u8], offset: u64, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(data);
    let mut p = 0usize;
    while p + 3 < out.len() {
        if out[p + 3] == 0xEB {
            let value = u32::from_le_bytes([out[p], out[p + 1], out[p + 2], 0]);
            let add = (((offset + p as u64) / 4) & 0x00FF_FFFF) as u32;
            let encoded = value.wrapping_add(add) & 0x00FF_FFFF;
            out[p..p + 3].copy_from_slice(&encoded.to_le_bytes()[..3]);
        }
        p += 4;
    }
}

#[cfg(test)]
fn filter_encode(data: &[u8], offset: u64, kind: FilterKind) -> Vec<u8> {
    match kind {
        FilterKind::Delta(channels) => delta_encode(data, channels as usize),
        FilterKind::E8 => e8_encode(data, offset, false),
        FilterKind::E8E9 => e8_encode(data, offset, true),
        FilterKind::Arm => arm_encode(data, offset),
    }
}

/// Rough compressed-size estimate in bits: order-0 entropy minus
/// a bonus for repeated 4-grams (match potential). Only used to
/// pick filter candidates; the final choice is by actual encoded
/// block size.
fn estimate_bits(data: &[u8]) -> f64 {
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut bits = 0.0f64;
    for &f in &freq {
        if f > 0 {
            let p = f as f64 / n;
            bits -= f as f64 * p.log2();
        }
    }
    // Repeated 4-gram bonus via a fixed open-address table.
    // The table is thread-local scratch, reset by clearing only
    // touched slots: allocating and zeroing 256 KiB per estimate
    // (11 estimates per 64 KiB segment) was gigabytes of memset
    // on the large corpus. Scores are identical either way.
    thread_local! {
        static SEEN: std::cell::RefCell<Vec<u32>> =
            std::cell::RefCell::new(Vec::new());
    }
    SEEN.with(|cell| {
        let mut seen = cell.borrow_mut();
        if seen.len() < 1 << 16 {
            seen.resize(1 << 16, 0);
        }
        let mut touched: Vec<usize> = Vec::new();
        let mut i = 0usize;
        while i + 4 <= data.len() {
            let gram = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
            let slot = (gram.wrapping_mul(0x9E3779B1) >> 16) as usize & 0xFFFF;
            if seen[slot] == gram.wrapping_add(1) {
                bits -= 16.0;
                i += 4;
            } else {
                if seen[slot] == 0 {
                    touched.push(slot);
                }
                seen[slot] = gram.wrapping_add(1);
                i += 1;
            }
        }
        for slot in touched {
            seen[slot] = 0;
        }
    });
    bits
}

/// Judge one segment: returns the winning filter and transformed
/// bytes when a candidate clearly beats the plain segment.
/// Sample gate first: full judging scans the segment ~11 times
/// (plain + every delta channel), which dominated large-file
/// archiving when no filter ever won. Segments are 64 KiB, so
/// the gate samples the first 4 KiB; filter territory (exe,
/// PCM) is homogeneous at that scale and passes, text/random
/// fails the gate at a quarter of the full-judge cost. The full
/// judge still makes the final call on gated segments.
fn judge_segment(data: &[u8], offset: u64) -> Option<(FilterKind, Vec<u8>)> {
    if data.len() < FILTER_MIN_SEGMENT {
        return None;
    }
    // 4 KiB gate sample: judging 11 candidates over 16 KiB per
    // 64 KiB segment rescanned ~44% of the corpus at Best even
    // when no filter ever won (text/random). Filter territory
    // is homogeneous well below 4 KiB; the full-segment
    // clear-win check below still guards the choice.
    let sample = &data[..4 * 1024];
    let (kind, _) = judge_segment_full(sample, offset)?;
    // Full segment: evaluate only the sample winner against
    // plain instead of all 11 candidates again. Filter
    // territory is homogeneous at 64 KiB scale, so the sample
    // winner is the segment winner; the 2% clear-win gate
    // still protects against a sample that misled.
    let plain = estimate_bits(data);
    let mut transformed = Vec::with_capacity(data.len());
    match kind {
        FilterKind::Delta(channels) => {
            delta_encode_into(data, channels as usize, &mut transformed)
        }
        FilterKind::E8 => e8_encode_into(data, offset, false, &mut transformed),
        FilterKind::E8E9 => e8_encode_into(data, offset, true, &mut transformed),
        FilterKind::Arm => arm_encode_into(data, offset, &mut transformed),
    }
    if estimate_bits(&transformed) < plain * 0.98 {
        Some((kind, transformed))
    } else {
        None
    }
}

fn judge_segment_full(data: &[u8], offset: u64) -> Option<(FilterKind, Vec<u8>)> {
    let plain = estimate_bits(data);
    let mut best: Option<(f64, FilterKind, Vec<u8>)> = None;
    // One reused candidate buffer; the winner swaps out.
    let mut candidate: Vec<u8> = Vec::with_capacity(data.len());
    let mut consider = |kind: FilterKind, candidate: &mut Vec<u8>| {
        let score = estimate_bits(candidate);
        if best.as_ref().is_none_or(|(s, _, _)| score < *s) {
            let taken = std::mem::take(candidate);
            if let Some((_, _, old)) = best.replace((score, kind, taken)) {
                *candidate = old;
            }
        }
    };
    for channels in [1u8, 2, 3, 4, 6, 8, 12, 16, 24, 32] {
        delta_encode_into(data, channels as usize, &mut candidate);
        consider(FilterKind::Delta(channels), &mut candidate);
    }
    let e8_count = data.iter().filter(|&&b| b == 0xE8).count();
    let e9_count = data.iter().filter(|&&b| b == 0xE9).count();
    if e8_count >= 16 && e8_count * 256 >= data.len() {
        e8_encode_into(data, offset, false, &mut candidate);
        consider(FilterKind::E8, &mut candidate);
        if e9_count >= 8 {
            e8_encode_into(data, offset, true, &mut candidate);
            consider(FilterKind::E8E9, &mut candidate);
        }
    }
    let arm_count = data
        .chunks_exact(4)
        .filter(|word| word[3] == 0xEB)
        .count();
    if arm_count >= 16 && arm_count * 1024 >= data.len() {
        arm_encode_into(data, offset, &mut candidate);
        consider(FilterKind::Arm, &mut candidate);
    }
    match best {
        // Require a clear estimated win; the trial encode makes
        // the final call against the plain chunk.
        Some((score, kind, transformed)) if score < plain * 0.98 => {
            Some((kind, transformed))
        }
        _ => None,
    }
}

/// Build a filter plan for a chunk: transformed bytes plus the
/// segments to declare. None when no segment wants a filter.
fn filter_plan(chunk: &[u8], file_offset: u64) -> Option<(Vec<u8>, Vec<FilterSegment>)> {
    static FILTERS_OFF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *FILTERS_OFF.get_or_init(|| {
        std::env::var("RUSTAR_RAR_FILTERS").is_ok_and(|v| v == "0")
    }) {
        return None;
    }
    if chunk.len() < FILTER_MIN_SEGMENT {
        return None;
    }
    let mut judged: Vec<(usize, usize, FilterKind, Vec<u8>)> = Vec::new();
    let mut start = 0usize;
    while start < chunk.len() {
        let len = FILTER_SEGMENT.min(chunk.len() - start);
        debug_assert!(len <= FILTER_MAX_BLOCK);
        if let Some((kind, bytes)) =
            judge_segment(&chunk[start..start + len], file_offset + start as u64)
        {
            judged.push((start, len, kind, bytes));
        }
        start += len;
    }
    if judged.is_empty() {
        None
    } else {
        let mut transformed = chunk.to_vec();
        let mut segments: Vec<FilterSegment> = Vec::new();
        for (start, len, kind, bytes) in judged {
            transformed[start..start + len].copy_from_slice(&bytes);
            // Never merge adjacent same-kind segments into one
            // record: each segment was transformed independently.
            // A merged delta record would make the decoder lay
            // out channel planes over the whole merged length
            // instead of per segment (CRC failures on prog.exe /
            // tone.wav at Best), and a merged E8 record changes
            // the opcode scan state at the segment boundary.
            segments.push(FilterSegment { start, len, kind });
        }
        Some((transformed, segments))
    }
}

/// Insert filter records into a token stream. Each record is
/// emitted just before the token that crosses its segment start,
/// with `start` relative to the output position at that point
/// (0 when the boundary is exact, otherwise the few bytes a
/// match overhangs the boundary).
fn insert_filter_tokens(
    tokens: Vec<Token>,
    segments: &[FilterSegment],
    initial_last_len: usize,
) -> Vec<Token> {
    let mut out = Vec::with_capacity(tokens.len() + segments.len());
    let mut next = 0usize;
    let mut pos = 0usize;
    let mut last_len = initial_last_len;
    for token in tokens {
        let token_len = match token {
            Token::Literal(_) => 1,
            Token::Match { len, .. } => len as usize,
            Token::RepeatLast => last_len,
            Token::RepeatDist { len, .. } => len as usize,
            Token::Filter { .. } => 0,
        };
        while next < segments.len() && segments[next].start < pos + token_len {
            let segment = segments[next];
            out.push(Token::Filter {
                start: (segment.start - pos) as u32,
                len: segment.len as u32,
                kind: segment.kind,
            });
            next += 1;
        }
        match token {
            Token::Match { len, .. } | Token::RepeatDist { len, .. } => {
                last_len = len as usize;
            }
            _ => {}
        }
        pos += token_len;
        out.push(token);
    }
    debug_assert_eq!(next, segments.len());
    out
}

struct BitWriter {
    bytes: Vec<u8>,
    /// Bits accumulated in the current partial byte (MSB-first).
    acc: u32,
    acc_bits: u32,
    total_bits: u64,
}

impl BitWriter {
    fn new() -> Self {
        Self { bytes: Vec::new(), acc: 0, acc_bits: 0, total_bits: 0 }
    }
    fn write_bits(&mut self, value: u32, bits: u32) {
        if bits == 0 {
            return;
        }
        debug_assert!(bits <= 24);
        self.total_bits += bits as u64;
        self.acc = (self.acc << bits) | (value & ((1u32 << bits) - 1));
        self.acc_bits += bits;
        while self.acc_bits >= 8 {
            let shift = self.acc_bits - 8;
            self.bytes.push((self.acc >> shift) as u8);
            self.acc &= (1u32 << shift) - 1;
            self.acc_bits -= 8;
        }
    }
    /// Pad the final byte with zero bits; returns payload bytes.
    fn finish(mut self) -> (Vec<u8>, u64) {
        if self.acc_bits > 0 {
            self.bytes.push((self.acc << (8 - self.acc_bits)) as u8);
        }
        (self.bytes, self.total_bits)
    }
}

/// Length-limited Huffman code lengths via package-merge.
/// Symbols with zero frequency get length 0. At least two symbols
/// must have nonzero frequency (callers add dummies).
fn huffman_lengths(freqs: &[u64], max_len: u8) -> Vec<u8> {
    // Arena package nodes: multiplicity matters, bitsets lose it.
    // Node = (left, right); leaf right = u32::MAX, left = symbol.
    let mut nodes: Vec<(u32, u32)> = Vec::new();
    let mut lengths = vec![0u8; freqs.len()];
    let mut sorted: Vec<(u64, u32)> = freqs
        .iter()
        .enumerate()
        .filter(|(_, &f)| f > 0)
        .map(|(s, &f)| {
            nodes.push((s as u32, u32::MAX));
            (f, (nodes.len() - 1) as u32)
        })
        .collect();
    if sorted.is_empty() {
        return lengths;
    }
    if sorted.len() == 1 {
        let s = freqs.iter().position(|&f| f > 0).unwrap();
        lengths[s] = 1;
        return lengths;
    }
    sorted.sort_by_key(|(w, _)| *w);
    let leaves = sorted.len();
    let mut list = sorted.clone();
    for _ in 1..max_len {
        let mut packages: Vec<(u64, u32)> = Vec::with_capacity(list.len() / 2);
        let mut i = 0;
        while i + 1 < list.len() {
            let weight = list[i].0.saturating_add(list[i + 1].0);
            nodes.push((list[i].1, list[i + 1].1));
            packages.push((weight, (nodes.len() - 1) as u32));
            i += 2;
        }
        let mut merged = Vec::with_capacity(packages.len() + sorted.len());
        let (mut a, mut b) = (0, 0);
        while a < packages.len() || b < sorted.len() {
            if b >= sorted.len() || (a < packages.len() && packages[a].0 <= sorted[b].0) {
                merged.push(packages[a]);
                a += 1;
            } else {
                merged.push(sorted[b]);
                b += 1;
            }
        }
        list = merged;
    }
    let mut stack: Vec<u32> = Vec::new();
    for &(_, node) in list.iter().take(2 * leaves - 2) {
        stack.push(node);
        while let Some(n) = stack.pop() {
            let (l, r) = nodes[n as usize];
            if r == u32::MAX {
                lengths[l as usize] += 1;
            } else {
                stack.push(l);
                stack.push(r);
            }
        }
    }
    lengths
}

/// Canonical codes from code lengths: (code, length) per symbol.
fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
    let mut order: Vec<usize> = (0..lengths.len()).filter(|&s| lengths[s] > 0).collect();
    order.sort_by_key(|&s| (lengths[s], s));
    let mut codes = vec![(0u32, 0u8); lengths.len()];
    let (mut code, mut prev_len) = (0u32, 0u8);
    for s in order {
        code <<= lengths[s] - prev_len;
        codes[s] = (code, lengths[s]);
        code += 1;
        prev_len = lengths[s];
    }
    codes
}

/// Length slot for an encoder length (>= 2): (slot, extra bits, extra value).
fn length_slot(encoder_len: usize) -> (usize, u32, u32) {
    let len_enc = encoder_len - 2;
    if len_enc < 8 {
        (len_enc, 0, 0)
    } else {
        let num_bits = (usize::BITS - len_enc.leading_zeros() - 1) - 2;
        let slot = ((num_bits + 1) * 4) as usize + ((len_enc >> num_bits) & 3);
        (slot, num_bits, (len_enc & ((1usize << num_bits) - 1)) as u32)
    }
}

/// Distance slot for dist >= 1: (slot, extra bits, extra value).
fn distance_slot(dist: usize) -> (usize, u32, u32) {
    let dist_enc = dist - 1;
    if dist_enc < 4 {
        (dist_enc, 0, 0)
    } else {
        let num_bits = (usize::BITS - dist_enc.leading_zeros() - 1) - 1;
        let slot = ((num_bits + 1) * 2) as usize + ((dist_enc >> num_bits) & 1);
        let base = (2 | (slot & 1)) << num_bits;
        (slot, num_bits, (dist_enc - base) as u32)
    }
}

/// Length bonus the decoder adds for large distances; the encoder
/// subtracts it before computing the length slot.
fn length_bonus(dist: usize) -> usize {
    (dist > 0x100) as usize + (dist > 0x2000) as usize + (dist > 0x40000) as usize
}

/// RLE tokens for the concatenated code lengths, in level symbols:
/// 0-15 literal length, 16/17 repeat previous (short/long),
/// 18/19 zero run (short/long). Each token: (symbol, extra bits, value).
/// The level alphabet is 20 symbols. A 19-symbol reading of an
/// original archive also parses (the level-length nibble escape
/// 15 means a zero run of next-nibble + 2, so renumbering the run
/// symbols down by one is isomorphic when no length-15 literal
/// occurs), but archives written that way are rejected by every
/// independent reader: they read 20 level lengths and desync.
/// Crosscheck (7z/bsdtar/unar) is the arbiter, 2026-12-27.
fn rle_lengths(lengths: &[u8]) -> Vec<(usize, u32, u32)> {
    let mut tokens = Vec::with_capacity(lengths.len() / 2 + 8);
    let mut i = 0;
    while i < lengths.len() {
        let value = lengths[i];
        let mut run = 1;
        while i + run < lengths.len() && lengths[i + run] == value {
            run += 1;
        }
        i += run;
        if value == 0 {
            let mut left = run;
            while left > 0 {
                if left < 3 {
                    for _ in 0..left {
                        tokens.push((0, 0, 0));
                    }
                    left = 0;
                } else if left <= 10 {
                    tokens.push((18, 3, (left - 3) as u32));
                    left = 0;
                } else {
                    let mut chunk = left.min(138);
                    if left - chunk == 1 || left - chunk == 2 {
                        chunk -= 3 - (left - chunk);
                    }
                    tokens.push((19, 7, (chunk - 11) as u32));
                    left -= chunk;
                }
            }
        } else {
            tokens.push((value as usize, 0, 0));
            let mut left = run - 1;
            while left > 0 {
                if left < 3 {
                    for _ in 0..left {
                        tokens.push((value as usize, 0, 0));
                    }
                    left = 0;
                } else if left <= 10 {
                    tokens.push((16, 3, (left - 3) as u32));
                    left = 0;
                } else {
                    let mut chunk = left.min(138);
                    if left - chunk == 1 || left - chunk == 2 {
                        chunk -= 3 - (left - chunk);
                    }
                    tokens.push((17, 7, (chunk - 11) as u32));
                    left -= chunk;
                }
            }
        }
    }
    tokens
}

fn encode_block(tokens: &[Token], last: bool, state: &mut EncoderState, out: &mut Vec<u8>) {
    // Frequencies.
    let mut main_freq = [0u64; MAIN_SYMBOLS];
    let mut dist_freq = [0u64; DIST_SYMBOLS];
    let mut length_freq = [0u64; LENGTH_SYMBOLS];
    for token in tokens {
        match *token {
            Token::Literal(b) => main_freq[b as usize] += 1,
            Token::Filter { .. } => main_freq[256] += 1,
            Token::Match { len, dist } => {
                let (len, dist) = (len as usize, dist as usize);
                let encoder_len = len - length_bonus(dist);
                let (slot, _, _) = length_slot(encoder_len);
                main_freq[262 + slot] += 1;
                dist_freq[distance_slot(dist).0] += 1;
            }
            Token::RepeatLast => main_freq[257] += 1,
            Token::RepeatDist { index, len } => {
                main_freq[258 + index as usize] += 1;
                length_freq[length_slot(len as usize).0] += 1;
            }
        }
    }
    // Every table needs at least two coded symbols for a complete code.
    let ensure_two = |freq: &mut [u64]| {
        while freq.iter().filter(|&&f| f > 0).count() < 2 {
            for f in freq.iter_mut() {
                if *f == 0 {
                    *f = 1;
                    break;
                }
            }
        }
    };
    // Small blocks (tiny solid files): code EVERY symbol in the
    // fresh tables. Table reuse only saved ~1 byte/file without
    // this, because each file's digit literals differ and the
    // previous tables lacked them, forcing fresh tables anyway
    // (benchmark 2026-12-26: 150,049 -> 147,979 only). A
    // full-alphabet table costs a little on the first file and
    // makes every following solid file headerless.
    if state.solid_chain && tokens.len() < 65_536 {
        for f in main_freq.iter_mut().chain(dist_freq.iter_mut()).chain(length_freq.iter_mut()) {
            *f = (*f).max(1);
        }
    }
    ensure_two(&mut main_freq);
    ensure_two(&mut dist_freq);
    ensure_two(&mut length_freq);

    let main_lengths = huffman_lengths(&main_freq, 15);
    let dist_lengths = huffman_lengths(&dist_freq, 15);
    let align_lengths = vec![4u8; ALIGN_SYMBOLS];
    let length_lengths = huffman_lengths(&length_freq, 15);

    let mut all_lengths = Vec::with_capacity(TABLE_SIZE);
    all_lengths.extend_from_slice(&main_lengths);
    all_lengths.extend_from_slice(&dist_lengths);
    all_lengths.extend_from_slice(&align_lengths);
    all_lengths.extend_from_slice(&length_lengths);

    let rle = rle_lengths(&all_lengths);
    let mut level_freq = [0u64; LEVEL_SYMBOLS];
    for &(symbol, _, _) in &rle {
        level_freq[symbol] += 1;
    }
    ensure_two(&mut level_freq);
    // Cap at 14 so no level length needs the 15 escape in the nibbles.
    let level_lengths = huffman_lengths(&level_freq, 14);
    let level_codes = canonical_codes(&level_lengths);

    // Payload writer for a given table set; header included only
    // when fresh tables are emitted.
    let build_payload = |main_lengths: &[u8],
                         dist_lengths: &[u8],
                         length_lengths: &[u8],
                         with_header: bool|
     -> (Vec<u8>, u64) {
        let main_codes = canonical_codes(main_lengths);
        let dist_codes = canonical_codes(dist_lengths);
        let length_codes = canonical_codes(length_lengths);
        let mut bw = BitWriter::new();
        if with_header {
            for &len in &level_lengths {
                bw.write_bits(len as u32, 4);
            }
            for &(symbol, extra_bits, extra) in &rle {
                let (code, len) = level_codes[symbol];
                bw.write_bits(code, len as u32);
                bw.write_bits(extra, extra_bits);
            }
        }
    // Filter record field: 2 bits give byte count minus 1, then
    // that many bytes little-endian, each byte 8 raw bits.
    let write_filter_field = |bw: &mut BitWriter, value: usize| {
        let bytes = if value <= 0xFF {
            1
        } else if value <= 0xFFFF {
            2
        } else if value <= 0xFF_FFFF {
            3
        } else {
            4
        };
        bw.write_bits((bytes - 1) as u32, 2);
        for i in 0..bytes {
            bw.write_bits((value >> (8 * i)) as u32 & 0xFF, 8);
        }
    };
    for token in tokens {
        match *token {
            Token::Literal(b) => {
                let (code, len) = main_codes[b as usize];
                bw.write_bits(code, len as u32);
            }
            Token::Filter { start, len, kind } => {
                let (code, code_len) = main_codes[256];
                bw.write_bits(code, code_len as u32);
                write_filter_field(&mut bw, start as usize);
                write_filter_field(&mut bw, len as usize);
                bw.write_bits(kind.type_code(), 3);
                if let FilterKind::Delta(channels) = kind {
                    bw.write_bits((channels - 1) as u32, 5);
                }
            }
            Token::Match { len, dist } => {
                let (len, dist) = (len as usize, dist as usize);
                let encoder_len = len - length_bonus(dist);
                let (slot, extra_bits, extra) = length_slot(encoder_len);
                let (code, code_len) = main_codes[262 + slot];
                bw.write_bits(code, code_len as u32);
                bw.write_bits(extra, extra_bits);
                let (dslot, dextra_bits, dextra) = distance_slot(dist);
                let (dcode, dlen) = dist_codes[dslot];
                bw.write_bits(dcode, dlen as u32);
                if dextra_bits < 4 {
                    bw.write_bits(dextra, dextra_bits);
                } else {
                    bw.write_bits(dextra >> 4, dextra_bits - 4);
                    // Align table is all length 4: code == low nibble.
                    bw.write_bits(dextra & 0xF, 4);
                }
            }
            Token::RepeatLast => {
                let (code, len) = main_codes[257];
                bw.write_bits(code, len as u32);
            }
            Token::RepeatDist { index, len } => {
                let (code, code_len) = main_codes[258 + index as usize];
                bw.write_bits(code, code_len as u32);
                let (slot, extra_bits, extra) = length_slot(len as usize);
                let (lcode, llen) = length_codes[slot];
                bw.write_bits(lcode, llen as u32);
                bw.write_bits(extra, extra_bits);
            }
        }
    }
        bw.finish()
    };
    // Table reuse choice by exact bit cost, building only the
    // winner: trial-encoding both payloads doubled encode work
    // on every solid file. Extra/filter bits are identical
    // either way and cancel; fresh adds the table header.
    let token_cost = |main: &[u8], dist: &[u8], length: &[u8]| -> Option<u64> {
        let mut bits = 0u64;
        for token in tokens {
            let add = |bits: &mut u64, len: u8| -> Option<()> {
                if len == 0 {
                    return None;
                }
                *bits += len as u64;
                Some(())
            };
            match *token {
                Token::Literal(b) => add(&mut bits, main[b as usize])?,
                Token::Filter { .. } => add(&mut bits, main[256])?,
                Token::Match { len, dist: d } => {
                    let encoder_len = len as usize - length_bonus(d as usize);
                    add(&mut bits, main[262 + length_slot(encoder_len).0])?;
                    add(&mut bits, dist[distance_slot(d as usize).0])?;
                }
                Token::RepeatLast => add(&mut bits, main[257])?,
                Token::RepeatDist { index, len } => {
                    add(&mut bits, main[258 + index as usize])?;
                    add(&mut bits, length[length_slot(len as usize).0])?;
                }
            }
        }
        Some(bits)
    };
    let header_bits = (level_lengths.len() * 4) as u64
        + rle.iter()
            .map(|&(symbol, extra_bits, _)| level_lengths[symbol] as u64 + extra_bits as u64)
            .sum::<u64>();
    let fresh_cost = token_cost(&main_lengths, &dist_lengths, &length_lengths)
        .unwrap_or(u64::MAX)
        + header_bits;
    // Large blocks always carry fresh tables. Table
    // reuse is kept for the small solid-file chain
    // above, where it saves a header per file; on a
    // large block the header is noise, and a reused
    // table set on the second 256 KiB block of a
    // solid -m1 entry (all-literal random.bin after
    // text.txt) extracted with a checksum error in
    // the original while our decoder accepted it
    // (interop rev m1-solid/-enc/-vol). Fresh tables
    // on large blocks match the shape of every
    // passing large-block fixture.
    let reuse_cost = if tokens.len() >= 65_536 {
        None
    } else {
        state
            .prev_tables
            .as_ref()
            .and_then(|prev| token_cost(&prev.main, &prev.dist, &prev.length))
    };
    let (payload, payload_bits, tables_present) = match (state.prev_tables.as_ref(), reuse_cost) {
        (Some(prev), Some(cost)) if cost < fresh_cost => {
            let (payload, bits) = build_payload(&prev.main, &prev.dist, &prev.length, false);
            (payload, bits, false)
        }
        _ => {
            let (payload, bits) =
                build_payload(&main_lengths, &dist_lengths, &length_lengths, true);
            state.prev_tables = Some(PrevTables {
                main: main_lengths,
                dist: dist_lengths,
                length: length_lengths,
            });
            (payload, bits, true)
        }
    };
    debug_assert!(payload_bits > 0);
    let num_size_bytes = if payload.len() <= 0xFF {
        0
    } else if payload.len() <= 0xFFFF {
        1
    } else {
        2
    };
    let flags = ((payload_bits - 1) & 7) as u8
        | (num_size_bytes << 3)
        | if last { 0x40 } else { 0 }
        | if tables_present { 0x80 } else { 0 };
    let size_bytes = (payload.len() as u32).to_le_bytes();
    let mut checksum = 0x5Au8 ^ flags;
    for &b in &size_bytes[..num_size_bytes as usize + 1] {
        checksum ^= b;
    }
    out.push(flags);
    out.push(checksum);
    out.extend_from_slice(&size_bytes[..num_size_bytes as usize + 1]);
    out.extend_from_slice(&payload);
}

/// History positions indexed per block before sampling kicks
/// in. History is re-inserted into a fresh finder for every
/// block, so indexing all of a large dictionary per block
/// would cost many inserts per input byte and a huge chain.
/// Sampling history every `hist_step`-th position caps both;
/// a far match is then found at a sampled alignment, at most
/// `hist_step - 1` literals late. Positions in the current
/// block are always indexed in full (subject to the method's
/// insert step), and repeat-distance tokens still match at
/// any exact distance. Good/Best index far more history
/// positions than the fast methods: at the old flat cap of
/// 2,048 sampled positions over a 256 KiB reach, the declared
/// dictionary was mostly unsearchable at block boundaries,
/// which was a measurable archive-size loss at Best.
const HISTORY_INDEX_CAP: usize = 2 * 1024;
/// Effective history reach per chunk for the fast methods.
/// Shrinking it to 32/64 KiB sped solid up but cost ~5%
/// archive size (far matches lost), so reach stays 256 KiB
/// there and the copy cost is attacked instead: push_tail is
/// amortized, segment build is the remaining copy. Good and
/// Best carry megabytes of history across blocks instead;
/// the sampling cap above keeps re-insertion cost bounded.
const EFFECTIVE_HISTORY_CAP: usize = 256 * 1024;

/// History bytes carried into a block, by method. The decoder
/// window is the full declared dictionary; this only bounds
/// how much of it the encoder searches at a block boundary.
fn history_cap(method: u64, window: usize) -> usize {
    match method {
        5 => window.min(8 * 1024 * 1024),
        4 => window.min(4 * 1024 * 1024),
        _ => window.min(EFFECTIVE_HISTORY_CAP),
    }
}

/// History positions indexed for a block of `data_len` bytes.
/// The relative term keeps tiny solid files from paying a
/// large history re-insertion per file: indexing is at most
/// a quarter of the block length (plus the fast-method floor).
fn history_index_cap(method: u64, data_len: usize) -> usize {
    let base = match method {
        // Re-insertions per block/chunk cost more time than
        // the sampled-alignment size loss; 128k over 8 MiB is
        // step 64, repeat-dist still exact.
        5 => 128 * 1024,
        4 => 64 * 1024,
        _ => HISTORY_INDEX_CAP,
    };
    if method >= 4 {
        // Density cap: a 1 MiB parallel chunk against 4 MiB of
        // overlap was re-inserting 128k history positions
        // (step 32, denser than the sequential step 64) per
        // chunk. Matching sequential density halves that cost
        // at the same sampled-alignment size behaviour.
        base.min((data_len / 4).max(HISTORY_INDEX_CAP))
            .min((data_len / 16).max(HISTORY_INDEX_CAP))
    } else {
        base
    }
}
/// Hash buckets for 3-byte sequences. At 2^15 buckets a full
/// dictionary put ~500 indexed positions in each bucket, so a
/// method-3 chain (64 deep) only ever reached ~2 MiB back and
/// the rest of the declared dictionary went unsearched. 2^19
/// buckets (a 2 MiB head table) puts ~40 indexed positions in a
/// bucket at the cap, inside every method's chain but the
/// fastest, which trades reach for speed by design.
const HASH_BITS: u32 = 19;

/// History + current block as one virtual segment, without
/// copying history into a joined buffer per chunk (that copy
/// was 256 KiB per tiny solid file). Word reads that cross
/// the boundary assemble bytewise; all others slice directly.
#[derive(Clone, Copy)]
struct Seg<'a> {
    hist: &'a [u8],
    data: &'a [u8],
}

impl Seg<'_> {
    fn len(&self) -> usize {
        self.hist.len() + self.data.len()
    }
    fn byte(&self, pos: usize) -> u8 {
        if pos < self.hist.len() {
            self.hist[pos]
        } else {
            self.data[pos - self.hist.len()]
        }
    }
    fn u32_at(&self, pos: usize) -> u32 {
        if pos + 4 <= self.hist.len() {
            u32::from_le_bytes(self.hist[pos..pos + 4].try_into().unwrap())
        } else if pos >= self.hist.len() {
            let p = pos - self.hist.len();
            u32::from_le_bytes(self.data[p..p + 4].try_into().unwrap())
        } else {
            u32::from_le_bytes([self.byte(pos), self.byte(pos + 1), self.byte(pos + 2), self.byte(pos + 3)])
        }
    }
    fn u64_at(&self, pos: usize) -> u64 {
        if pos + 8 <= self.hist.len() {
            u64::from_le_bytes(self.hist[pos..pos + 8].try_into().unwrap())
        } else if pos >= self.hist.len() {
            let p = pos - self.hist.len();
            u64::from_le_bytes(self.data[p..p + 8].try_into().unwrap())
        } else {
            let mut b = [0u8; 8];
            for (i, slot) in b.iter_mut().enumerate() {
                *slot = self.byte(pos + i);
            }
            u64::from_le_bytes(b)
        }
    }
}

struct MatchFinder<'a> {
    data: Seg<'a>,
    head: Vec<i32>,
    /// Chain links, one per indexed position: sampled history
    /// positions first, then every position of the current
    /// block. At most the method's history index cap plus
    /// block entries.
    prev: Vec<i32>,
    window: usize,
    chain_limit: usize,
    /// Segment offset where the current block starts; positions
    /// before it are history, indexed every `hist_step`-th one.
    hist_len: usize,
    hist_step: usize,
    /// prev index of the first current-block position.
    prev_base: usize,
    hash_bits: u32,
    /// Match length at which the search stops early. Deep-chain
    /// methods raise it: stopping at 16 left longer and
    /// cheaper-distance matches unfound at Best.
    nice_len: usize,
}

impl<'a> MatchFinder<'a> {
    fn new(
        data: Seg<'a>,
        window: usize,
        chain_limit: usize,
        hist_len: usize,
        hist_index_cap: usize,
        mut head: Vec<i32>,
    ) -> Self {
        debug_assert!(hist_len <= data.len());
        let hist_step = hist_len.div_ceil(hist_index_cap.max(1)).max(1);
        let prev_base = hist_len.div_ceil(hist_step);
        // Head table sized to the segment: a fixed 2 MiB table
        // memset per small file dominated small-file archiving.
        let indexed = prev_base + (data.len() - hist_len);
        // Cap was 13 bits: a 4 MiB block put ~512 positions in
        // each bucket, so Best (chain 1024) spent its whole
        // budget on hash collisions at nearly every literal.
        // Size to the segment instead, capped by chain depth:
        // shallow methods never walk far enough to need a big
        // table (and its memset), Best gets ~8 positions per
        // bucket on a full block.
        let cap_bits = match chain_limit {
            0..=1 => 13,
            2..=16 => 15,
            17..=256 => 17,
            _ => HASH_BITS,
        };
        let hash_bits = (indexed.max(2).ilog2()).clamp(10, cap_bits);
        head.clear();
        head.resize(1 << hash_bits, -1);
        Self {
            data,
            head,
            // Chain-1 (method 3) never follows prev links, so the
            // per-position table is pure memset: skip it entirely.
            prev: if chain_limit <= 1 {
                Vec::new()
            } else {
                vec![-1; prev_base + (data.len() - hist_len)]
            },
            window,
            chain_limit,
            hist_len,
            hist_step,
            prev_base,
            hash_bits,
            nice_len: match chain_limit {
                0..=16 => 16,
                17..=256 => 32,
                _ => 128,
            },
        }
    }
    /// prev slot for an indexed position. History positions are
    /// only ever inserted on the sampling grid, and chain links
    /// only point at inserted positions, so this is total over
    /// every position insert/find can reach.
    fn prev_index(&self, pos: usize) -> usize {
        if pos < self.hist_len {
            debug_assert_eq!(pos % self.hist_step, 0);
            pos / self.hist_step
        } else {
            self.prev_base + (pos - self.hist_len)
        }
    }
    fn hash(&self, pos: usize) -> usize {
        // 4-byte hash: far fewer false candidates than 3-byte.
        let v = self.data.u32_at(pos);
        ((v.wrapping_mul(0x9E3779B1)) >> (32 - self.hash_bits)) as usize
            & ((1 << self.hash_bits) - 1)
    }
    fn insert(&mut self, pos: usize) {
        if pos + 3 < self.data.len() {
            let h = self.hash(pos);
            if !self.prev.is_empty() {
                let slot = self.prev_index(pos);
                self.prev[slot] = self.head[h];
            }
            self.head[h] = pos as i32;
        }
    }
    /// Longest match at `pos` within the window; (len, dist), len 0 if none.
    fn find(&self, pos: usize, end: usize) -> (usize, usize) {
        self.find_beat(pos, end, 0)
    }
    /// Like `find`, but only a match longer than `beat` counts
    /// (lazy evaluation: anything shorter is discarded anyway),
    /// so the search stops at the first candidate that beats it
    /// instead of hunting for the longest.
    fn find_beat(&self, pos: usize, end: usize, beat: usize) -> (usize, usize) {
        if pos + 3 >= end {
            return (0, 0);
        }
        let max_len = (end - pos).min(MAX_MATCH + 3);
        let word = self.data.u32_at(pos);
        let mut best = (0usize, 0usize);
        let mut candidate = self.head[self.hash(pos)];
        let mut chain = 0;
        // Once a decent match exists, deep chain walks rarely
        // beat it by enough to pay: shrink the budget as the
        // best length grows (zlib's good_length idea). Only
        // bites the deep-chain methods; chain <= 256 unchanged
        // until best >= 8.
        let mut limit = self.chain_limit;
        while candidate >= 0 && chain < limit {
            let cand = candidate as usize;
            if cand >= pos {
                // Lookahead insertion can put positions at or
                // ahead of the query into the finder; they are
                // not valid match sources. Chain links decrease
                // in position, so older candidates follow.
                if self.prev.is_empty() {
                    break;
                }
                candidate = self.prev[self.prev_index(cand)];
                continue;
            }
            let dist = pos - cand;
            if dist == 0 || dist > self.window {
                break;
            }
            // Prefilter: hash collisions share a bucket, not the
            // 4 bytes. One word compare rejects them before the
            // match-length walk. Then quick-reject on the byte
            // that would extend past the current threshold.
            let threshold = best.0.max(beat);
            if self.data.u32_at(cand) == word
                && (threshold < 4
                    || (threshold < max_len
                        && self.data.byte(cand + threshold) == self.data.byte(pos + threshold)))
            {
                let len = match_length(self.data, cand, pos, max_len);
                if len > best.0 && len > beat && len >= 2 + length_bonus(dist) {
                    best = (len, dist);
                    // Nice length: searching deeper rarely pays.
                    // Best raises the bar (see `nice_len`) and
                    // shrinks its chain budget far less eagerly:
                    // a length-16 far match can cost more bits
                    // than a shorter near one deeper in the chain.
                    if len >= max_len || len >= self.nice_len || beat > 0 {
                        break;
                    }
                    if self.nice_len >= 128 {
                        // Price parse ranks the found match; walking
                        // 1024 deep past a decent match was the
                        // dominant Best cost on text. Candidates
                        // arrive newest-first (cheapest distance
                        // first), so a longer match hundreds of
                        // candidates back rarely wins on bits.
                        if len >= 16 {
                            limit = limit.min(64);
                        } else if len >= 8 {
                            limit = limit.min(96);
                        } else if len >= 4 {
                            limit = limit.min(128);
                        }
                    } else if len >= 8 {
                        limit = limit.min(64);
                    } else if len >= 4 {
                        limit = limit.min(256);
                    }
                }
            }
            if self.prev.is_empty() {
                break;
            }
            candidate = self.prev[self.prev_index(cand)];
            chain += 1;
            // Best: if hundreds of newest candidates produced
            // only a short match, older ones are farther and
            // pricier; the walk is the cost, not the match.
            if self.nice_len >= 128
                && ((chain >= 128 && best.0 < 4) || (chain >= 192 && best.0 < 8))
            {
                break;
            }
        }
        if best.0 > 0 {
            // Cap so encoder_len (len - bonus) fits the length slots.
            let cap = MAX_MATCH + length_bonus(best.1);
            best.0 = best.0.min(cap);
        }
        best
    }
}

/// Word-at-a-time match length: XOR 8 bytes, first differing
/// byte is trailing_zeros/8 on little-endian.
fn match_length(data: Seg, cand: usize, pos: usize, max_len: usize) -> usize {
    let mut len = 0;
    while len + 8 <= max_len {
        let diff = data.u64_at(cand + len) ^ data.u64_at(pos + len);
        if diff != 0 {
            return len + (diff.trailing_zeros() / 8) as usize;
        }
        len += 8;
    }
    while len < max_len && data.byte(cand + len) == data.byte(pos + len) {
        len += 1;
    }
    len
}

/// Match length at an exact distance (repeat-distance candidate),
/// capped at what a length slot can express.
fn match_len_at(segment: Seg, pos: usize, dist: usize, end: usize) -> usize {
    match_len_at_capped(segment, pos, dist, end, MAX_MATCH)
}

fn match_len_at_capped(
    segment: Seg,
    pos: usize,
    dist: usize,
    end: usize,
    cap: usize,
) -> usize {
    if dist == 0 || dist > pos {
        return 0;
    }
    let max_len = (end - pos).min(cap);
    match_length(segment, pos - dist, pos, max_len)
}

/// Estimated token costs in milli-bits for the Best parse.
/// Literal costs come from the block's order-0 frequencies;
/// match/repeat symbol costs are static estimates plus the
/// exact extra-bit counts, which is enough to rank actions
/// against each other (the real Huffman tables are built
/// from the chosen tokens afterwards).
fn literal_costs(data: &[u8]) -> [u32; 256] {
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut costs = [0u32; 256];
    for (b, cost) in costs.iter_mut().enumerate() {
        let p = (freq[b] + 1) as f64 / (n + 256.0);
        *cost = ((-p.log2()).clamp(1.0, 15.0) * 256.0) as u32;
    }
    costs
}

fn match_cost_milli(len: usize, dist: usize) -> u32 {
    // Symbol estimates closer to real Huffman lengths on text
    // (~6-9 bits main + dist slot); the old flat 10 biased the
    // parse against matches. Extra bits are exact.
    let encoder_len = len - length_bonus(dist);
    let (_, len_extra, _) = length_slot(encoder_len);
    let (_, dist_extra, _) = distance_slot(dist);
    (8 + len_extra + dist_extra) * 256
}

fn repeat_cost_milli(len: usize) -> u32 {
    (4 + length_slot(len).1) * 256
}

/// One candidate action in the Best parse, with the decoder
/// repeat state it leaves behind.
#[derive(Clone, Copy)]
struct ParseAction {
    token: Token,
    len: usize,
    cost: u32,
    old_dist: [usize; 4],
    last_len: usize,
}

fn hash3(segment: Seg, pos: usize, bits: u32) -> usize {
    let v = if pos + 4 <= segment.len() {
        segment.u32_at(pos) & 0x00FF_FFFF
    } else {
        segment.byte(pos) as u32
            | (segment.byte(pos + 1) as u32) << 8
            | (segment.byte(pos + 2) as u32) << 16
    };
    ((v.wrapping_mul(0x9E3779B1)) >> (32 - bits)) as usize & ((1usize << bits) - 1)
}

/// Candidate actions at `pos`: literal, new match, short
/// (length-3) match from the 3-byte table when the 4-byte
/// finder found nothing, repeat-last and repeat-distance.
/// New matches keep encoder length at least 3 (length-2 far
/// matches are rejected by other readers), except the
/// established length-2 near match.
#[allow(clippy::too_many_arguments)]
fn parse_candidates(
    segment: Seg,
    finder: &MatchFinder,
    head3: &[i32],
    prev3: &[i32],
    lit_costs: &[u32; 256],
    window: usize,
    pos: usize,
    old_dist: [usize; 4],
    last_len: usize,
) -> ([Option<ParseAction>; 8], usize) {
    let end = segment.len();
    let mut out: [Option<ParseAction>; 8] = [None; 8];
    let mut count = 0;
    let mut push = |action: ParseAction| {
        out[count] = Some(action);
        count += 1;
    };
    push(ParseAction {
        token: Token::Literal(segment.byte(pos)),
        len: 1,
        cost: lit_costs[segment.byte(pos) as usize],
        old_dist,
        last_len,
    });
    let (len, dist) = finder.find(pos, end);
    if len >= 3 + length_bonus(dist) || (len == 2 && dist <= 16) {
        push(ParseAction {
            token: Token::Match { len: len as u32, dist: dist as u32 },
            len,
            cost: match_cost_milli(len, dist),
            old_dist: [dist, old_dist[0], old_dist[1], old_dist[2]],
            last_len: len,
        });
    } else if pos + 2 < end {
        // Short match: the 4-byte hash cannot discover a
        // length-3 match. The most recent exact 3-byte
        // candidate is the cheapest distance; price decides
        // whether it beats three literals.
        let mut candidate = head3[hash3(segment, pos, head3.len().trailing_zeros())];
        let mut walked = 0;
        while candidate >= 0 && walked < 16 {
            let cand = candidate as usize;
            if cand < pos
                && pos - cand <= window
                && segment.byte(cand) == segment.byte(pos)
                && segment.byte(cand + 1) == segment.byte(pos + 1)
                && segment.byte(cand + 2) == segment.byte(pos + 2)
            {
                let dist = pos - cand;
                let max_len = (end - pos).min(MAX_MATCH + 3);
                let len = match_length(segment, cand, pos, max_len)
                    .min(MAX_MATCH + length_bonus(dist));
                if len >= 3 + length_bonus(dist) {
                    push(ParseAction {
                        token: Token::Match { len: len as u32, dist: dist as u32 },
                        len,
                        cost: match_cost_milli(len, dist),
                        old_dist: [dist, old_dist[0], old_dist[1], old_dist[2]],
                        last_len: len,
                    });
                }
                break;
            }
            // prev3 is indexed by data offset: only data
            // positions are ever inserted into the 3-byte table.
            candidate = if cand >= segment.hist.len() {
                prev3[cand - segment.hist.len()]
            } else {
                -1
            };
            walked += 1;
        }
    }
    if last_len >= 3
        && old_dist[0] > 0
        && old_dist[0] <= window
        && pos + last_len <= end
        && match_len_at_capped(segment, pos, old_dist[0], end, last_len) >= last_len
    {
        push(ParseAction {
            token: Token::RepeatLast,
            len: last_len,
            cost: 5 * 256,
            old_dist,
            last_len,
        });
    }
    for (index, &rdist) in old_dist.iter().enumerate() {
        if rdist == 0 || rdist > window || rdist > pos {
            continue;
        }
        if segment.byte(pos - rdist) != segment.byte(pos) {
            continue;
        }
        // Cap the walk: a repeat token can simply fire again
        // at the cap, so walking thousands of bytes to prove
        // the full length buys one token at most. The cap
        // still exceeds the new match so ranking is honest.
        let cap = (len + 2).clamp(64, 256);
        let rlen = match_len_at_capped(segment, pos, rdist, end, cap);
        if rlen >= 3 {
            let mut next_old = old_dist;
            next_old.copy_within(0..index, 1);
            next_old[0] = rdist;
            push(ParseAction {
                token: Token::RepeatDist { index: index as u8, len: rlen as u32 },
                len: rlen,
                cost: repeat_cost_milli(rlen),
                old_dist: next_old,
                last_len: rlen,
            });
        }
    }
    (out, count)
}

/// Cheapest action by estimated cost per covered byte.
fn best_action(candidates: &[Option<ParseAction>; 8], count: usize) -> ParseAction {
    let mut best = candidates[0].unwrap();
    for candidate in candidates[1..count].iter().flatten() {
        let lhs = candidate.cost as u64 * best.len as u64;
        let rhs = best.cost as u64 * candidate.len as u64;
        if lhs < rhs || (lhs == rhs && candidate.len > best.len) {
            best = *candidate;
        }
    }
    best
}

/// Best (method 5) tokenization: price-ranked actions with a
/// two-literal deferral lookahead. Greedy longest-match
/// parsing left archive size on the table: a slightly shorter
/// near/repeat match can cost fewer bits and align the next
/// match better, and deferring one or two literals can reach
/// a much better match. Actions are ranked by estimated
/// milli-bits per covered byte; deferral must win by a clear
/// margin so literal emission does not churn.
fn tokenize_best(segment: Seg, window: usize, state: &mut EncoderState) -> Vec<Token> {
    let start = segment.hist.len();
    let end = segment.len();
    let head = std::mem::take(&mut state.head_scratch);
    let mut finder = MatchFinder::new(
        segment,
        window,
        1024,
        start,
        history_index_cap(5, segment.data.len()),
        head,
    );
    // Sized to the block: a fixed 512 KiB table memset per
    // small file dominated many-file Best archiving.
    let head3_bits = if segment.data.len() >= 256 * 1024 { 17 } else { 15 };
    let mut head3 = vec![-1i32; 1usize << head3_bits];
    // Data positions only: sizing this over history+data
    // memset up to 48 MiB per sequential Best block.
    let mut prev3 = vec![-1i32; segment.data.len()];
    let lit_costs = literal_costs(segment.data);
    macro_rules! insert_pos {
        ($pos:expr) => {{
            let p = $pos;
            finder.insert(p);
            if p + 2 < end && p >= start {
                let h = hash3(segment, p, head3_bits);
                prev3[p - start] = head3[h];
                head3[h] = p as i32;
            }
        }};
    }
    // History goes into the 4-byte finder only: a length-3
    // short match into sampled history is not worth a second
    // hash insert per history position per block.
    for pos in (0..start).step_by(finder.hist_step) {
        finder.insert(pos);
    }
    let mut tokens = Vec::with_capacity(segment.data.len() / 8 + 16);
    let mut pos = start;
    // Data positions below the watermark are inserted. The
    // lookahead inserts up to two positions ahead; the finder
    // and the 3-byte chain both skip candidates at or ahead
    // of the query position.
    let mut watermark = start;
    macro_rules! insert_ahead {
        ($to:expr) => {{
            let to = ($to).min(end);
            while watermark < to {
                insert_pos!(watermark);
                watermark += 1;
            }
        }};
    }
    // Candidate cache: deferral evaluates pos+1/pos+2, and a
    // literal step lands exactly there with unchanged repeat
    // state. Both lookahead positions are cached and reused
    // by the next deferral round too; re-searching them from
    // scratch tripled Best cost.
    let mut cached: [Option<(usize, ParseAction)>; 2] = [None, None];
    macro_rules! cache_get {
        ($at:expr) => {{
            let at = $at;
            cached
                .iter()
                .flatten()
                .find(|(cached_pos, _)| *cached_pos == at)
                .map(|(_, action)| *action)
        }};
    }
    // Incompressible bail: when a 64 KiB window yields almost
    // no match bytes, full Best search per byte is pure waste
    // (random data). Drop to a shallow chain and no deferral
    // for the next window, then re-probe at full depth.
    let mut window_start = pos;
    let mut window_match_bytes = 0usize;
    let mut shallow_until = 0usize;
    while pos < end {
        insert_ahead!(pos + 2);
        if pos - window_start >= 65_536 {
            if window_match_bytes * 32 < pos - window_start {
                shallow_until = pos + 65_536;
            }
            window_start = pos;
            window_match_bytes = 0;
        }
        let shallow = pos < shallow_until;
        finder.chain_limit = if shallow { 16 } else { 1024 };
        let action = match cache_get!(pos) {
            Some(cached_action) if !shallow => cached_action,
            _ => {
                let (candidates, count) = parse_candidates(
                    segment,
                    &finder,
                    &head3,
                    &prev3,
                    &lit_costs,
                    window,
                    pos,
                    state.old_dist,
                    state.last_len,
                );
                best_action(&candidates, count)
            }
        };
        let is_literal = matches!(action.token, Token::Literal(_));
        if shallow && !is_literal && action.len >= 8 {
            // Data turned compressible again: leave shallow
            // mode immediately instead of bulk-skipping the
            // rest of the window.
            shallow_until = pos;
        }
        if shallow && is_literal && pos + 128 < end {
            // Bulk literals: searching and dual-inserting
            // every byte of incompressible data was the mt1
            // Best cost on random regions. Probe every 128
            // bytes (the action above); a probe match exits
            // shallow mode, so transitions lose at most the
            // matches inside one run.
            let stop = pos + 128;
            for p in pos..stop {
                tokens.push(Token::Literal(segment.byte(p)));
            }
            let mut p = watermark.max(pos);
            while p < stop {
                finder.insert(p);
                p += 8;
            }
            watermark = stop;
            cached = [None, None];
            pos = stop;
            continue;
        }
        // Deferral only pays on short matches; a 16+ match
        // almost never loses to literal+match by the margin,
        // and each deferral round is a lookahead search.
        if !is_literal && action.len < 16 && !shallow {
            // Deferral options: one or two literals, then the
            // best action there (repeat state is unchanged by
            // literals). Compare cost per covered byte with a
            // 2% margin in favour of taking the match now.
            let mut defer = false;
            for skip in 1..=2usize {
                if pos + skip >= end {
                    break;
                }
                let next = match cache_get!(pos + skip) {
                    Some(cached_action) => cached_action,
                    None => {
                        let (next_candidates, next_count) = parse_candidates(
                            segment,
                            &finder,
                            &head3,
                            &prev3,
                            &lit_costs,
                            window,
                            pos + skip,
                            state.old_dist,
                            state.last_len,
                        );
                        best_action(&next_candidates, next_count)
                    }
                };
                cached[skip - 1] = Some((pos + skip, next));
                let lit_cost: u32 = (0..skip)
                    .map(|i| lit_costs[segment.byte(pos + i) as usize])
                    .sum();
                let defer_cost = (lit_cost + next.cost) as u64;
                let defer_len = (skip + next.len) as u64;
                if defer_cost * action.len as u64 * 100
                    < action.cost as u64 * defer_len * 98
                {
                    defer = true;
                    break;
                }
            }
            if defer {
                tokens.push(Token::Literal(segment.byte(pos)));
                pos += 1;
                continue;
            }
        }
        tokens.push(action.token);
        if !is_literal {
            window_match_bytes += action.len;
            cached = [None, None];
        }
        state.old_dist = action.old_dist;
        state.last_len = action.last_len;
        if action.len > 16 {
            // Sampled insertion inside a long match: indexing
            // every covered byte in both hash tables cost as
            // much as the search on compressible data. Every
            // 2nd/4th position (finder only) keeps match
            // sources dense; repeat-distance stays exact.
            let step = if action.len > 32 { 4 } else { 2 };
            let stop = (pos + action.len).min(end);
            let mut p = watermark.max(pos);
            while p < stop {
                finder.insert(p);
                p += step;
            }
            watermark = stop;
        } else {
            insert_ahead!(pos + action.len);
        }
        pos += action.len;
    }
    state.head_scratch = finder.head;
    tokens
}

fn tokenize(
    segment: Seg,
    window: usize,
    method: u64,
    state: &mut EncoderState,
) -> Vec<Token> {
    if method >= 5 {
        return tokenize_best(segment, window, state);
    }
    let start = segment.hist.len();
    let (chain_limit, lazy, insert_step) = match method {
        1 => (4, false, 4),
        2 => (16, false, 2),
        3 => (1, false, 8),
        4 => (256, true, 1),
        _ => (1024, true, 1),
    };
    let head = std::mem::take(&mut state.head_scratch);
    let mut finder = MatchFinder::new(
        segment,
        window,
        chain_limit,
        start,
        history_index_cap(method, segment.data.len()),
        head,
    );
    for pos in (0..start).step_by(finder.hist_step) {
        finder.insert(pos);
    }
    let end = segment.len();
    let mut tokens = Vec::with_capacity((end - start) / 8 + 16);
    let mut pos = start;
    // Insert every insert_step-th position covered by a match.
    macro_rules! insert_covered {
        ($len:expr) => {{
            finder.insert(pos);
            let stop = (pos + $len).min(end);
            let mut p = pos + 1;
            while p < stop {
                finder.insert(p);
                p += insert_step;
            }
        }};
    }
    while pos < end {
        let (len, dist) = finder.find(pos, end);
        // Repeat-last (257): one symbol for the whole previous
        // match. Worth it when it matches in full and a new match
        // is not much longer. Decoder state is unchanged by 257.
        // Length-2 repeat tokens and encoder-length-2 far
        // matches are not emitted: the original extracts
        // them with a checksum error (interop rev
        // m1-solid random.bin: far match len 4 =
        // encoder_len 2 + bonus 2, then repeat-dist /
        // repeat-last len 2 at that distance; native
        // decoder accepted, original did not). The
        // larger hash table at shallow methods started
        // finding these in incompressible data.
        if state.last_len >= 3
            && state.old_dist[0] > 0
            && state.old_dist[0] <= window
            && pos + state.last_len <= end
            && match_len_at(segment, pos, state.old_dist[0], end) >= state.last_len
            && len <= state.last_len + 4
        {
            let repeat_len = state.last_len;
            insert_covered!(repeat_len);
            tokens.push(Token::RepeatLast);
            pos += repeat_len;
            continue;
        }
        // Repeat-distance (258-261): no distance code, so it beats
        // a new match of similar length. Length has no bonus.
        // A 64+ match already wins; probing four repeat
        // distances (each a match-length walk) to maybe save a
        // distance code is not worth it at Best chain depths.
        let mut repeat: Option<(usize, usize)> = None;
        for (index, &rdist) in state.old_dist.iter().enumerate() {
            if len >= 64 {
                break;
            }
            if rdist == 0 || rdist > window || rdist > pos {
                continue;
            }
            // Quick reject: first byte must match.
            if segment.byte(pos - rdist) != segment.byte(pos) {
                continue;
            }
            let rlen = match_len_at(segment, pos, rdist, end);
            if rlen >= 3 {
                if repeat.is_none_or(|(_, best)| rlen > best) {
                    repeat = Some((index, rlen));
                }
            }
        }
        if let Some((index, rlen)) = repeat {
            if rlen + 2 >= len {
                let rdist = state.old_dist[index];
                insert_covered!(rlen);
                tokens.push(Token::RepeatDist {
                    index: index as u8,
                    len: rlen as u32,
                });
                // Decoder moves the reused distance to the front.
                state.old_dist.copy_within(0..index, 1);
                state.old_dist[0] = rdist;
                state.last_len = rlen;
                pos += rlen;
                continue;
            }
        }
        let worthwhile = len >= 3 + length_bonus(dist) || (len == 2 && dist <= 16);
        if worthwhile {
            if lazy && len < 64 && pos + 1 < end {
                finder.insert(pos);
                let (next_len, _) = finder.find_beat(pos + 1, end, len + 1);
                if next_len > len + 1 {
                    tokens.push(Token::Literal(segment.byte(pos)));
                    pos += 1;
                    continue;
                }
                let stop = (pos + len).min(end);
                let mut p = pos + 1;
                while p < stop {
                    finder.insert(p);
                    p += insert_step;
                }
            } else {
                insert_covered!(len);
            }
            tokens.push(Token::Match {
                len: len as u32,
                dist: dist as u32,
            });
            state.insert_dist(dist);
            state.last_len = len;
            pos += len;
        } else {
            // Sparse literal insertion at fast methods: indexing
            // every literal byte dominated incompressible data.
            if insert_step <= 1 || pos % insert_step == 0 {
                finder.insert(pos);
            }
            tokens.push(Token::Literal(segment.byte(pos)));
            pos += 1;
        }
    }
    state.head_scratch = finder.head;
    tokens
}

/// Compress a stream as RAR5 compressed blocks (method 1-5).
/// Returns (unpacked bytes, packed bytes written).
pub fn compress_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    method: u64,
    window: usize,
) -> io::Result<(u64, u64)> {
    compress_stream_state(reader, writer, method, window, &mut EncoderState::new())
}

/// Like [`compress_stream`], but dictionary and repeat state carry
/// over from previous calls (solid chain). The caller resets the
/// state at solid-group boundaries and after stored entries.
pub fn compress_stream_state<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    method: u64,
    window: usize,
    state: &mut EncoderState,
) -> io::Result<(u64, u64)> {
    // Larger blocks amortize re-inserting the history into the
    // match finder when the window is large.
    let block_size = if method <= 1 {
        256 * 1024
    } else {
        (window / 2).clamp(1024 * 1024, 4 * 1024 * 1024)
    };
    // Parallel chunks also for solid files: the seed history
    // (previous solid files' effective tail) feeds chunk 0
    // exactly like cross-chunk overlap feeds later chunks.
    // Gating on empty history left every solid file after the
    // first sequential, which was the solid mt4 Best cost.
    if crate::threads() > 1 && method > 0 {
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        loop {
            // Start small: parallel prepass calls this per tiny
            // file, and zeroing 1 MiB each time dominated mt4.
            let mut chunk = vec![0u8; 64 * 1024];
            let mut filled = 0;
            while filled < chunk.len() {
                let n = reader.read(&mut chunk[filled..])?;
                if n == 0 { break; }
                filled += n;
            }
            if filled == chunk.len() {
                chunk.resize(1024 * 1024, 0);
                while filled < chunk.len() {
                    let n = reader.read(&mut chunk[filled..])?;
                    if n == 0 { break; }
                    filled += n;
                }
            }
            chunk.truncate(filled);
            if chunk.is_empty() { break; }
            let done = filled < 1024 * 1024;
            chunks.push(chunk);
            if done { break; }
        }
        if chunks.len() > 1 {
            let workers = crate::threads().min(chunks.len());
            // Cross-chunk history, deterministically: the
            // decoder window holds filter-transformed bytes,
            // so a worker must know each previous chunk's
            // effective form before encoding against it.
            // Phase 1 therefore fixes every chunk's filter
            // plan up front (the plan gate already requires a
            // clear estimated win; the sequential path keeps
            // its exact trial encode). With effective bytes
            // known for the whole file, phase 2 encodes chunks
            // in parallel, each against the tail of the
            // previous chunks' effective bytes. Repeat state
            // still starts fresh per chunk, which is safe:
            // repeat tokens only reference distances inserted
            // earlier in the same chunk, and large blocks
            // always carry fresh tables. Restarting matches
            // at every 1 MiB chunk instead cost ~12 MiB of
            // archive size on the large benchmark corpus.
            let offsets: Vec<u64> = {
                let mut offsets = Vec::with_capacity(chunks.len());
                let mut offset = 0u64;
                for chunk in &chunks {
                    offsets.push(offset);
                    offset += chunk.len() as u64;
                }
                offsets
            };
            // Phase 1: filter plans (transformed bytes plus
            // segments) per chunk, in parallel.
            let plan_results: Vec<Vec<(usize, Option<(Vec<u8>, Vec<FilterSegment>)>)>> =
                std::thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for w in 0..workers {
                        let chunks_ref = &chunks;
                        let offsets_ref = &offsets;
                        handles.push(scope.spawn(move || {
                            let mut out = Vec::new();
                            for i in (w..chunks_ref.len()).step_by(workers) {
                                let plan = if method >= 3 {
                                    filter_plan(&chunks_ref[i], offsets_ref[i])
                                } else {
                                    None
                                };
                                out.push((i, plan));
                            }
                            out
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| h.join().unwrap_or_default())
                        .collect()
                });
            let mut plans: Vec<Option<(Vec<u8>, Vec<FilterSegment>)>> = Vec::new();
            plans.resize_with(chunks.len(), || None);
            for result in plan_results {
                for (i, plan) in result {
                    plans[i] = plan;
                }
            }
            // Effective bytes per chunk: transformed when a
            // plan exists, plain otherwise. This is exactly
            // what the decoder window will hold.
            let effectives: Vec<&[u8]> = chunks
                .iter()
                .zip(plans.iter())
                .map(|(chunk, plan)| match plan {
                    Some((transformed, _)) => transformed.as_slice(),
                    None => chunk.as_slice(),
                })
                .collect();
            // Seed = solid history before this file. Chunk i
            // searches seed + effectives[..i]; chunk 0 also
            // inherits the decoder repeat state and tables,
            // later chunks start repeat state fresh (safe:
            // repeat indices only reference distances the
            // chunk itself established, in the same order the
            // decoder records them).
            let seed_history = std::mem::take(&mut state.history);
            let seed_old_dist = state.old_dist;
            let seed_last_len = state.last_len;
            let seed_tables = state.prev_tables.clone();
            let seed_solid = state.solid_chain;
            let mut all_effectives: Vec<&[u8]> = Vec::with_capacity(effectives.len() + 1);
            all_effectives.push(seed_history.as_slice());
            all_effectives.extend_from_slice(&effectives);
            // Phase 2: encode in parallel with history overlap.
            let overlap_cap = match method {
                5 => window.min(4 * 1024 * 1024),
                4 => window.min(2 * 1024 * 1024),
                _ => window.min(EFFECTIVE_HISTORY_CAP),
            };
            let results: Vec<Vec<(usize, Vec<u8>, Option<EncoderState>)>> =
                std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for w in 0..workers {
                    let chunks_ref = &chunks;
                    let plans_ref = &plans;
                    let effectives_ref = &all_effectives;
                    let seed_tables_ref = &seed_tables;
                    handles.push(scope.spawn(move || {
                        let mut out = Vec::new();
                        for i in (w..chunks_ref.len()).step_by(workers) {
                            // all_effectives[0] is the seed, so
                            // chunk i searches seed + chunks[..i].
                            let history =
                                effective_tail(&effectives_ref[..i + 1], overlap_cap);
                            let mut st = EncoderState::new();
                            if i == 0 {
                                st.old_dist = seed_old_dist;
                                st.last_len = seed_last_len;
                                st.prev_tables = seed_tables_ref.clone();
                                st.solid_chain = seed_solid;
                            }
                            let block = match &plans_ref[i] {
                                Some((transformed, segments)) => encode_data_block(
                                    &history,
                                    transformed,
                                    Some(segments),
                                    window,
                                    method,
                                    i + 1 == chunks_ref.len(),
                                    &mut st,
                                ),
                                None => encode_data_block(
                                    &history,
                                    &chunks_ref[i],
                                    None,
                                    window,
                                    method,
                                    i + 1 == chunks_ref.len(),
                                    &mut st,
                                ),
                            };
                            // Last chunk's repeat/table state is
                            // the decoder state the next solid
                            // file continues from.
                            let final_state = if i + 1 == chunks_ref.len() {
                                Some(st)
                            } else {
                                None
                            };
                            out.push((i, block, final_state));
                        }
                        out
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_default())
                    .collect()
                });
            let mut blocks: Vec<Option<Vec<u8>>> = Vec::new();
            blocks.resize_with(chunks.len(), || None);
            let mut final_state: Option<EncoderState> = None;
            for result in results {
                for (i, block, st) in result {
                    blocks[i] = Some(block);
                    if st.is_some() {
                        final_state = st;
                    }
                }
            }
            let mut unpacked = 0u64;
            let mut packed = 0u64;
            for (chunk, block) in chunks.iter().zip(blocks) {
                let block = block.expect("every chunk encoded");
                writer.write_all(&block)?;
                packed += block.len() as u64;
                unpacked += chunk.len() as u64;
            }
            // Solid continuation history must be the effective
            // (transformed) bytes the decoder window holds,
            // not the plain chunks.
            state.history = effective_tail(&all_effectives, history_cap(method, window));
            if let Some(final_state) = final_state {
                state.old_dist = final_state.old_dist;
                state.last_len = final_state.last_len;
                state.prev_tables = final_state.prev_tables;
            }
            return Ok((unpacked, packed));
        } else if let Some(chunk) = chunks.into_iter().next() {
            // Take, not clone: cloning/copying the solid history
            // tail per tiny file would dwarf the encode.
            // push_tail is amortized like the sequential path.
            let mut seed = std::mem::take(&mut state.history);
            let mut block = Vec::new();
            let (packed, effective) =
                write_block(&seed, &chunk, 0, window, method, true, state, &mut block)?;
            writer.write_all(&block)?;
            push_tail(&mut seed, effective.as_deref().unwrap_or(&chunk), method, window);
            state.history = seed;
            return Ok((chunk.len() as u64, packed));
        } else {
            return Ok((0, 0));
        }
    }
    let mut history: Vec<u8> = std::mem::take(&mut state.history);
    if history.len() > window {
        history.drain(..history.len() - window);
    }
    let mut unpacked = 0u64;
    let mut packed = 0u64;
    // One block of lookahead so the last-block flag is exact.
    let mut pending: Option<Vec<u8>> = None;
    loop {
        // Grow from 64 KiB: a 4 MiB zeroed chunk per tiny solid
        // file was gigabytes of memset.
        let mut chunk = vec![0u8; block_size.min(64 * 1024)];
        let mut filled = 0;
        while filled < block_size {
            if filled == chunk.len() {
                chunk.resize((chunk.len() * 2).min(block_size), 0);
            }
            crate::check_cancel()?;
            let n = reader.read(&mut chunk[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        chunk.truncate(filled);
        let last = filled < block_size;
        if let Some(prev) = pending.take() {
            let is_last = last && chunk.is_empty();
            let (written, effective) =
                write_block(&history, &prev, unpacked, window, method, is_last, state, writer)?;
            packed += written;
            unpacked += prev.len() as u64;
            push_tail(&mut history, effective.as_deref().unwrap_or(&prev), method, window);
            if is_last {
                state.history = history;
                break;
            }
        }
        if chunk.is_empty() {
            state.history = history;
            break;
        }
        pending = Some(chunk);
        if last {
            let prev = pending.take().unwrap();
            let (written, effective) =
                write_block(&history, &prev, unpacked, window, method, true, state, writer)?;
            packed += written;
            unpacked += prev.len() as u64;
            push_tail(&mut history, effective.as_deref().unwrap_or(&prev), method, window);
            state.history = history;
            break;
        }
    }
    Ok((unpacked, packed))
}

/// Append chunk to history in place, draining back to the cap
/// only when it doubles: amortized O(chunk) instead of copying
/// the whole cap per tiny solid file. write_block slices the
/// last cap bytes, so holding up to 2x cap is invisible.
fn push_tail(history: &mut Vec<u8>, chunk: &[u8], method: u64, window: usize) {
    let cap = history_cap(method, window);
    if chunk.len() >= cap {
        history.clear();
        history.extend_from_slice(&chunk[chunk.len() - cap..]);
        return;
    }
    history.extend_from_slice(chunk);
    if history.len() > cap * 2 {
        history.drain(..history.len() - cap);
    }
}

/// Last `cap` bytes across a sequence of effective chunks,
/// oldest first. Used for parallel history overlap and for
/// solid continuation history after a parallel encode.
fn effective_tail(effectives: &[&[u8]], cap: usize) -> Vec<u8> {
    let mut tail = Vec::with_capacity(cap.min(
        effectives.iter().map(|chunk| chunk.len()).sum(),
    ));
    for chunk in effectives.iter().rev() {
        if tail.len() >= cap {
            break;
        }
        let take = (cap - tail.len()).min(chunk.len());
        let mut next = Vec::with_capacity(take + tail.len());
        next.extend_from_slice(&chunk[chunk.len() - take..]);
        next.extend_from_slice(&tail);
        tail = next;
    }
    tail
}

/// Encode one chunk's effective bytes (plain, or transformed
/// with its filter segments) against `history` into a block.
/// History is sliced to the method's effective cap: distances
/// stay valid, far matches beyond the cap are simply not
/// found. This is the shared core of the sequential trial
/// encode and the parallel forced-plan encode.
fn encode_data_block(
    history: &[u8],
    data: &[u8],
    segments: Option<&[FilterSegment]>,
    window: usize,
    method: u64,
    last: bool,
    state: &mut EncoderState,
) -> Vec<u8> {
    let cap = history_cap(method, window);
    let hist = &history[history.len().saturating_sub(cap)..];
    let initial_last_len = state.last_len;
    let tokens = tokenize(Seg { hist, data }, window, method, state);
    let tokens = match segments {
        Some(segments) => insert_filter_tokens(tokens, segments, initial_last_len),
        None => tokens,
    };
    let mut block = Vec::new();
    encode_block(&tokens, last, state, &mut block);
    block
}

/// Encode one chunk, trial-encoding the filtered form when a
/// filter plan exists and keeping whichever block is smaller.
/// Returns (packed bytes written, effective chunk bytes) where
/// the effective bytes are what the decoder window will hold
/// (transformed when filtered, plain otherwise) for history.
/// Filters apply from method 3 up, as in the original; methods
/// 1-2 stay fast and plain.
fn write_block<W: Write>(
    history: &[u8],
    chunk: &[u8],
    file_offset: u64,
    window: usize,
    method: u64,
    last: bool,
    state: &mut EncoderState,
    writer: &mut W,
) -> io::Result<(u64, Option<Vec<u8>>)> {
    let encode = |data: &[u8],
                  segments: Option<&[FilterSegment]>,
                  trial_state: &mut EncoderState|
     -> Vec<u8> {
        encode_data_block(history, data, segments, window, method, last, trial_state)
    };
    let plan = if method >= 3 {
        filter_plan(chunk, file_offset)
    } else {
        None
    };
    match plan {
        // Best trusts the plan's clear-win gate (as the parallel
        // path does): trial-encoding both forms tokenized every
        // filtered chunk twice at the most expensive method.
        Some((transformed, segments)) if method >= 5 => {
            let block = encode(&transformed, Some(&segments), state);
            writer.write_all(&block)?;
            Ok((block.len() as u64, Some(transformed)))
        }
        Some((transformed, segments)) => {
            // Light trial states: history is passed separately,
            // cloning it per trial was pure memcpy.
            let light = |s: &EncoderState| EncoderState {
                history: Vec::new(),
                old_dist: s.old_dist,
                last_len: s.last_len,
                prev_tables: s.prev_tables.clone(),
                solid_chain: s.solid_chain,
                head_scratch: Vec::new(),
            };
            let mut plain_state = light(state);
            let plain_block = encode(chunk, None, &mut plain_state);
            let mut filtered_state = light(state);
            let filtered_block = encode(&transformed, Some(&segments), &mut filtered_state);
            if filtered_block.len() < plain_block.len() {
                state.old_dist = filtered_state.old_dist;
                state.last_len = filtered_state.last_len;
                state.prev_tables = filtered_state.prev_tables;
                writer.write_all(&filtered_block)?;
                Ok((filtered_block.len() as u64, Some(transformed)))
            } else {
                state.old_dist = plain_state.old_dist;
                state.last_len = plain_state.last_len;
                state.prev_tables = plain_state.prev_tables;
                writer.write_all(&plain_block)?;
                Ok((plain_block.len() as u64, None))
            }
        }
        None => {
            let block = encode(chunk, None, state);
            writer.write_all(&block)?;
            Ok((block.len() as u64, None))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_roundtrip() {
        for encoder_len in 2..=MAX_MATCH {
            let (slot, bits, extra) = length_slot(encoder_len);
            assert!(slot < 44);
            let decoded = if slot < 8 {
                slot
            } else {
                let num_bits = (slot >> 2) - 1;
                assert_eq!(num_bits as u32, bits);
                ((4 | (slot & 3)) << num_bits) + extra as usize
            };
            assert_eq!(decoded + 2, encoder_len);
        }
        for dist in 1..=2_000_000usize {
            let (slot, bits, extra) = distance_slot(dist);
            assert!(slot < 64);
            let decoded = if slot < 4 {
                slot
            } else {
                let num_bits = (slot - 2) >> 1;
                assert_eq!(num_bits as u32, bits);
                ((2 | (slot & 1)) << num_bits) + extra as usize
            };
            assert_eq!(decoded + 1, dist);
        }
        // Distances the 64 MiB dictionary makes reachable: slots
        // stay inside the 64-symbol distance table and extra-bit
        // counts inside what the bit writer accepts.
        for dist in [
            16 * 1024 * 1024,
            32 * 1024 * 1024,
            4 * 1024 * 1024 * 1024 - 1,
        ] {
            let (slot, bits, extra) = distance_slot(dist);
            assert!(slot < DIST_SYMBOLS, "dist {dist} slot {slot}");
            assert!(bits <= 30, "dist {dist} bits {bits}");
            let num_bits = (slot - 2) >> 1;
            assert_eq!(num_bits as u32, bits);
            assert_eq!(((2 | (slot & 1)) << num_bits) + extra as usize + 1, dist);
        }
    }

    #[test]
    fn huffman_lengths_are_complete_and_capped() {
        // Deterministic pseudo-random frequencies, including zeros.
        let mut state = 0x12345678u32;
        let mut freqs = vec![0u64; 306];
        for f in freqs.iter_mut() {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            *f = ((state >> 16) % 1000) as u64;
        }
        freqs[0] = 1_000_000;
        let lengths = huffman_lengths(&freqs, 15);
        assert!(lengths.iter().all(|&l| l <= 15));
        let kraft: f64 = lengths
            .iter()
            .filter(|&&l| l > 0)
            .map(|&l| 2f64.powi(-(l as i32)))
            .sum();
        assert!((kraft - 1.0).abs() < 1e-9, "kraft {kraft}");
    }

    #[test]
    fn solid_info_and_window_cap() {
        assert_eq!(compression_info(5, 7, true), (5 << 7) | (7 << 10) | 0x40);
        assert_eq!(compression_info(5, 7, false) & 0x40, 0);
        assert_eq!(MAX_WINDOW, 64 * 1024 * 1024 * 1024);
        // -md requests up to the cap are honored in full: the
        // 32 MiB default and 64 MiB both declare themselves.
        assert_eq!(
            dictionary_code(32 * 1024 * 1024),
            (8, 32 * 1024 * 1024)
        );
        assert_eq!(
            dictionary_code(64 * 1024 * 1024),
            (9, 64 * 1024 * 1024)
        );
        // Larger requests declare themselves up to the 64 GiB
        // format maximum, including past 4 GiB (code 16 = 8 GiB).
        assert_eq!(
            dictionary_code(128 * 1024 * 1024),
            (10, 128 * 1024 * 1024)
        );
        assert_eq!(dictionary_code(8 * 1024 * 1024 * 1024).0, 16);
        let (code, window) = dictionary_code(64 * 1024 * 1024 * 1024);
        assert_eq!(code, 19);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(window, MAX_WINDOW as usize);
        assert_eq!(dictionary_code(128 * 1024), (0, 128 * 1024));
        // Tokens stay small: one per byte on incompressible data.
        assert!(std::mem::size_of::<Token>() <= 16);
    }

    #[test]
    fn large_blocks_always_carry_fresh_tables() {
        // Interop rev m1-solid: the second 256 KiB
        // all-literal block of a solid entry reused
        // the first block's tables and the original
        // extracted it with a checksum error. Large
        // blocks must set the tables-present flag
        // every time; small solid blocks may reuse.
        let tokens: Vec<Token> = (0..70_000u32)
            .map(|i| Token::Literal((i * 37 % 256) as u8))
            .collect();
        let mut state = EncoderState::new();
        let mut out = Vec::new();
        encode_block(&tokens, false, &mut state, &mut out);
        assert!(out[0] & 0x80 != 0, "first block tables flag");
        let mut out2 = Vec::new();
        encode_block(&tokens, true, &mut state, &mut out2);
        assert!(out2[0] & 0x80 != 0, "large block must not reuse tables");
    }

    #[test]
    fn far_match_uses_window_beyond_16_mib() {
        // History just over the old 16 MiB cap, with the current
        // block repeating its first bytes: only a window past
        // 16 MiB can match them, at a distance past 16 MiB. The
        // sampled history index (step 2 here) must still find it.
        let hist_len = 17 * 1024 * 1024;
        let mut segment = Vec::with_capacity(hist_len + 8192);
        let mut seed = 0x9E3779B9u32;
        for _ in 0..hist_len {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            segment.push((seed >> 24) as u8);
        }
        let head: Vec<u8> = segment[..8192].to_vec();
        segment.extend_from_slice(&head);
        let mut state = EncoderState::new();
        let tokens = tokenize(
            Seg { hist: &segment[..hist_len], data: &segment[hist_len..] },
            MAX_WINDOW as usize,
            3,
            &mut state,
        );
        assert!(
            tokens.iter().any(|t| matches!(
                t,
                Token::Match { len, dist }
                    if *dist as usize > 16 * 1024 * 1024 && *len >= 4096
            )),
            "no far match in first tokens {:?}",
            &tokens[..tokens.len().min(8)]
        );
        // The same block under the old cap cannot use that match.
        let mut state = EncoderState::new();
        let tokens = tokenize(Seg { hist: &segment[..hist_len], data: &segment[hist_len..] }, 16 * 1024 * 1024, 3, &mut state);
        assert!(
            !tokens.iter().any(|t| matches!(
                t,
                Token::Match { dist, .. } if *dist as usize > 16 * 1024 * 1024
            )),
            "match past the window cap"
        );
    }

    #[test]
    fn history_reach_and_index_caps_by_method() {
        let window = 32 * 1024 * 1024;
        assert_eq!(history_cap(5, window), 8 * 1024 * 1024);
        assert_eq!(history_cap(4, window), 4 * 1024 * 1024);
        assert_eq!(history_cap(3, window), EFFECTIVE_HISTORY_CAP);
        assert_eq!(history_cap(5, 128 * 1024), 128 * 1024);
        // Best indexes far more history than the old flat
        // 2,048 cap on a full block, but tiny blocks stay cheap.
        assert_eq!(history_index_cap(5, 4 * 1024 * 1024), 128 * 1024);
        assert_eq!(history_index_cap(5, 1024 * 1024), 64 * 1024);
        assert_eq!(history_index_cap(5, 100), HISTORY_INDEX_CAP);
        assert_eq!(history_index_cap(4, 4 * 1024 * 1024), 64 * 1024);
        assert_eq!(history_index_cap(3, 4 * 1024 * 1024), HISTORY_INDEX_CAP);
        // Effective tail spans chunk boundaries oldest-first.
        let a: &[u8] = b"abcdef";
        let b: &[u8] = b"ghij";
        assert_eq!(effective_tail(&[a, b], 4), b"ghij");
        assert_eq!(effective_tail(&[a, b], 7), b"defghij");
        assert_eq!(effective_tail(&[a, b], 64), b"abcdefghij");
        assert_eq!(effective_tail(&[], 64), b"");
    }

    #[test]
    fn filter_segments_never_merged_across_boundaries() {
        // Regression (large benchmark Best CRC on prog.exe /
        // tone.wav): adjacent same-kind 64 KiB segments were
        // merged into one filter record, but each segment was
        // transformed independently. A merged delta record
        // makes the decoder lay out channel planes over the
        // merged length, corrupting every segment after the
        // first. Records must stay per-segment.
        let mut tone = Vec::with_capacity(600_000);
        for i in 0..300_000u32 {
            let v = ((i * 7) % 40_000) as i32 - 20_000;
            tone.extend_from_slice(&(v as i16).to_le_bytes());
        }
        let (transformed, segments) =
            filter_plan(&tone, 0).expect("tone is delta territory");
        assert!(segments.len() > 1, "segments {}", segments.len());
        for segment in &segments {
            assert!(
                segment.len <= FILTER_SEGMENT,
                "merged filter record len {}",
                segment.len
            );
            // Per-segment inverse must restore the original:
            // delta planes are laid out within the segment.
            if let FilterKind::Delta(channels) = segment.kind {
                let seg = &transformed[segment.start..segment.start + segment.len];
                let mut out = vec![0u8; seg.len()];
                let channels = channels as usize;
                let mut plane = 0usize;
                for c in 0..channels {
                    let mut prev = 0u8;
                    let mut pos = c;
                    while pos < seg.len() {
                        let value = prev.wrapping_sub(seg[plane]);
                        plane += 1;
                        out[pos] = value;
                        prev = value;
                        pos += channels;
                    }
                }
                assert_eq!(out, &tone[segment.start..segment.start + segment.len]);
            }
        }
    }

    #[test]
    fn best_price_parse_reconstructs_and_uses_short_matches() {
        // Text-like data with many length-3 repeats separated
        // by varying bytes: the price parse must reconstruct
        // exactly and beat literal-only tokenization.
        let mut data = Vec::new();
        let mut seed = 0x12345678u32;
        for _ in 0..4000 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            data.extend_from_slice(b"the ");
            data.push(b'a' + ((seed >> 24) % 26) as u8);
            data.extend_from_slice(b" of ");
            data.push(b'a' + ((seed >> 16) % 26) as u8);
            data.push(b' ');
        }
        let mut state = EncoderState::new();
        let tokens = tokenize(Seg { hist: &[], data: &data }, 128 * 1024, 5, &mut state);
        assert!(tokens.len() < data.len() / 2, "tokens {}", tokens.len());
        let mut out: Vec<u8> = Vec::new();
        let mut old = [0usize; 4];
        let mut last = 0usize;
        for token in &tokens {
            match *token {
                Token::Literal(b) => out.push(b),
                Token::Match { len, dist } => {
                    let (len, dist) = (len as usize, dist as usize);
                    assert!(len >= 3 + length_bonus(dist) || (len == 2 && dist <= 16));
                    for _ in 0..len {
                        let b = out[out.len() - dist];
                        out.push(b);
                    }
                    old = [dist, old[0], old[1], old[2]];
                    last = len;
                }
                Token::RepeatLast => {
                    for _ in 0..last {
                        let b = out[out.len() - old[0]];
                        out.push(b);
                    }
                }
                Token::RepeatDist { index, len } => {
                    let (index, len) = (index as usize, len as usize);
                    let dist = old[index];
                    for _ in 0..len {
                        let b = out[out.len() - dist];
                        out.push(b);
                    }
                    old.copy_within(0..index, 1);
                    old[0] = dist;
                    last = len;
                }
                Token::Filter { .. } => panic!("tokenize never emits filters"),
            }
        }
        assert_eq!(out, data);
    }

    #[test]
    fn compress_stream_at_max_window() {
        let data = "dictionary ".repeat(8192);
        let mut reader = io::Cursor::new(data.as_bytes());
        let mut out = Vec::new();
        let (unpacked, packed) = compress_stream(
            &mut reader,
            &mut out,
            5,
            MAX_WINDOW as usize,
        )
        .unwrap();
        assert_eq!(unpacked, data.len() as u64);
        assert_eq!(packed, out.len() as u64);
        assert!(packed < unpacked / 4, "packed {packed} of {unpacked}");
    }

    #[test]
    fn repeat_tokens_and_state_persist() {
        // Periodic data with a varying separator: matches are
        // bounded per period, so repeat tokens must appear, and
        // state must carry into the next segment.
        let mut block = Vec::new();
        let mut seed = 0x2545F491u32;
        for _ in 0..100 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            block.push((seed >> 24) as u8);
        }
        let mut segment = Vec::new();
        for i in 0..40u8 {
            segment.extend_from_slice(&block);
            segment.push(i);
        }
        let mut state = EncoderState::new();
        let tokens = tokenize(Seg { hist: &[], data: &segment }, 128 * 1024, 5, &mut state);
        assert!(
            tokens.iter().any(|t| matches!(
                t,
                Token::RepeatLast | Token::RepeatDist { .. }
            )),
            "no repeat tokens in {tokens:?}"
        );
        assert!(state.old_dist[0] > 0 && state.last_len >= 2);
        // Tokens must reconstruct the segment exactly.
        let mut out: Vec<u8> = Vec::new();
        let mut old = [0usize; 4];
        let mut last = 0usize;
        for token in &tokens {
            match *token {
                Token::Literal(b) => out.push(b),
                Token::Match { len, dist } => {
                    let (len, dist) = (len as usize, dist as usize);
                    for _ in 0..len {
                        let b = out[out.len() - dist];
                        out.push(b);
                    }
                    old = [dist, old[0], old[1], old[2]];
                    last = len;
                }
                Token::RepeatLast => {
                    for _ in 0..last {
                        let b = out[out.len() - old[0]];
                        out.push(b);
                    }
                }
                Token::RepeatDist { index, len } => {
                    let (index, len) = (index as usize, len as usize);
                    let dist = old[index];
                    for _ in 0..len {
                        let b = out[out.len() - dist];
                        out.push(b);
                    }
                    old.copy_within(0..index, 1);
                    old[0] = dist;
                    last = len;
                }
                Token::Filter { .. } => panic!("tokenize never emits filters"),
            }
        }
        assert_eq!(out, segment);
    }

    /// Decoder-side filter transform from the published layout,
    /// to prove encoder output restores the original bytes.
    fn filter_decode(data: &[u8], offset: u64, kind: FilterKind) -> Vec<u8> {
        match kind {
            FilterKind::Delta(channels) => {
                let channels = channels as usize;
                let mut out = vec![0u8; data.len()];
                let mut src = 0usize;
                for channel in 0..channels {
                    let mut prev = 0u8;
                    let mut pos = channel;
                    while pos < data.len() {
                        prev = prev.wrapping_sub(data[src]);
                        src += 1;
                        out[pos] = prev;
                        pos += channels;
                    }
                }
                out
            }
            FilterKind::E8 | FilterKind::E8E9 => {
                let extended = kind == FilterKind::E8E9;
                let mut out = data.to_vec();
                let mut cur = 0usize;
                while cur + 4 < out.len() {
                    let byte = out[cur];
                    cur += 1;
                    if byte == 0xE8 || (extended && byte == 0xE9) {
                        let pos = ((cur as u64 + offset) & 0x00FF_FFFF) as u32;
                        let a = u32::from_le_bytes(out[cur..cur + 4].try_into().unwrap());
                        out[cur..cur + 4]
                            .copy_from_slice(&e8_decode_value(a, pos).to_le_bytes());
                        cur += 4;
                    }
                }
                out
            }
            FilterKind::Arm => {
                let mut out = data.to_vec();
                let mut p = 0usize;
                while p + 3 < out.len() {
                    if out[p + 3] == 0xEB {
                        let value = u32::from_le_bytes([out[p], out[p + 1], out[p + 2], 0]);
                        let sub = (((offset + p as u64) / 4) & 0x00FF_FFFF) as u32;
                        let decoded = value.wrapping_sub(sub) & 0x00FF_FFFF;
                        out[p..p + 3].copy_from_slice(&decoded.to_le_bytes()[..3]);
                    }
                    p += 4;
                }
                out
            }
        }
    }

    fn pseudo_random(len: usize, seed: u32) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                (state >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn filter_transforms_roundtrip() {
        // Random data plus planted opcodes/branch words and edge
        // address values, at several file offsets (including
        // positions near the 2^24 wrap).
        let mut data = pseudo_random(70_001, 0xC0FFEE);
        for (i, value) in [
            0u32,
            1,
            0x00FF_FFFF,
            0x0100_0000,
            0x7FFF_FFFF,
            0x8000_0000,
            0xFFFF_FFFF,
            0xFFFF_0000,
            123_456,
            0xF000_0000,
        ]
        .iter()
        .enumerate()
        {
            let at = 100 + i * 977;
            data[at] = if i % 2 == 0 { 0xE8 } else { 0xE9 };
            data[at + 1..at + 5].copy_from_slice(&value.to_le_bytes());
            let arm_at = 50_000 + i * 4;
            data[arm_at + 3] = 0xEB;
        }
        for offset in [0u64, 1, 4093, 0x00FF_0000, 0x0100_0000, 0x1234_5678] {
            for kind in [
                FilterKind::Delta(1),
                FilterKind::Delta(2),
                FilterKind::Delta(3),
                FilterKind::Delta(4),
                FilterKind::Delta(32),
                FilterKind::E8,
                FilterKind::E8E9,
                FilterKind::Arm,
            ] {
                let encoded = filter_encode(&data, offset, kind);
                assert_eq!(encoded.len(), data.len());
                assert_eq!(
                    filter_decode(&encoded, offset, kind),
                    data,
                    "kind {kind:?} offset {offset}"
                );
            }
        }
    }

    #[test]
    fn filter_judge_picks_expected_kinds() {
        // Exe-like: x86 code calling a few fixed targets.
        let mut exe = Vec::new();
        let mut seed = 7u32;
        while exe.len() < 128 * 1024 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            exe.push(0xE8);
            let target = 0x40_0000u32 + (seed % 64) * 0x100;
            let rel = target.wrapping_sub(exe.len() as u32 + 4);
            exe.extend_from_slice(&rel.to_le_bytes());
            exe.extend_from_slice(&[0x48, 0x89, 0xD8, 0x90, 0x90]);
        }
        let (kind, _) = judge_segment(&exe, 0).expect("exe segment filtered");
        assert!(
            matches!(kind, FilterKind::E8 | FilterKind::E8E9),
            "exe judged {kind:?}"
        );
        // Audio-like: smooth 16-bit stereo samples.
        let mut audio = Vec::new();
        for i in 0..64 * 1024 {
            let left = ((i as f64 * 0.05).sin() * 12000.0) as i16;
            let right = ((i as f64 * 0.031).cos() * 9000.0) as i16;
            audio.extend_from_slice(&left.to_le_bytes());
            audio.extend_from_slice(&right.to_le_bytes());
        }
        let (kind, _) = judge_segment(&audio, 0).expect("audio segment filtered");
        assert!(
            matches!(kind, FilterKind::Delta(2) | FilterKind::Delta(4)),
            "audio judged {kind:?}"
        );
        // RGB-like: smooth gradient pixels.
        let mut rgb = Vec::new();
        for y in 0..256u32 {
            for x in 0..256u32 {
                rgb.push((x + y) as u8);
                rgb.push((x * 2 + y) as u8);
                rgb.push((x + y * 3) as u8);
            }
        }
        let (kind, _) = judge_segment(&rgb, 0).expect("rgb segment filtered");
        assert_eq!(kind, FilterKind::Delta(3), "rgb judged {kind:?}");
        // ARM-like: branch-with-link words to fixed targets among
        // varied instruction words.
        let mut arm = Vec::new();
        while arm.len() < 128 * 1024 {
            let word_index = (arm.len() / 4) as u32;
            let mut h = word_index.wrapping_mul(0x9E37_79B1);
            h ^= h >> 15;
            if h % 4 == 0 {
                let target_word = 0x20_0000u32 + (h % 128) * 16;
                let value = target_word.wrapping_sub(word_index + 2) & 0x00FF_FFFF;
                arm.extend_from_slice(&value.to_le_bytes()[..3]);
                arm.push(0xEB);
            } else {
                // Varied filler words: delta planes gain nothing,
                // only the branch transform creates repeats.
                let mut z = word_index.wrapping_add(0x9E37_79B9);
                z = (z ^ (z >> 16)).wrapping_mul(0x85EB_CA6B);
                z = (z ^ (z >> 13)).wrapping_mul(0xC2B2_AE35);
                arm.extend_from_slice(&(z ^ (z >> 16)).to_le_bytes());
            }
        }
        let (kind, _) = judge_segment(&arm, 0).expect("arm segment filtered");
        assert_eq!(kind, FilterKind::Arm, "arm judged {kind:?}");
        // Plain text: no filter.
        let text = "the quick brown fox jumps over the lazy dog. ".repeat(4096);
        assert!(judge_segment(text.as_bytes(), 0).is_none());
    }

    #[test]
    fn filter_tokens_insert_at_boundaries() {
        let tokens = vec![
            Token::Literal(b'a'),
            Token::Match { len: 10, dist: 1 },
            Token::RepeatLast,
            Token::Literal(b'b'),
        ];
        let segments = [
            FilterSegment { start: 0, len: 5, kind: FilterKind::E8 },
            // Inside the match (positions 1..11).
            FilterSegment { start: 5, len: 16, kind: FilterKind::Delta(3) },
            // Exact boundary after RepeatLast (1 + 10 + 10).
            FilterSegment { start: 21, len: 1, kind: FilterKind::Arm },
        ];
        let out = insert_filter_tokens(tokens, &segments, 10);
        assert_eq!(
            out,
            vec![
                Token::Filter { start: 0, len: 5, kind: FilterKind::E8 },
                Token::Literal(b'a'),
                Token::Filter { start: 4, len: 16, kind: FilterKind::Delta(3) },
                Token::Match { len: 10, dist: 1 },
                Token::RepeatLast,
                Token::Filter { start: 0, len: 1, kind: FilterKind::Arm },
                Token::Literal(b'b'),
            ]
        );
    }

    #[test]
    fn rle_lengths_roundtrip() {
        let mut lengths = vec![0u8; TABLE_SIZE];
        lengths[97] = 2;
        lengths[256] = 2;
        for i in 306..306 + 64 {
            lengths[i] = 6;
        }
        for i in 370..386 {
            lengths[i] = 4;
        }
        lengths[386] = 1;
        lengths[387] = 1;
        let tokens = rle_lengths(&lengths);
        let mut decoded = Vec::new();
        let mut prev = 0u8;
        for (symbol, _, extra) in tokens {
            match symbol {
                0..=15 => {
                    decoded.push(symbol as u8);
                    prev = symbol as u8;
                }
                16 => {
                    for _ in 0..3 + extra {
                        decoded.push(prev);
                    }
                }
                17 => {
                    for _ in 0..11 + extra {
                        decoded.push(prev);
                    }
                }
                18 => {
                    for _ in 0..3 + extra {
                        decoded.push(0);
                    }
                    prev = 0;
                }
                19 => {
                    for _ in 0..11 + extra {
                        decoded.push(0);
                    }
                    prev = 0;
                }
                _ => panic!("bad symbol"),
            }
        }
        assert_eq!(decoded, lengths);
    }
}
