//! RAR5 compressed-data encoder (methods 1-5), clean-room from the
//! published RAR5 format layout: byte-aligned compressed blocks, each
//! with a 20-symbol level Huffman table describing the code lengths of
//! the Main (306), Distance (64), Align (16) and Length (44) tables,
//! followed by MSB-first Huffman-coded literals and LZ matches.
//!
//! Literals, new matches and repeat-distance tokens are emitted
//! (256 is the filter token and is never emitted: filters transform
//! the data before LZ and interact with block/solid boundaries, so
//! they are deliberately not implemented); the Align table is fixed
//! at length 4 for every symbol, so the low distance nibble is its
//! own code. That keeps the encoder small while producing a
//! standard stream any RAR5 reader decodes.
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
/// Encoder window cap. Larger -md requests are honored up to this;
/// the declared dictionary in the header is the window actually
/// used. 16 MiB bounds transient memory (history + segment + the
/// match finder's per-position chain) to roughly 100 MiB worst case.
pub const MAX_WINDOW: u64 = 16 * 1024 * 1024;
pub const MIN_WINDOW: u64 = 128 * 1024;

/// Dictionary code for the compression-info field: window = 128 KiB
/// shifted left by the code. Returns (code, window bytes).
pub fn dictionary_code(requested: u64) -> (u64, usize) {
    let want = requested.clamp(MIN_WINDOW, MAX_WINDOW);
    let mut code = 0u64;
    while (MIN_WINDOW << (code + 1)) <= want {
        code += 1;
    }
    (code, (MIN_WINDOW << code) as usize)
}

/// Compression-info vint for a method (1-5), dictionary code and
/// solid flag (bit 6: dictionary carries over from previous files).
pub fn compression_info(method: u64, dict_code: u64, solid: bool) -> u64 {
    (method << 7) | (dict_code << 10) | if solid { 0x40 } else { 0 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    Literal(u8),
    Match { len: usize, dist: usize },
    /// Symbol 257: repeat last length at most recent distance.
    RepeatLast,
    /// Symbols 258-261: repeat recent distance `index` (0 = most
    /// recent) with an explicit length (no distance length bonus).
    RepeatDist { index: usize, len: usize },
}

/// Decoder-visible encoder state: dictionary tail plus repeat
/// state. Reset for a new solid group; carried across files in a
/// solid chain exactly as the decoder carries it.
#[derive(Default)]
pub struct EncoderState {
    history: Vec<u8>,
    old_dist: [usize; 4],
    last_len: usize,
}

impl EncoderState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn reset(&mut self) {
        self.history.clear();
        self.old_dist = [0; 4];
        self.last_len = 0;
    }
    fn insert_dist(&mut self, dist: usize) {
        self.old_dist = [dist, self.old_dist[0], self.old_dist[1], self.old_dist[2]];
    }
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
    let mut lengths = vec![0u8; freqs.len()];
    let leaves: Vec<(u64, Vec<usize>)> = freqs
        .iter()
        .enumerate()
        .filter(|(_, &f)| f > 0)
        .map(|(s, &f)| (f, vec![s]))
        .collect();
    if leaves.is_empty() {
        return lengths;
    }
    if leaves.len() == 1 {
        lengths[leaves[0].1[0]] = 1;
        return lengths;
    }
    let mut sorted = leaves.clone();
    sorted.sort_by_key(|(w, _)| *w);
    let mut list = sorted.clone();
    for _ in 1..max_len {
        let mut packages: Vec<(u64, Vec<usize>)> = Vec::new();
        let mut i = 0;
        while i + 1 < list.len() {
            let weight = list[i].0.saturating_add(list[i + 1].0);
            let mut symbols = list[i].1.clone();
            symbols.extend_from_slice(&list[i + 1].1);
            packages.push((weight, symbols));
            i += 2;
        }
        // Merge packages with the original leaves, by weight.
        let mut merged = Vec::with_capacity(packages.len() + sorted.len());
        let (mut a, mut b) = (0, 0);
        while a < packages.len() || b < sorted.len() {
            if b >= sorted.len() || (a < packages.len() && packages[a].0 <= sorted[b].0) {
                merged.push(packages[a].clone());
                a += 1;
            } else {
                merged.push(sorted[b].clone());
                b += 1;
            }
        }
        list = merged;
    }
    for (_, symbols) in list.iter().take(2 * leaves.len() - 2) {
        for &s in symbols {
            lengths[s] += 1;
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
fn rle_lengths(lengths: &[u8]) -> Vec<(usize, u32, u32)> {
    let mut tokens = Vec::new();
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

fn encode_block(tokens: &[Token], last: bool, out: &mut Vec<u8>) {
    // Frequencies.
    let mut main_freq = [0u64; MAIN_SYMBOLS];
    let mut dist_freq = [0u64; DIST_SYMBOLS];
    let mut length_freq = [0u64; LENGTH_SYMBOLS];
    for token in tokens {
        match *token {
            Token::Literal(b) => main_freq[b as usize] += 1,
            Token::Match { len, dist } => {
                let encoder_len = len - length_bonus(dist);
                let (slot, _, _) = length_slot(encoder_len);
                main_freq[262 + slot] += 1;
                dist_freq[distance_slot(dist).0] += 1;
            }
            Token::RepeatLast => main_freq[257] += 1,
            Token::RepeatDist { index, len } => {
                main_freq[258 + index] += 1;
                length_freq[length_slot(len).0] += 1;
            }
        }
    }
    // Every table needs at least two coded symbols for a complete code.
    let ensure_two = |freq: &mut [u64]| {
        if freq.iter().filter(|&&f| f > 0).count() < 2 {
            for f in freq.iter_mut() {
                if *f == 0 {
                    *f = 1;
                    break;
                }
            }
        }
    };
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
    let main_codes = canonical_codes(&main_lengths);
    let dist_codes = canonical_codes(&dist_lengths);
    let length_codes = canonical_codes(&length_lengths);

    let mut bw = BitWriter::new();
    for &len in &level_lengths {
        bw.write_bits(len as u32, 4);
    }
    for &(symbol, extra_bits, extra) in &rle {
        let (code, len) = level_codes[symbol];
        bw.write_bits(code, len as u32);
        bw.write_bits(extra, extra_bits);
    }
    for token in tokens {
        match *token {
            Token::Literal(b) => {
                let (code, len) = main_codes[b as usize];
                bw.write_bits(code, len as u32);
            }
            Token::Match { len, dist } => {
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
                let (code, code_len) = main_codes[258 + index];
                bw.write_bits(code, code_len as u32);
                let (slot, extra_bits, extra) = length_slot(len);
                let (lcode, llen) = length_codes[slot];
                bw.write_bits(lcode, llen as u32);
                bw.write_bits(extra, extra_bits);
            }
        }
    }
    let (payload, payload_bits) = bw.finish();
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
        | 0x80; // tables present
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

struct MatchFinder<'a> {
    data: &'a [u8],
    head: Vec<i32>,
    prev: Vec<i32>,
    window: usize,
    chain_limit: usize,
}

impl<'a> MatchFinder<'a> {
    fn new(data: &'a [u8], window: usize, chain_limit: usize) -> Self {
        Self {
            data,
            head: vec![-1; 1 << 15],
            prev: vec![-1; data.len()],
            window,
            chain_limit,
        }
    }
    fn hash(&self, pos: usize) -> usize {
        let v = (self.data[pos] as u32) << 16
            | (self.data[pos + 1] as u32) << 8
            | self.data[pos + 2] as u32;
        ((v.wrapping_mul(0x9E3779B1)) >> 17) as usize & ((1 << 15) - 1)
    }
    fn insert(&mut self, pos: usize) {
        if pos + 2 < self.data.len() {
            let h = self.hash(pos);
            self.prev[pos] = self.head[h];
            self.head[h] = pos as i32;
        }
    }
    /// Longest match at `pos` within the window; (len, dist), len 0 if none.
    fn find(&self, pos: usize, end: usize) -> (usize, usize) {
        if pos + 2 >= end {
            return (0, 0);
        }
        let max_len = (end - pos).min(MAX_MATCH + 3);
        let mut best = (0usize, 0usize);
        let mut candidate = self.head[self.hash(pos)];
        let mut chain = 0;
        while candidate >= 0 && chain < self.chain_limit {
            let cand = candidate as usize;
            let dist = pos - cand;
            if dist == 0 || dist > self.window {
                break;
            }
            // Quick reject on the byte that would extend the best match.
            if best.0 == 0 || (best.0 < max_len && self.data[cand + best.0] == self.data[pos + best.0]) {
                let mut len = 0;
                while len < max_len && self.data[cand + len] == self.data[pos + len] {
                    len += 1;
                }
                if len > best.0 && len >= 2 + length_bonus(dist) {
                    best = (len, dist);
                    if len >= max_len {
                        break;
                    }
                }
            }
            candidate = self.prev[cand];
            chain += 1;
        }
        if best.0 > 0 {
            // Cap so encoder_len (len - bonus) fits the length slots.
            let cap = MAX_MATCH + length_bonus(best.1);
            best.0 = best.0.min(cap);
        }
        best
    }
}

/// Match length at an exact distance (repeat-distance candidate),
/// capped at what a length slot can express.
fn match_len_at(segment: &[u8], pos: usize, dist: usize, end: usize) -> usize {
    if dist == 0 || dist > pos {
        return 0;
    }
    let max_len = (end - pos).min(MAX_MATCH);
    let mut len = 0;
    while len < max_len && segment[pos - dist + len] == segment[pos + len] {
        len += 1;
    }
    len
}

fn tokenize(
    segment: &[u8],
    start: usize,
    window: usize,
    method: u64,
    state: &mut EncoderState,
) -> Vec<Token> {
    let (chain_limit, lazy, insert_step) = match method {
        1 => (4, false, 4),
        2 => (16, false, 2),
        3 => (64, false, 1),
        4 => (256, true, 1),
        _ => (1024, true, 1),
    };
    let mut finder = MatchFinder::new(segment, window, chain_limit);
    for pos in 0..start {
        finder.insert(pos);
    }
    let end = segment.len();
    let mut tokens = Vec::new();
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
        if state.last_len >= 2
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
        let mut repeat: Option<(usize, usize)> = None;
        for (index, &rdist) in state.old_dist.iter().enumerate() {
            if rdist == 0 || rdist > window {
                continue;
            }
            let rlen = match_len_at(segment, pos, rdist, end);
            if rlen >= 3 || (rlen == 2 && index == 0) {
                if repeat.is_none_or(|(_, best)| rlen > best) {
                    repeat = Some((index, rlen));
                }
            }
        }
        if let Some((index, rlen)) = repeat {
            if rlen + 2 >= len {
                let rdist = state.old_dist[index];
                insert_covered!(rlen);
                tokens.push(Token::RepeatDist { index, len: rlen });
                // Decoder moves the reused distance to the front.
                state.old_dist.copy_within(0..index, 1);
                state.old_dist[0] = rdist;
                state.last_len = rlen;
                pos += rlen;
                continue;
            }
        }
        let worthwhile = len >= 3 || (len == 2 && dist <= 16);
        if worthwhile {
            if lazy && len < 64 && pos + 1 < end {
                finder.insert(pos);
                let (next_len, _) = finder.find(pos + 1, end);
                if next_len > len + 1 {
                    tokens.push(Token::Literal(segment[pos]));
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
            tokens.push(Token::Match { len, dist });
            state.insert_dist(dist);
            state.last_len = len;
            pos += len;
        } else {
            finder.insert(pos);
            tokens.push(Token::Literal(segment[pos]));
            pos += 1;
        }
    }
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
    let mut history: Vec<u8> = std::mem::take(&mut state.history);
    if history.len() > window {
        history.drain(..history.len() - window);
    }
    let mut unpacked = 0u64;
    let mut packed = 0u64;
    // One block of lookahead so the last-block flag is exact.
    let mut pending: Option<Vec<u8>> = None;
    loop {
        let mut chunk = vec![0u8; block_size];
        let mut filled = 0;
        while filled < block_size {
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
            packed += write_block(&history, &prev, window, method, is_last, state, writer)?;
            unpacked += prev.len() as u64;
            history = tail(&history, &prev, window);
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
            packed += write_block(&history, &prev, window, method, true, state, writer)?;
            unpacked += prev.len() as u64;
            state.history = tail(&history, &prev, window);
            break;
        }
    }
    Ok((unpacked, packed))
}

fn tail(history: &[u8], chunk: &[u8], window: usize) -> Vec<u8> {
    if chunk.len() >= window {
        chunk[chunk.len() - window..].to_vec()
    } else {
        let keep = window - chunk.len();
        let from = history.len().saturating_sub(keep);
        let mut next = history[from..].to_vec();
        next.extend_from_slice(chunk);
        next
    }
}

fn write_block<W: Write>(
    history: &[u8],
    chunk: &[u8],
    window: usize,
    method: u64,
    last: bool,
    state: &mut EncoderState,
    writer: &mut W,
) -> io::Result<u64> {
    let mut segment = Vec::with_capacity(history.len() + chunk.len());
    segment.extend_from_slice(history);
    segment.extend_from_slice(chunk);
    let tokens = tokenize(&segment, history.len(), window, method, state);
    let mut block = Vec::new();
    encode_block(&tokens, last, &mut block);
    writer.write_all(&block)?;
    Ok(block.len() as u64)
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
        let (code, window) = dictionary_code(1024 * 1024 * 1024);
        assert_eq!(window, MAX_WINDOW as usize);
        assert_eq!(128 * 1024usize << code, window);
        assert_eq!(dictionary_code(128 * 1024), (0, 128 * 1024));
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
        let tokens = tokenize(&segment, 0, 128 * 1024, 5, &mut state);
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
                    let dist = old[index];
                    for _ in 0..len {
                        let b = out[out.len() - dist];
                        out.push(b);
                    }
                    old.copy_within(0..index, 1);
                    old[0] = dist;
                    last = len;
                }
            }
        }
        assert_eq!(out, segment);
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
