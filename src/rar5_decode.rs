//! Native RAR5 decoder, batches 1-2: container parsing, listing
//! metadata, store-method extraction, and LZ decompression for
//! compressed methods 1-5 (Huffman tables, literals, matches,
//! repeat distances, delta/E8/E8E9/ARM filters, solid state).
//!
//! Clean-room basis: our own encoder (`create_rar5`,
//! `rar5_compress`), the published RAR5 format layout, and
//! observed behavior. No UnRAR source was read for this module.
//!
//! Scope limits (explicit errors, never wrong bytes):
//! - Encrypted entries / header encryption: not yet (batch 3).
//! - Split/volume continuation: not yet (batch 4).
//! - BLAKE2sp checksum verification: digest is surfaced on the
//!   entry but not yet verified (CRC32 is verified).
//! - Original-created archives may use block splits, table
//!   reuse, level-table zero escapes and filter placements our
//!   encoder never emits; those paths are implemented from the
//!   format layout but still need oracle-fixture confirmation
//!   (see DECODER-HARNESS.md) before the flag defaults on.
//!
//! Wiring: only used when `RUSTRAR_NATIVE_DECODE=1`; the default
//! extraction path is unchanged.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

#[cfg(test)]
mod lz_tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustrar-rar5-lz-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    // ---- Batch 2: LZ decompression ----

    fn compressible(n: usize) -> Vec<u8> {
        let words: &[&[u8]] = &[
            b"the quick brown fox ",
            b"jumps over the lazy dog. ",
            b"RustRAR native decoder ",
            b"0123456789 ",
        ];
        let mut out = Vec::with_capacity(n);
        let mut i = 0usize;
        while out.len() < n {
            out.extend_from_slice(words[i % words.len()]);
            i += 1;
        }
        out.truncate(n);
        out
    }

    /// Hand-built archive from pre-compressed payloads, so tests
    /// control method/solid/dictionary without env switches.
    /// Each entry: (name, unpacked data, packed payload, method,
    /// solid, dict_code).
    fn build_archive(
        dir: &Path,
        entries: &[(&str, &[u8], &[u8], u64, bool, u64)],
    ) -> PathBuf {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(SIGNATURE);
        let solid_any = entries.iter().any(|e| e.4);
        let mut main_body = Vec::new();
        crate::write_vint(&mut main_body, if solid_any { 0x0004 } else { 0 });
        bytes.extend_from_slice(&crate::rar5_block(1, 0, None, None, &main_body));
        for (name, data, packed, method, solid, dict_code) in entries {
            let mut body = Vec::new();
            crate::write_vint(&mut body, 0x0004); // CRC present
            crate::write_vint(&mut body, data.len() as u64);
            crate::write_vint(&mut body, 0o100644);
            body.extend_from_slice(&crc32(data).to_le_bytes());
            crate::write_vint(
                &mut body,
                crate::rar5_compress::compression_info(*method, *dict_code, *solid),
            );
            crate::write_vint(&mut body, 1); // Unix
            crate::write_vint(&mut body, name.len() as u64);
            body.extend_from_slice(name.as_bytes());
            bytes.extend_from_slice(&crate::rar5_block(
                2,
                0x0002,
                None,
                Some(packed.len() as u64),
                &body,
            ));
            bytes.extend_from_slice(packed);
        }
        bytes.extend_from_slice(&crate::rar_end_volume_header(false));
        let archive = dir.join("lz.rar");
        fs::write(&archive, &bytes).unwrap();
        archive
    }

    fn compress(data: &[u8], method: u64, window: usize) -> Vec<u8> {
        let mut state = crate::rar5_compress::EncoderState::new();
        compress_state(data, method, window, &mut state)
    }

    fn compress_state(
        data: &[u8],
        method: u64,
        window: usize,
        state: &mut crate::rar5_compress::EncoderState,
    ) -> Vec<u8> {
        let mut packed = Vec::new();
        let mut reader: &[u8] = data;
        crate::rar5_compress::compress_stream_state(
            &mut reader,
            &mut packed,
            method,
            window,
            state,
        )
        .unwrap();
        packed
    }

    fn extract_all(archive: &Path) -> Vec<(String, Vec<u8>)> {
        let mut ar = Archive::open(archive).unwrap();
        let mut out = Vec::new();
        while let Some(e) = ar.next_entry().unwrap() {
            let mut buf = Vec::new();
            ar.extract_to(&e, &mut buf).unwrap();
            out.push((e.name_lossy(), buf));
        }
        out
    }

    #[test]
    fn lz_roundtrip_methods_1_to_5() {
        let dir = temp_dir("lz-methods");
        let data = compressible(300_000);
        for method in 1..=5u64 {
            let packed = compress(&data, method, 128 * 1024);
            assert!(packed.len() < data.len() / 4, "method {method} must compress");
            let archive = build_archive(
                &dir,
                &[("a.txt", &data, &packed, method, false, 0)],
            );
            let got = extract_all(&archive);
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].1, data, "method {method}");
        }
        // Tiny and empty-ish payloads, single literal runs.
        for data in [&b"x"[..], b"aaaa", &[7u8; 5000][..]] {
            let packed = compress(data, 3, 128 * 1024);
            let archive = build_archive(&dir, &[("t.bin", data, &packed, 3, false, 0)]);
            assert_eq!(extract_all(&archive)[0].1, data);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lz_solid_chain_and_skip() {
        let dir = temp_dir("lz-solid");
        let first = compressible(80_000);
        // Second file repeats the first: matches reach back into
        // the previous file's dictionary only when solid.
        let mut second = first.clone();
        second.extend_from_slice(b"tail that differs");
        let mut state = crate::rar5_compress::EncoderState::new();
        state.solid_chain = true;
        let packed1 = compress_state(&first, 3, 128 * 1024, &mut state);
        let packed2 = compress_state(&second, 3, 128 * 1024, &mut state);
        let archive = build_archive(
            &dir,
            &[
                ("one.txt", &first, &packed1, 3, false, 0),
                ("two.txt", &second, &packed2, 3, true, 0),
            ],
        );
        let got = extract_all(&archive);
        assert_eq!(got[0].1, first);
        assert_eq!(got[1].1, second);
        // Skipping the first entry must not corrupt the second:
        // next_entry decodes the pending solid predecessor.
        let mut ar = Archive::open(&archive).unwrap();
        let _skipped = ar.next_entry().unwrap().unwrap();
        // Begin extraction (as the real caller does) without
        // extracting the skipped entry itself.
        ar.extraction_begun = true;
        let e2 = ar.next_entry().unwrap().unwrap();
        let mut buf = Vec::new();
        ar.extract_to(&e2, &mut buf).unwrap();
        assert_eq!(buf, second);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lz_filters_and_large_window() {
        let dir = temp_dir("lz-filters");
        // Smooth 16-bit ramp: delta filter territory at method 5.
        let mut ramp = Vec::with_capacity(400_000);
        for i in 0..200_000u32 {
            let v = (i * 3) % 60_000;
            ramp.extend_from_slice(&(v as u16).to_le_bytes());
        }
        let packed = compress(&ramp, 5, 1024 * 1024);
        let archive = build_archive(&dir, &[("ramp.bin", &ramp, &packed, 5, false, 3)]);
        assert_eq!(extract_all(&archive)[0].1, ramp);
        // x86 call pattern: E8 filter territory.
        let mut code = Vec::with_capacity(400_000);
        let mut addr = 0x1000u32;
        while code.len() < 400_000 {
            code.push(0xE8);
            code.extend_from_slice(&addr.to_le_bytes());
            code.extend_from_slice(&[0x90, 0x90, 0x90]);
            addr = addr.wrapping_add(0x40);
        }
        let packed = compress(&code, 5, 1024 * 1024);
        let archive = build_archive(&dir, &[("code.bin", &code, &packed, 5, false, 3)]);
        assert_eq!(extract_all(&archive)[0].1, code);
        // Large window: repeat after 1.5 MiB, dictionary 32 MiB
        // (code 8). Distance exceeds the 128 KiB minimum window.
        let head = compressible(60_000);
        let mut big = head.clone();
        big.extend_from_slice(&compressible(1_500_000));
        big.extend_from_slice(&head);
        let packed = compress(&big, 3, 32 * 1024 * 1024);
        let archive = build_archive(&dir, &[("big.bin", &big, &packed, 3, false, 8)]);
        assert_eq!(extract_all(&archive)[0].1, big);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn filter_inverse_transforms() {
        // Delta: hand-encoded planes for channels=2.
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 % 251) as u8).collect();
        for channels in [1usize, 2, 3, 4, 32] {
            let mut planes = Vec::new();
            for c in 0..channels {
                let mut prev = 0u8;
                let mut pos = c;
                while pos < data.len() {
                    planes.push(prev.wrapping_sub(data[pos]));
                    prev = data[pos];
                    pos += channels;
                }
            }
            assert_eq!(delta_decode(&planes, channels), data, "channels {channels}");
        }
        // E8/E8E9 and ARM roundtrip through the encoder's
        // forward transform is covered by lz_filters_and_large_window;
        // here: decode of identity-ish data must not corrupt
        // non-opcode bytes.
        let plain = vec![0x90u8; 4096];
        assert_eq!(e8_decode(&plain, 0, true), plain);
        assert_eq!(arm_decode(&plain, 0), plain);
    }

    #[test]
    fn lz_corrupt_streams_error_never_panic() {
        let dir = temp_dir("lz-corrupt");
        let data = compressible(50_000);
        let packed = compress(&data, 3, 128 * 1024);
        let archive = build_archive(&dir, &[("a.txt", &data, &packed, 3, false, 0)]);
        let original = fs::read(&archive).unwrap();
        // Mutation sweep over the data area: every outcome is
        // either a clean error or byte-exact output (CRC guards
        // success), never a panic or wrong bytes.
        let data_start = original.len() - packed.len() - 20;
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..300 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let pos = data_start + (state as usize % packed.len());
            let mut mutated = original.clone();
            mutated[pos] ^= (state >> 32) as u8 | 1;
            fs::write(&archive, &mutated).unwrap();
            if let Ok(mut ar) = Archive::open(&archive) {
                if let Ok(Some(e)) = ar.next_entry() {
                    let mut buf = Vec::new();
                    if ar.extract_to(&e, &mut buf).is_ok() {
                        assert_eq!(buf, data, "mutation at {pos} gave wrong bytes");
                    }
                }
            }
        }
        // Truncations at every scale.
        for cut in [10usize, 100, 500, 2000] {
            let mut truncated = original.clone();
            truncated.truncate(original.len().saturating_sub(cut));
            fs::write(&archive, &truncated).unwrap();
            let Ok(mut ar) = Archive::open(&archive) else {
                continue; // truncated into the signature: clean error
            };
            match ar.next_entry() {
                Ok(Some(e)) => {
                    let mut buf = Vec::new();
                    assert!(ar.extract_to(&e, &mut buf).is_err(), "cut {cut}");
                }
                Ok(None) => panic!("cut {cut} lost the entry silently"),
                Err(_) => {}
            }
        }
        // Forged block header: valid checksum, absurd payload.
        let mut forged = packed.clone();
        forged[0] = 0xC7; // last + tables + 1 size byte + 8 valid bits
        forged[2] = 0xFF;
        forged[1] = 0x5A ^ forged[0] ^ forged[2];
        let archive = build_archive(&dir, &[("a.txt", &data, &forged, 3, false, 0)]);
        let mut ar = Archive::open(&archive).unwrap();
        let e = ar.next_entry().unwrap().unwrap();
        let mut buf = Vec::new();
        assert!(ar.extract_to(&e, &mut buf).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
use std::path::Path;

pub const SIGNATURE: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";
/// Header cap: spec headers are small; 2 MiB matches the cap our
/// volume writer already enforces on built archives.
const MAX_HEADER_SIZE: u64 = 2 * 1024 * 1024;
/// Name cap: hostile name lengths must not force allocation.
/// Real paths are far below this.
const MAX_NAME_SIZE: u64 = 64 * 1024;

pub fn enabled() -> bool {
    std::env::var("RUSTRAR_NATIVE_DECODE").is_ok_and(|v| v == "1")
}

/// True when the file starts with the RAR5 signature (no SFX
/// prefix). SFX-offset archives stay on the legacy path in
/// batch 1; the offset scan already exists elsewhere.
pub fn is_rar5(path: &Path) -> bool {
    let mut sig = [0u8; 8];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut sig))
        .is_ok_and(|()| &sig == SIGNATURE)
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn corrupt(what: &str) -> io::Error {
    bad(format!("corrupt RAR5 archive: {what} (bad archive)"))
}

/// Bounded vint: 7-bit little-endian groups, at most 10 bytes,
/// value must fit u64 (the 10th byte may only contribute bit 63).
fn read_vint(d: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val: u64 = 0;
    let mut shift = 0u32;
    loop {
        let b = *d.get(*pos)?;
        *pos += 1;
        if shift == 63 {
            if b & 0x7e != 0 {
                return None; // would overflow u64
            }
            val |= ((b & 0x01) as u64) << shift;
        } else {
            val |= ((b & 0x7f) as u64) << shift;
        }
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

// CRC32 (IEEE), table built per call site batch: extraction
// streams in chunks, so build once per entry via Crc32::new.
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

/// One file/service entry header. Data area location is retained
/// so the caller can extract or skip without re-parsing.
#[derive(Debug, Clone)]
#[allow(dead_code)] // metadata surface for later batches / verbose listing
pub struct Entry {
    /// Raw name bytes as stored (RAR5 names are UTF-8; invalid
    /// sequences are preserved for the caller's name decoding).
    pub name_bytes: Vec<u8>,
    pub is_dir: bool,
    pub is_service: bool,
    pub unpacked_size: u64,
    pub packed_size: u64,
    /// Unknown-unpacked-size flag (0x0008): unpacked_size is
    /// meaningless; store extraction uses packed_size.
    pub unknown_unpacked_size: bool,
    pub attributes: u64,
    /// Unix mtime seconds when the mtime field is present.
    pub mtime: Option<u32>,
    pub data_crc32: Option<u32>,
    /// BLAKE2sp digest from the hash extra record, when present.
    /// Surfaced, not yet verified (batch 1).
    pub blake2sp: Option<[u8; 32]>,
    /// Compression method 0 (store) .. 5.
    pub method: u64,
    pub solid: bool,
    /// Dictionary window bytes declared by compression info
    /// (128 KiB << code). Never allocated in batch 1.
    pub dictionary_size: u64,
    pub host_os: u64,
    pub is_encrypted: bool,
    /// Header flags: data continues from previous volume (0x0008)
    /// / in next volume (0x0010).
    pub split_before: bool,
    pub split_after: bool,
    data_offset: u64,
}

impl Entry {
    pub fn name_lossy(&self) -> String {
        String::from_utf8_lossy(&self.name_bytes).into_owned()
    }
}

pub struct Archive {
    file: File,
    file_len: u64,
    pos: u64,
    main_seen: bool,
    pub archive_flags: u64,
    /// Archive comment from a CMT service block, when seen while
    /// iterating. Iteration must reach the block to populate it.
    pub comment: Option<String>,
    finished: bool,
    /// Solid-chain decoder state (window, repeat distances,
    /// tables). Reset before any non-solid entry.
    state: DecodeState,
    /// Last entry handed out that has not been extracted yet.
    /// Once extraction has begun, a solid successor forces the
    /// pending entry to be decoded to a sink first, so skipping
    /// an entry (duplicate target, link) cannot corrupt the
    /// dictionary for the rest of the chain.
    pending: Option<Entry>,
    extraction_begun: bool,
}

impl Archive {
    pub fn open(path: &Path) -> io::Result<Archive> {
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();
        let mut sig = [0u8; 8];
        file.read_exact(&mut sig)
            .map_err(|_| corrupt("truncated signature"))?;
        if &sig != SIGNATURE {
            return Err(corrupt("not a RAR5 archive"));
        }
        Ok(Archive {
            file,
            file_len,
            pos: 8,
            main_seen: false,
            archive_flags: 0,
            comment: None,
            finished: false,
            state: DecodeState::default(),
            pending: None,
            extraction_begun: false,
        })
    }

    pub fn is_solid_archive(&self) -> bool {
        self.archive_flags & 0x0004 != 0
    }

    pub fn is_locked(&self) -> bool {
        self.archive_flags & 0x0010 != 0
    }

    fn read_exact_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(off))?;
        self.file.read_exact(buf)
    }

    /// Next file entry, skipping main/service/end blocks.
    /// Service CMT data is captured into `self.comment`.
    /// Returns Ok(None) at the end header or at a clean EOF on a
    /// block boundary (archives written without an end block).
    pub fn next_entry(&mut self) -> io::Result<Option<Entry>> {
        loop {
            if self.finished || self.pos >= self.file_len {
                self.finished = true;
                return Ok(None);
            }
            let block = self.read_block()?;
            match block.htype {
                1 => {
                    if self.main_seen {
                        return Err(corrupt("second main header"));
                    }
                    self.main_seen = true;
                    let mut p = 0usize;
                    self.archive_flags = read_vint(&block.body, &mut p)
                        .ok_or_else(|| corrupt("main header flags"))?;
                    // Volume-number field / locator extra: parsed
                    // by later batches; skip the data area (main
                    // headers carry none in practice).
                    self.pos = block.data_end;
                }
                2 | 3 => {
                    if !self.main_seen {
                        return Err(corrupt("file block before main header"));
                    }
                    let entry = parse_file_header(&block)?;
                    self.pos = block.data_end;
                    if block.htype == 3 {
                        if entry.name_bytes == b"CMT" {
                            let data = self.read_data(&entry)?;
                            self.comment =
                                Some(String::from_utf8_lossy(&data).into_owned());
                        }
                        continue;
                    }
                    // Solid successor after an unextracted entry:
                    // decode the pending entry to a sink so the
                    // dictionary/repeat state is exact. Listing
                    // (no extraction begun) never pays for this.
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
                4 => {
                    return Err(bad(
                        "password required: header-encrypted RAR5 archive \
                         is not supported by the native decoder yet",
                    ));
                }
                5 => {
                    self.finished = true;
                    self.pos = block.data_end;
                    return Ok(None);
                }
                _ => {
                    // Unknown header type: skip only when the
                    // skip-if-unknown flag (0x0004) allows it.
                    if block.hflags & 0x0004 == 0 {
                        return Err(corrupt(&format!(
                            "unknown header type {}",
                            block.htype
                        )));
                    }
                    self.pos = block.data_end;
                }
            }
        }
    }

    fn read_block(&mut self) -> io::Result<Block> {
        let start = self.pos;
        // Header CRC (4) + size vint (<=10 bytes) + header.
        let avail = self.file_len - start;
        if avail < 5 {
            return Err(corrupt("truncated header"));
        }
        let mut prefix = [0u8; 14];
        let want = avail.min(prefix.len() as u64) as usize;
        self.read_exact_at(start, &mut prefix[..want])?;
        let mut p = 4usize;
        let hsize = read_vint(&prefix[..want], &mut p)
            .ok_or_else(|| corrupt("header size"))?;
        if hsize > MAX_HEADER_SIZE {
            return Err(corrupt("header too large"));
        }
        let header_start = start + p as u64;
        let header_end = header_start
            .checked_add(hsize)
            .filter(|&e| e <= self.file_len)
            .ok_or_else(|| corrupt("truncated header"))?;
        let mut header = vec![0u8; hsize as usize];
        self.read_exact_at(header_start, &mut header)?;
        let stored_crc = u32::from_le_bytes(prefix[..4].try_into().unwrap());
        let mut crc = Crc32::new();
        crc.update(&prefix[4..p]);
        crc.update(&header);
        if crc.finish() != stored_crc {
            return Err(corrupt("header CRC mismatch"));
        }
        let mut hp = 0usize;
        let htype = read_vint(&header, &mut hp)
            .ok_or_else(|| corrupt("header type"))?;
        let hflags = read_vint(&header, &mut hp)
            .ok_or_else(|| corrupt("header flags"))?;
        let extra_size = if hflags & 0x0001 != 0 {
            read_vint(&header, &mut hp)
                .ok_or_else(|| corrupt("extra area size"))?
        } else {
            0
        };
        let data_size = if hflags & 0x0002 != 0 {
            read_vint(&header, &mut hp)
                .ok_or_else(|| corrupt("data area size"))?
        } else {
            0
        };
        if extra_size as usize > header.len().saturating_sub(hp) {
            return Err(corrupt("extra area overruns header"));
        }
        let body_end = header.len() - extra_size as usize;
        let data_end = header_end
            .checked_add(data_size)
            .filter(|&e| e <= self.file_len)
            .ok_or_else(|| corrupt("truncated data area"))?;
        Ok(Block {
            htype,
            hflags,
            body: header[hp..body_end].to_vec(),
            extra: header[body_end..].to_vec(),
            data_offset: header_end,
            data_size,
            data_end,
        })
    }

    fn read_data(&mut self, entry: &Entry) -> io::Result<Vec<u8>> {
        // Only for small service data (comment). Cap hard.
        if entry.packed_size > 16 * 1024 * 1024 {
            return Err(corrupt("service data too large"));
        }
        let mut buf = vec![0u8; entry.packed_size as usize];
        self.read_exact_at(entry.data_offset, &mut buf)?;
        Ok(buf)
    }

    /// Extract an entry (store or compressed methods 1-5) to
    /// `out`, verifying CRC32 when present. Returns bytes
    /// written. On checksum failure the caller must discard
    /// whatever was written (partial file policy is the
    /// caller's, matching existing extract). Entries must be
    /// extracted in archive order; a solid entry depends on the
    /// state left by its predecessors.
    pub fn extract_to(&mut self, entry: &Entry, out: &mut dyn Write) -> io::Result<u64> {
        if entry.is_encrypted {
            return Err(bad(
                "password required: encrypted RAR5 entry is not \
                 supported by the native decoder yet",
            ));
        }
        if entry.split_before || entry.split_after {
            return Err(bad(
                "unsupported split/volume RAR5 entry in native decoder yet (bad archive)",
            ));
        }
        self.extraction_begun = true;
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.data_offset == entry.data_offset)
        {
            self.pending = None;
        }
        if entry.is_dir {
            return Ok(0);
        }
        if !entry.solid {
            self.state.reset();
        }
        // Declared dictionary bounds the retained window; the
        // window itself only grows with bytes actually decoded,
        // so a forged 1 GiB dictionary allocates nothing upfront.
        self.state.window_cap = (entry.dictionary_size as usize).max(128 * 1024);
        let written = if entry.method == 0 {
            self.extract_store(entry, out)?
        } else {
            self.extract_lz(entry, out)?
        };
        if entry.method == 0 && !entry.solid {
            // A stored entry breaks the solid chain (the encoder
            // resets likewise); the next entry is non-solid or
            // starts a fresh chain. A stored entry inside a solid
            // chain (original-created) keeps its bytes in the
            // dictionary instead.
            self.state.reset();
        }
        Ok(written)
    }

    fn extract_store(&mut self, entry: &Entry, out: &mut dyn Write) -> io::Result<u64> {
        if !entry.unknown_unpacked_size && entry.unpacked_size != entry.packed_size {
            return Err(corrupt("stored entry size mismatch"));
        }
        self.file.seek(SeekFrom::Start(entry.data_offset))?;
        let mut remaining = entry.packed_size;
        let mut crc = Crc32::new();
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = self.file.read(&mut buf[..want])?;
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
        if let Some(expected) = entry.data_crc32 {
            if crc.finish() != expected {
                return Err(bad(format!(
                    "CRC failed for {} (checksum mismatch)",
                    entry.name_lossy()
                )));
            }
        }
        Ok(entry.packed_size)
    }

    /// Verify an entry without writing it out.
    pub fn test_entry(&mut self, entry: &Entry) -> io::Result<()> {
        let mut sink = io::sink();
        self.extract_to(entry, &mut sink)?;
        Ok(())
    }
}

// ---- RAR5 LZ decompression (methods 1-5) ----
//
// Grammar inverted from our encoder (`rar5_compress::encode_block`):
// byte-aligned blocks, flags byte (bits 0-2: valid bits in last
// payload byte minus 1, bits 3-4: payload-size byte count minus 1,
// bit 6: last block, bit 7: Huffman tables present), checksum byte
// (0x5A ^ flags ^ size bytes), payload size little-endian, then the
// MSB-first bit payload. Tables: 20 level code lengths as nibbles
// (15 = zero-run escape, oracle-confirm), RLE-coded lengths for
// Main 306 / Distance 64 / Align 16 / Length 44.

const MAIN_SYMBOLS: usize = 306;
const DIST_SYMBOLS: usize = 64;
const ALIGN_SYMBOLS: usize = 16;
const LENGTH_SYMBOLS: usize = 44;
const LEVEL_SYMBOLS: usize = 20;
const TABLE_SIZE: usize = MAIN_SYMBOLS + DIST_SYMBOLS + ALIGN_SYMBOLS + LENGTH_SYMBOLS;
/// Filter blocks longer than this are cancelled by decoders
/// (encoder never plans above 256 KiB segments).
const MAX_FILTER_BLOCK: u64 = 0x40_0000;
/// Payload cap per compressed block. Our encoder emits at most
/// ~4 MiB blocks; the original's are smaller. 128 MiB leaves
/// generous headroom while bounding a forged block header.
const MAX_BLOCK_PAYLOAD: u64 = 128 * 1024 * 1024;
const LOOKUP_BITS: u32 = 9;

#[derive(Clone)]
struct Huffman {
    /// Primary lookup: (symbol, code length); length 0 = slow path.
    lookup: Vec<(i32, u8)>,
    counts: [u32; 16],
    /// Symbols sorted by (code length, symbol).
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
        // Kraft check: oversubscribed tables are corrupt. An
        // incomplete table (single symbol, unused align table)
        // is tolerated; undefined codes error at decode time.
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
        // Canonical codes in (length, symbol) order.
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

    fn decode(&self, br: &mut BitReader) -> io::Result<u16> {
        if self.max_len == 0 {
            return Err(corrupt("symbol from empty Huffman table"));
        }
        let peek = br.peek(LOOKUP_BITS);
        let (sym, len) = self.lookup[peek as usize];
        if len > 0 {
            br.skip(len as u32)?;
            return Ok(sym as u16);
        }
        // Slow path: canonical walk, one bit at a time.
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

struct BitReader<'a> {
    data: &'a [u8],
    bitpos: usize,
    total_bits: usize,
}

impl BitReader<'_> {
    fn peek(&self, bits: u32) -> u32 {
        let mut value = 0u32;
        for i in 0..bits as usize {
            let pos = self.bitpos + i;
            let bit = if pos < self.total_bits {
                (self.data[pos / 8] >> (7 - (pos % 8))) & 1
            } else {
                0
            };
            value = (value << 1) | bit as u32;
        }
        value
    }
    fn read(&mut self, bits: u32) -> io::Result<u32> {
        if bits == 0 {
            return Ok(0);
        }
        if self.bitpos + bits as usize > self.total_bits {
            return Err(corrupt("compressed block overruns its payload"));
        }
        let value = self.peek(bits);
        self.bitpos += bits as usize;
        Ok(value)
    }
    fn skip(&mut self, bits: u32) -> io::Result<()> {
        if self.bitpos + bits as usize > self.total_bits {
            return Err(corrupt("compressed block overruns its payload"));
        }
        self.bitpos += bits as usize;
        Ok(())
    }
}

#[derive(Clone)]
struct Tables {
    main: Huffman,
    dist: Huffman,
    align: Huffman,
    length: Huffman,
}

#[derive(Default)]
struct DecodeState {
    /// Transformed bytes retained for match distances. Grows
    /// only with decoded output; trimmed to `window_cap`.
    window: Vec<u8>,
    window_cap: usize,
    old_dist: [usize; 4],
    last_len: usize,
    tables: Option<Tables>,
}

impl DecodeState {
    fn reset(&mut self) {
        self.window.clear();
        self.old_dist = [0; 4];
        self.last_len = 0;
        self.tables = None;
    }
    fn push_window(&mut self, bytes: &[u8]) {
        self.window.extend_from_slice(bytes);
        let cap = self.window_cap.max(128 * 1024);
        if self.window.len() > cap + 4 * 1024 * 1024 {
            let excess = self.window.len() - cap;
            self.window.drain(..excess);
        }
    }
    fn trim_window(&mut self) {
        let cap = self.window_cap.max(128 * 1024);
        if self.window.len() > cap {
            let excess = self.window.len() - cap;
            self.window.drain(..excess);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FilterKind {
    Delta(u8),
    E8,
    E8E9,
    Arm,
}

struct PendingFilter {
    start: u64,
    end: u64,
    kind: FilterKind,
    buf: Vec<u8>,
}

/// Routes transformed bytes to the writer, buffering filter
/// segments until complete, then applying the inverse transform.
/// CRC and the output quota are enforced here so no path can
/// emit more than the declared unpacked size.
struct OutputSink<'w> {
    out: &'w mut dyn Write,
    crc: Crc32,
    written: u64,
    /// Transformed bytes produced for this entry so far.
    pos: u64,
    quota: u64,
    filters: std::collections::VecDeque<PendingFilter>,
    last_filter_end: u64,
}

impl OutputSink<'_> {
    fn write_final(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.crc.update(bytes);
        self.out.write_all(bytes)?;
        self.written += bytes.len() as u64;
        Ok(())
    }

    fn push(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        if self.pos + bytes.len() as u64 > self.quota {
            return Err(corrupt("decoded data exceeds unpacked size"));
        }
        while !bytes.is_empty() {
            // Inside a filter segment: buffer until complete.
            if let Some(f) = self.filters.front_mut() {
                if self.pos >= f.start && self.pos < f.end {
                    let take = ((f.end - self.pos) as usize).min(bytes.len());
                    f.buf.extend_from_slice(&bytes[..take]);
                    self.pos += take as u64;
                    bytes = &bytes[take..];
                    if self.pos == f.end {
                        let done = self.filters.pop_front().unwrap();
                        let decoded = filter_decode(&done.buf, done.start, done.kind);
                        self.write_final(&decoded)?;
                    }
                    continue;
                }
            }
            // Plain run: stop at the next filter start.
            let mut take = bytes.len();
            if let Some(f) = self.filters.front() {
                if f.start > self.pos {
                    take = take.min((f.start - self.pos) as usize);
                }
            }
            self.write_final(&bytes[..take])?;
            self.pos += take as u64;
            bytes = &bytes[take..];
        }
        Ok(())
    }

    fn add_filter(&mut self, start: u64, len: u64, kind: FilterKind) -> io::Result<()> {
        let seg_start = self
            .pos
            .checked_add(start)
            .ok_or_else(|| corrupt("filter start overflow"))?;
        let seg_end = seg_start
            .checked_add(len)
            .ok_or_else(|| corrupt("filter length overflow"))?;
        if len == 0 || len > MAX_FILTER_BLOCK {
            return Err(corrupt("filter block length out of range"));
        }
        if seg_start < self.last_filter_end || seg_start < self.pos {
            return Err(corrupt("overlapping filter blocks"));
        }
        if seg_end > self.quota {
            return Err(corrupt("filter block exceeds unpacked size"));
        }
        if self.filters.len() >= 1024 {
            return Err(corrupt("too many pending filter blocks"));
        }
        self.last_filter_end = seg_end;
        self.filters.push_back(PendingFilter {
            start: seg_start,
            end: seg_end,
            kind,
            buf: Vec::new(),
        });
        Ok(())
    }

    fn finish(self) -> io::Result<(u64, u32)> {
        if !self.filters.is_empty() {
            return Err(corrupt("filter block truncated by end of entry"));
        }
        Ok((self.written, self.crc.finish()))
    }
}

fn filter_decode(data: &[u8], offset: u64, kind: FilterKind) -> Vec<u8> {
    match kind {
        FilterKind::Delta(channels) => delta_decode(data, channels as usize),
        FilterKind::E8 => e8_decode(data, offset, false),
        FilterKind::E8E9 => e8_decode(data, offset, true),
        FilterKind::Arm => arm_decode(data, offset),
    }
}

/// Inverse of the encoder delta transform: channel planes of
/// (previous - current) differences, interleaved back.
fn delta_decode(data: &[u8], channels: usize) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut plane_start = vec![0usize; channels];
    let mut acc = 0usize;
    for (c, start) in plane_start.iter_mut().enumerate() {
        *start = acc;
        if c < data.len() {
            acc += (data.len() - c).div_ceil(channels);
        }
    }
    let mut prev = vec![0u8; channels];
    for pos in 0..data.len() {
        let c = pos % channels;
        let byte = data[plane_start[c] + pos / channels];
        let value = prev[c].wrapping_sub(byte);
        out[pos] = value;
        prev[c] = value;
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

fn arm_decode(data: &[u8], offset: u64) -> Vec<u8> {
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

/// Length slot inverse: (extra bits, base encoder length).
fn length_slot_decode(slot: usize) -> (u32, usize) {
    if slot < 8 {
        (0, slot + 2)
    } else {
        let num_bits = ((slot >> 2) - 1) as u32;
        (num_bits, (((4 | (slot & 3)) << num_bits) + 2) as usize)
    }
}

/// Distance slot inverse: (extra bits, base distance).
fn distance_slot_decode(slot: usize) -> (u32, usize) {
    if slot < 4 {
        (0, slot + 1)
    } else {
        let num_bits = ((slot >> 1) - 1) as u32;
        (num_bits, (((2 | (slot & 1)) << num_bits) + 1) as usize)
    }
}

fn length_bonus(dist: usize) -> usize {
    (dist > 0x100) as usize + (dist > 0x2000) as usize + (dist > 0x40000) as usize
}

fn parse_tables(br: &mut BitReader) -> io::Result<Tables> {
    // 20 level code lengths, 4 bits each. 15 is a zero-run
    // escape: the next nibble counts additional zero lengths.
    // Our encoder caps level lengths at 14 and never emits it;
    // original-created fixtures must confirm this reading.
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
    let mut lengths = vec![0u8; TABLE_SIZE];
    let mut filled = 0usize;
    while filled < TABLE_SIZE {
        let symbol = level.decode(br)? as usize;
        match symbol {
            0..=15 => {
                lengths[filled] = symbol as u8;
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
    let (main, rest) = lengths.split_at(MAIN_SYMBOLS);
    let (dist, rest) = rest.split_at(DIST_SYMBOLS);
    let (align, length) = rest.split_at(ALIGN_SYMBOLS);
    let tables = Tables {
        main: Huffman::build(main)?,
        dist: Huffman::build(dist)?,
        align: Huffman::build(align)?,
        length: Huffman::build(length)?,
    };
    if tables.main.max_len == 0 {
        return Err(corrupt("empty main Huffman table"));
    }
    Ok(tables)
}

impl Archive {
    fn extract_lz(&mut self, entry: &Entry, out: &mut dyn Write) -> io::Result<u64> {
        let quota = if entry.unknown_unpacked_size {
            // No declared size: bound output by a generous
            // multiple of the packed data so a forged stream
            // cannot expand without limit.
            entry
                .packed_size
                .saturating_mul(1024)
                .saturating_add(16 * 1024 * 1024)
        } else {
            entry.unpacked_size
        };
        let mut sink = OutputSink {
            out,
            crc: Crc32::new(),
            written: 0,
            pos: 0,
            quota,
            filters: std::collections::VecDeque::new(),
            last_filter_end: 0,
        };
        let mut packed_left = entry.packed_size;
        let mut offset = entry.data_offset;
        let mut saw_last = false;
        while packed_left > 0 {
            if saw_last {
                return Err(corrupt("data after last compressed block"));
            }
            if packed_left < 3 {
                return Err(corrupt("truncated compressed block header"));
            }
            let mut head = [0u8; 6];
            let head_want = (packed_left.min(6)) as usize;
            self.read_exact_at(offset, &mut head[..head_want])?;
            let flags = head[0];
            let size_bytes = ((flags >> 3) & 0x3) as usize + 1;
            if packed_left < 2 + size_bytes as u64 {
                return Err(corrupt("truncated compressed block header"));
            }
            let mut payload_size: u64 = 0;
            for i in 0..size_bytes {
                payload_size |= (head[2 + i] as u64) << (8 * i);
            }
            let mut checksum = 0x5Au8 ^ flags;
            for &b in &head[2..2 + size_bytes] {
                checksum ^= b;
            }
            if checksum != head[1] {
                return Err(corrupt("compressed block header checksum mismatch"));
            }
            if payload_size == 0 || payload_size > MAX_BLOCK_PAYLOAD {
                return Err(corrupt("compressed block payload size out of range"));
            }
            let block_total = 2 + size_bytes as u64 + payload_size;
            if block_total > packed_left {
                return Err(corrupt("compressed block overruns entry data"));
            }
            // Read the payload in chunks so allocation follows
            // bytes actually present in the file.
            let mut payload = Vec::with_capacity((payload_size.min(8 * 1024 * 1024)) as usize);
            let mut read_left = payload_size;
            self.file.seek(SeekFrom::Start(offset + 2 + size_bytes as u64))?;
            let mut chunk = [0u8; 64 * 1024];
            while read_left > 0 {
                let want = read_left.min(chunk.len() as u64) as usize;
                let n = self.file.read(&mut chunk[..want])?;
                if n == 0 {
                    return Err(corrupt("truncated compressed block payload"));
                }
                payload.extend_from_slice(&chunk[..n]);
                read_left -= n as u64;
            }
            let tables_present = flags & 0x80 != 0;
            saw_last = flags & 0x40 != 0;
            let padding = 7 - (flags & 0x7) as usize;
            if padding >= payload.len() * 8 {
                return Err(corrupt("compressed block bit count out of range"));
            }
            let total_bits = payload.len() * 8 - padding;
            self.decode_block(&payload, total_bits, tables_present, &mut sink)?;
            offset += block_total;
            packed_left -= block_total;
        }
        if !entry.unknown_unpacked_size && sink.pos != entry.unpacked_size {
            return Err(corrupt("decoded size does not match unpacked size"));
        }
        if entry.packed_size > 0 && !saw_last && sink.pos < quota {
            return Err(corrupt("compressed stream ended without last block"));
        }
        let (written, crc) = sink.finish()?;
        if let Some(expected) = entry.data_crc32 {
            if crc != expected {
                return Err(bad(format!(
                    "CRC failed for {} (checksum mismatch)",
                    entry.name_lossy()
                )));
            }
        }
        self.state.trim_window();
        Ok(written)
    }

    fn decode_block(
        &mut self,
        payload: &[u8],
        total_bits: usize,
        tables_present: bool,
        sink: &mut OutputSink,
    ) -> io::Result<()> {
        let mut br = BitReader { data: payload, bitpos: 0, total_bits };
        if tables_present {
            self.state.tables = Some(parse_tables(&mut br)?);
        }
        let tables = self
            .state
            .tables
            .take()
            .ok_or_else(|| corrupt("compressed block reuses tables before any were sent"))?;
        let result = self.decode_symbols(&tables, &mut br, sink);
        self.state.tables = Some(tables);
        result
    }

    fn decode_symbols(
        &mut self,
        tables: &Tables,
        br: &mut BitReader,
        sink: &mut OutputSink,
    ) -> io::Result<()> {
        let mut literals: Vec<u8> = Vec::with_capacity(4096);
        while br.bitpos < br.total_bits && sink.pos + literals.len() as u64 <= sink.quota {
            // Stop exactly at the declared output size; padding
            // bits after the final symbol are not symbols.
            if sink.pos + literals.len() as u64 == sink.quota && sink.quota > 0 {
                break;
            }
            let symbol = tables.main.decode(br)? as usize;
            match symbol {
                0..=255 => {
                    literals.push(symbol as u8);
                    if literals.len() >= 64 * 1024 {
                        self.flush_literals(&mut literals, sink)?;
                    }
                }
                256 => {
                    self.flush_literals(&mut literals, sink)?;
                    let start = read_filter_field(br)?;
                    let len = read_filter_field(br)?;
                    let kind = match br.read(3)? {
                        0 => {
                            let channels = br.read(5)? as u8 + 1;
                            if channels > 32 {
                                return Err(corrupt("delta filter channels out of range"));
                            }
                            FilterKind::Delta(channels)
                        }
                        1 => FilterKind::E8,
                        2 => FilterKind::E8E9,
                        3 => FilterKind::Arm,
                        _ => return Err(corrupt("unknown filter type")),
                    };
                    sink.add_filter(start, len, kind)?;
                }
                257 => {
                    self.flush_literals(&mut literals, sink)?;
                    let dist = self.state.old_dist[0];
                    let len = self.state.last_len;
                    if dist == 0 || len == 0 {
                        return Err(corrupt("repeat-last with no previous match"));
                    }
                    self.copy_match(dist, len, sink)?;
                }
                258..=261 => {
                    self.flush_literals(&mut literals, sink)?;
                    let index = symbol - 258;
                    let dist = self.state.old_dist[index];
                    if dist == 0 {
                        return Err(corrupt("repeat-distance with no such distance"));
                    }
                    let slot = tables.length.decode(br)? as usize;
                    if slot >= LENGTH_SYMBOLS {
                        return Err(corrupt("length slot out of range"));
                    }
                    let (extra_bits, base) = length_slot_decode(slot);
                    let len = base + br.read(extra_bits)? as usize;
                    self.copy_match(dist, len, sink)?;
                    self.state.old_dist.copy_within(0..index, 1);
                    self.state.old_dist[0] = dist;
                    self.state.last_len = len;
                }
                262..=305 => {
                    self.flush_literals(&mut literals, sink)?;
                    let slot = symbol - 262;
                    let (extra_bits, base) = length_slot_decode(slot);
                    let encoder_len = base + br.read(extra_bits)? as usize;
                    let dslot = tables.dist.decode(br)? as usize;
                    if dslot >= DIST_SYMBOLS {
                        return Err(corrupt("distance slot out of range"));
                    }
                    let (dextra_bits, dbase) = distance_slot_decode(dslot);
                    let dextra = if dextra_bits < 4 {
                        br.read(dextra_bits)? as usize
                    } else {
                        let high = br.read(dextra_bits - 4)? as usize;
                        let low = tables.align.decode(br)? as usize;
                        if low >= ALIGN_SYMBOLS {
                            return Err(corrupt("align symbol out of range"));
                        }
                        (high << 4) | low
                    };
                    let dist = dbase + dextra;
                    let len = encoder_len + length_bonus(dist);
                    self.copy_match(dist, len, sink)?;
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
        self.flush_literals(&mut literals, sink)
    }

    fn flush_literals(
        &mut self,
        literals: &mut Vec<u8>,
        sink: &mut OutputSink,
    ) -> io::Result<()> {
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
        sink: &mut OutputSink,
    ) -> io::Result<()> {
        if dist == 0 || dist > self.state.window_cap.max(128 * 1024) {
            return Err(corrupt("match distance exceeds dictionary"));
        }
        if dist > self.state.window.len() {
            return Err(corrupt("match distance beyond decoded data"));
        }
        if sink.pos + len as u64 > sink.quota {
            return Err(corrupt("match exceeds unpacked size"));
        }
        // Byte-wise semantics for overlapping matches; copy in
        // runs where the source does not overlap the destination.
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

/// Filter record field: 2 bits give byte count minus 1, then
/// that many little-endian bytes, 8 raw bits each.
fn read_filter_field(br: &mut BitReader) -> io::Result<u64> {
    let bytes = br.read(2)? as usize + 1;
    let mut value: u64 = 0;
    for i in 0..bytes {
        value |= (br.read(8)? as u64) << (8 * i);
    }
    Ok(value)
}

struct Block {
    htype: u64,
    hflags: u64,
    body: Vec<u8>,
    extra: Vec<u8>,
    data_offset: u64,
    data_size: u64,
    data_end: u64,
}

fn parse_file_header(block: &Block) -> io::Result<Entry> {
    let body = &block.body;
    let mut p = 0usize;
    let mut vint = |p: &mut usize| {
        read_vint(body, p).ok_or_else(|| corrupt("file header field"))
    };
    let file_flags = vint(&mut p)?;
    let unpacked_size = vint(&mut p)?;
    let attributes = vint(&mut p)?;
    let mtime = if file_flags & 0x0002 != 0 {
        let bytes: [u8; 4] = body
            .get(p..p + 4)
            .ok_or_else(|| corrupt("file header mtime"))?
            .try_into()
            .unwrap();
        p += 4;
        Some(u32::from_le_bytes(bytes))
    } else {
        None
    };
    let data_crc32 = if file_flags & 0x0004 != 0 {
        let bytes: [u8; 4] = body
            .get(p..p + 4)
            .ok_or_else(|| corrupt("file header CRC"))?
            .try_into()
            .unwrap();
        p += 4;
        Some(u32::from_le_bytes(bytes))
    } else {
        None
    };
    let comp_info = vint(&mut p)?;
    let host_os = vint(&mut p)?;
    let name_len = vint(&mut p)?;
    if name_len > MAX_NAME_SIZE {
        return Err(corrupt("entry name too long"));
    }
    let name_bytes = body
        .get(p..p + name_len as usize)
        .ok_or_else(|| corrupt("entry name overruns header"))?
        .to_vec();

    // Compression info: version bits 0-5 (must be 0), solid bit
    // 0x40, method bits 7-9, dictionary code bits 10+.
    if comp_info & 0x3f != 0 {
        return Err(corrupt(&format!(
            "unknown compression version {}",
            comp_info & 0x3f
        )));
    }
    let method = (comp_info >> 7) & 0x7;
    if method > 5 {
        return Err(corrupt(&format!("unknown compression method {method}")));
    }
    let dict_code = comp_info >> 10;
    if dict_code > 13 {
        return Err(corrupt("dictionary size code too large"));
    }

    // Extra records: size vint (covers type + body), type vint.
    let mut blake2sp = None;
    let mut is_encrypted = false;
    let extra = &block.extra;
    let mut ep = 0usize;
    while ep < extra.len() {
        let rec_size = read_vint(extra, &mut ep)
            .ok_or_else(|| corrupt("extra record size"))?;
        let rec_start = ep;
        let rec_end = rec_start
            .checked_add(rec_size as usize)
            .filter(|&e| e <= extra.len())
            .ok_or_else(|| corrupt("extra record overruns header"))?;
        let mut rp = rec_start;
        let rec_type = read_vint(extra, &mut rp)
            .ok_or_else(|| corrupt("extra record type"))?;
        match rec_type {
            // Encryption record (file extra namespace type 1):
            // presence means the data area is encrypted. Exact
            // field layout is batch 3; oracle-confirm type
            // numbering against original-created archives.
            1 => is_encrypted = true,
            // Hash record: type vint (0 = BLAKE2sp) + digest.
            2 => {
                let hash_type = read_vint(extra, &mut rp)
                    .ok_or_else(|| corrupt("hash record type"))?;
                if hash_type == 0 {
                    let digest: [u8; 32] = extra
                        .get(rp..rp + 32)
                        .filter(|d| rp + 32 <= rec_end)
                        .ok_or_else(|| corrupt("hash record digest"))?
                        .try_into()
                        .unwrap();
                    blake2sp = Some(digest);
                }
            }
            _ => {}
        }
        ep = rec_end;
    }

    Ok(Entry {
        name_bytes,
        is_dir: file_flags & 0x0001 != 0,
        is_service: block.htype == 3,
        unpacked_size,
        packed_size: block.data_size,
        unknown_unpacked_size: file_flags & 0x0008 != 0,
        attributes,
        mtime,
        data_crc32,
        blake2sp,
        method,
        solid: comp_info & 0x40 != 0,
        dictionary_size: 128 * 1024u64 << dict_code,
        host_os,
        is_encrypted,
        split_before: block.hflags & 0x0008 != 0,
        split_after: block.hflags & 0x0010 != 0,
        data_offset: block.data_offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustrar-rar5-decode-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn entry(disk: PathBuf, name: &str, is_dir: bool) -> crate::CollectEntry {
        crate::CollectEntry {
            disk,
            name: name.to_string(),
            is_dir,
            mode: if is_dir { 0o755 } else { 0o644 },
            mtime: 1_700_000_000,
            ctime: 0,
            atime: 0,
            link_target: None,
            uid: 0,
            gid: 0,
            hard_link: None,
        }
    }

    /// Deterministic incompressible bytes: our encoder's store
    /// fallback keeps these as method 0 without env switches.
    fn random_bytes(n: usize) -> Vec<u8> {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        (0..n)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect()
    }

    #[test]
    fn store_roundtrip_unicode_empty_and_dir() {
        let dir = temp_dir("roundtrip");
        let payload = random_bytes(5000);
        let src = dir.join("src.bin");
        fs::write(&src, &payload).unwrap();
        let empty = dir.join("empty.bin");
        fs::write(&empty, b"").unwrap();
        let sub = dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let archive = dir.join("test.rar");
        crate::create_rar5(
            &archive,
            &[
                entry(sub, "پوشه", true),
                entry(src, "پوشه/سلام دنیا.bin", false),
                entry(empty, "empty.bin", false),
            ],
        )
        .unwrap();

        let mut ar = Archive::open(&archive).unwrap();
        let mut names = Vec::new();
        while let Some(e) = ar.next_entry().unwrap() {
            names.push(e.name_lossy());
            if e.is_dir {
                assert_eq!(e.unpacked_size, 0);
                continue;
            }
            assert_eq!(e.method, 0, "incompressible data must be stored");
            let mut out = Vec::new();
            let n = ar.extract_to(&e, &mut out).unwrap();
            assert_eq!(n, e.unpacked_size);
            if e.name_lossy().ends_with("empty.bin") {
                assert!(out.is_empty());
            } else {
                assert_eq!(out, payload);
                if let Some(m) = e.mtime {
                    assert_eq!(m, 1_700_000_000);
                }
            }
        }
        assert_eq!(names.len(), 3);
        assert!(names.iter().any(|n| n.contains("سلام دنیا")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn comment_service_block_captured() {
        // Hand-built with our own block writer layout: main, CMT
        // service, one stored file, end.
        let dir = temp_dir("comment");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(SIGNATURE);
        let mut main_body = Vec::new();
        crate::write_vint(&mut main_body, 0);
        bytes.extend_from_slice(&crate::rar5_block(1, 0, None, None, &main_body));
        bytes.extend_from_slice(&crate::rar5_service_header(
            "CMT",
            "سلام comment".as_bytes(),
        ));
        bytes.extend_from_slice("سلام comment".as_bytes());
        let data = b"hello store";
        let mut body = Vec::new();
        crate::write_vint(&mut body, 0x0004); // CRC present
        crate::write_vint(&mut body, data.len() as u64);
        crate::write_vint(&mut body, 0o100644);
        body.extend_from_slice(&crc32(data).to_le_bytes());
        crate::write_vint(&mut body, 0); // store
        crate::write_vint(&mut body, 1); // Unix
        crate::write_vint(&mut body, 5);
        body.extend_from_slice(b"a.txt");
        bytes.extend_from_slice(&crate::rar5_block(
            2,
            0x0002,
            None,
            Some(data.len() as u64),
            &body,
        ));
        bytes.extend_from_slice(data);
        bytes.extend_from_slice(&crate::rar_end_volume_header(false));
        let archive = dir.join("cmt.rar");
        fs::write(&archive, &bytes).unwrap();

        let mut ar = Archive::open(&archive).unwrap();
        let e = ar.next_entry().unwrap().expect("one file entry");
        assert_eq!(ar.comment.as_deref(), Some("سلام comment"));
        let mut out = Vec::new();
        ar.extract_to(&e, &mut out).unwrap();
        assert_eq!(out, data);
        assert!(ar.next_entry().unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_and_unsupported_errors() {
        let dir = temp_dir("corrupt");
        // Bad signature.
        let bad_sig = dir.join("bad.rar");
        fs::write(&bad_sig, b"not an archive at all").unwrap();
        assert!(Archive::open(&bad_sig).is_err());
        // Truncated stored data: header promises more than file has.
        let src = dir.join("src.bin");
        fs::write(&src, random_bytes(2000)).unwrap();
        let archive = dir.join("trunc.rar");
        crate::create_rar5(&archive, &[entry(src, "x.bin", false)]).unwrap();
        let mut bytes = fs::read(&archive).unwrap();
        bytes.truncate(bytes.len() - 100);
        fs::write(&archive, &bytes).unwrap();
        let mut ar = Archive::open(&archive).unwrap();
        assert!(ar.next_entry().is_err());
        // CRC mismatch is a checksum-class error, never success.
        let src2 = dir.join("src2.bin");
        fs::write(&src2, random_bytes(2000)).unwrap();
        let archive2 = dir.join("crc.rar");
        crate::create_rar5(&archive2, &[entry(src2, "y.bin", false)]).unwrap();
        let mut bytes = fs::read(&archive2).unwrap();
        let last_data = bytes.len() - 30;
        bytes[last_data] ^= 0xff;
        fs::write(&archive2, &bytes).unwrap();
        let mut ar = Archive::open(&archive2).unwrap();
        let e = ar.next_entry().unwrap().unwrap();
        let mut out = Vec::new();
        let err = ar.extract_to(&e, &mut out).unwrap_err();
        assert!(err.to_string().contains("CRC"), "{err}");
        assert_eq!(crate::exit_code_for(&err), 3);
        let _ = fs::remove_dir_all(&dir);
    }
}
