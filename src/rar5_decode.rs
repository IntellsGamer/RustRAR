//! Native RAR5 decoder, batches 1-4 + 7: container parsing,
//! listing metadata, store-method extraction, LZ
//! decompression for compressed methods 1-5 (Huffman tables,
//! literals, matches, repeat distances, delta/E8/E8E9/ARM
//! filters, solid state), AES-256 encryption (file data,
//! header encryption, PBKDF2 key derivation, password check,
//! tweaked checksums), multi-volume sets (split entries
//! chained across volumes, solid/encrypted state persisting,
//! missing-volume errors), BLAKE2sp verification (unpacked
//! and packed-portion, tweaked variant for encrypted
//! entries), redirection records (symlink/junction/hard
//! link/file copy surfaced for the caller), SFX prefixes
//! (caller-supplied payload offset), and mid-entry
//! cancellation via the crate cancel flag.
//!
//! Clean-room basis: our own encoder (`create_rar5`,
//! `rar5_compress`), the published RAR5 format layout, and
//! observed behavior. No UnRAR source was read for this module.
//!
//! Scope limits (explicit errors, never wrong bytes):
//! - Original-created archives may use block splits, table
//!   reuse, level-table zero escapes and filter placements our
//!   encoder never emits; those paths are implemented from the
//!   format layout and confirmed against interop fixtures
//!   (solid/audio/encrypted/volume fixtures).
//!
//! Wiring: the only RAR5 extraction path.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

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

    // ---- LZ decompression ----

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
    fn lz_empty_file_tables_only_block_empty_main() {
        // Interop rar5-enc empty.txt: an encrypted empty file
        // still carries a compressed block, tables only, with
        // every code length zero (empty main table). Hand-build
        // that block: level lengths all zero except symbol 19
        // (zero-run long) at length 1, then zero runs covering
        // all 430 lengths. Extraction must yield zero bytes,
        // not "empty main Huffman table".
        let dir = temp_dir("lz-empty-main");
        let mut bits: Vec<bool> = Vec::new();
        let mut push = |bits: &mut Vec<bool>, value: u32, count: u32| {
            for i in (0..count).rev() {
                bits.push(value >> i & 1 != 0);
            }
        };
        // Nibbles: escape 15 + 15 (17 zero lengths, symbols
        // 0-16), 0, 0 (symbols 17, 18), 1 (symbol 19).
        for nibble in [15u32, 15, 0, 0, 1] {
            push(&mut bits, nibble, 4);
        }
        // Symbol 19 has the only level code (0, length 1);
        // each token is that bit plus a 7-bit run extra.
        for rep in [138u32, 138, 138, 16] {
            push(&mut bits, 0, 1);
            push(&mut bits, rep - 11, 7);
        }
        assert_eq!(bits.len(), 52);
        let mut payload = vec![0u8; bits.len().div_ceil(8)];
        for (i, bit) in bits.iter().enumerate() {
            if *bit {
                payload[i / 8] |= 1 << (7 - i % 8);
            }
        }
        // Block header: last + tables, 4 valid bits in the
        // final payload byte, 1 size byte.
        let flags = 0xC0u8 | 3;
        let mut packed = vec![flags, 0x5A ^ flags ^ payload.len() as u8];
        packed.push(payload.len() as u8);
        packed.extend_from_slice(&payload);
        let archive = build_archive(&dir, &[("empty.txt", b"", &packed, 3, false, 0)]);
        let got = extract_all(&archive);
        assert_eq!(got.len(), 1);
        assert!(got[0].1.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn forged_1gib_dictionary_allocates_nothing_upfront() {
        // Hostile header: dict_code 13 declares a 1 GiB
        // dictionary (128 KiB << 13, the format maximum the
        // parser accepts) over a tiny payload. The retained
        // window must grow only with decoded bytes, never
        // with the declared dictionary.
        let dir = temp_dir("lz-forged-dict");
        let data = compressible(10_000);
        let packed = compress(&data, 3, 128 * 1024);
        let archive = build_archive(&dir, &[("a.txt", &data, &packed, 3, false, 13)]);
        let mut ar = Archive::open(&archive).unwrap();
        let e = ar.next_entry().unwrap().unwrap();
        assert_eq!(e.dictionary_size, 1 << 30);
        let mut buf = Vec::new();
        ar.extract_to(&e, &mut buf).unwrap();
        assert_eq!(buf, data);
        assert!(
            ar.state.window.capacity() < 16 * 1024 * 1024,
            "window capacity {} must not follow declared dictionary",
            ar.state.window.capacity()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn window_buf_growth_and_large_page_fallback() {
        // Heap path, then the large-pages setting on: on
        // Windows this attempts VirtualAlloc(MEM_LARGE_PAGES)
        // past 2 MiB and falls back to the heap without the
        // privilege; bytes must be identical either way.
        for large in [false, true] {
            if large {
                std::env::set_var("RUSTAR_LARGE_MEMORY_PAGES", "1");
            }
            let mut w = WindowBuf::default();
            let chunk: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
            for _ in 0..30 {
                w.extend_from_slice(&chunk);
            }
            assert_eq!(w.len(), 3_000_000);
            w.extend_from_within(0..10);
            assert_eq!(&w[3_000_000..], &chunk[..10]);
            w.drain_front(1_000_000);
            assert_eq!(w.len(), 2_000_010);
            assert_eq!(w[0], chunk[0]);
            w.clear();
            assert_eq!(w.len(), 0);
            if large {
                std::env::remove_var("RUSTAR_LARGE_MEMORY_PAGES");
            }
        }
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
    fn lz_best_filter_segments_roundtrip() {
        // Regression (large benchmark): Best extract CRC failed
        // on prog.exe and tone.wav. Adjacent 64 KiB filter
        // segments were merged into one record while each was
        // transformed independently, so the decoder's delta
        // plane layout disagreed with the encoder's.
        let dir = temp_dir("lz-best-filters");
        let mut tone = Vec::with_capacity(600_000);
        for i in 0..300_000u32 {
            let v = ((i * 7) % 40_000) as i32 - 20_000;
            tone.extend_from_slice(&(v as i16).to_le_bytes());
        }
        let mut prog = vec![0u8; 700_000];
        for i in (0..prog.len() - 16).step_by(16) {
            prog[i] = 0xE8;
            let target = ((i * 7) % 65536) as u32;
            prog[i + 1] = target as u8;
            prog[i + 2] = (target >> 8) as u8;
            prog[i + 5] = 0xE9;
            prog[i + 6] = (target >> 4) as u8;
            prog[i + 7..i + 13].copy_from_slice(&[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x40]);
        }
        for (name, data) in [("tone.wav", &tone), ("prog.exe", &prog)] {
            let packed = compress(data, 5, 32 * 1024 * 1024);
            let archive =
                build_archive(&dir, &[(name, data, &packed, 5, false, 8)]);
            assert_eq!(extract_all(&archive)[0].1, *data, "{name}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lz_parallel_chunks_filtered_roundtrip() {
        // Regression: mt4-created
        // prog.exe failed native CRC. Parallel 1 MiB chunks
        // used the plain previous chunk as match history while
        // the decoder window holds filter-transformed bytes.
        // Exe-like period-16 data is delta-16 filter bait and
        // spans several parallel chunks at method 3.
        let dir = temp_dir("lz-par-chunks");
        let mut code = vec![0u8; 3 * 1024 * 1024 + 12345];
        for i in (0..code.len() - 16).step_by(16) {
            code[i] = 0xE8;
            let target = ((i * 7) % 65536) as u32;
            code[i + 1] = target as u8;
            code[i + 2] = (target >> 8) as u8;
            code[i + 5] = 0xE9;
            code[i + 6] = (target >> 4) as u8;
            code[i + 7..i + 13].copy_from_slice(&[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x40]);
        }
        // threads() reads the env per call; forcing 4 makes
        // compress_stream_state take the chunk-parallel path.
        std::env::set_var("RUSTAR_THREADS", "4");
        let packed = compress(&code, 3, 32 * 1024 * 1024);
        std::env::remove_var("RUSTAR_THREADS");
        let archive = build_archive(&dir, &[("prog.exe", &code, &packed, 3, false, 8)]);
        assert_eq!(extract_all(&archive)[0].1, code);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lz_parallel_chunks_history_overlap_best() {
        // Parallel chunks encode against the previous chunks'
        // effective bytes: repeating the first 1 MiB chunk
        // twice must cost little more than encoding it once,
        // and must still roundtrip byte-exact at Best (the
        // price parse plus history overlap path).
        let dir = temp_dir("lz-par-overlap");
        let mut chunk = Vec::with_capacity(1024 * 1024);
        let mut seed = 0x2545F491u32;
        while chunk.len() < 1024 * 1024 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            chunk.extend_from_slice(
                format!("word{} ", (seed >> 16) % 4096).as_bytes(),
            );
        }
        chunk.truncate(1024 * 1024);
        let mut data = chunk.clone();
        data.extend_from_slice(&chunk);
        data.extend_from_slice(&chunk);
        std::env::set_var("RUSTAR_THREADS", "4");
        let packed = compress(&data, 5, 32 * 1024 * 1024);
        let single = compress(&chunk, 5, 32 * 1024 * 1024);
        std::env::remove_var("RUSTAR_THREADS");
        assert!(
            packed.len() < single.len() * 3 / 2,
            "overlap packed {} vs single chunk {}",
            packed.len(),
            single.len()
        );
        let archive = build_archive(&dir, &[("big.txt", &data, &packed, 5, false, 8)]);
        assert_eq!(extract_all(&archive)[0].1, data);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lz_solid_parallel_chunks_seeded_history() {
        // Solid file after the first: history is non-empty, so
        // the parallel path must seed chunk 0 with it (and
        // inherit repeat state) instead of falling back to
        // sequential encoding. Roundtrip byte-exact, and the
        // seeded history must actually be searched: the big
        // file repeats the first file's content.
        let dir = temp_dir("lz-solid-par");
        let first = compressible(300 * 1024);
        let mut big = Vec::new();
        while big.len() < 2 * 1024 * 1024 + 999 {
            big.extend_from_slice(&first);
        }
        big.truncate(2 * 1024 * 1024 + 999);
        let tail = compressible(50 * 1024);
        std::env::set_var("RUSTAR_THREADS", "4");
        let mut state = crate::rar5_compress::EncoderState::new();
        state.solid_chain = true;
        let packed_first = compress_state(&first, 5, 32 * 1024 * 1024, &mut state);
        let packed_big = compress_state(&big, 5, 32 * 1024 * 1024, &mut state);
        // Third file continues from the parallel file's final
        // repeat/table state.
        let packed_tail = compress_state(&tail, 5, 32 * 1024 * 1024, &mut state);
        std::env::remove_var("RUSTAR_THREADS");
        assert!(
            packed_big.len() < big.len() / 4,
            "seeded solid packed {} for {} bytes",
            packed_big.len(),
            big.len()
        );
        let archive = build_archive(
            &dir,
            &[
                ("first.txt", &first, &packed_first, 5, false, 8),
                ("big.txt", &big, &packed_big, 5, true, 8),
                ("tail.txt", &tail, &packed_tail, 5, true, 8),
            ],
        );
        let out = extract_all(&archive);
        assert_eq!(out[0].1, first);
        assert_eq!(out[1].1, big);
        assert_eq!(out[2].1, tail);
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

/// True when the file starts with the RAR5 signature (no SFX
/// prefix).
pub fn is_rar5(path: &Path) -> bool {
    is_rar5_at(path, 0)
}

/// True when a RAR5 signature sits at `offset` (SFX payload).
pub fn is_rar5_at(path: &Path, offset: u64) -> bool {
    let mut sig = [0u8; 8];
    File::open(path)
        .and_then(|mut f| {
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(&mut sig)
        })
        .is_ok_and(|()| &sig == SIGNATURE)
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn corrupt(what: &str) -> io::Error {
    // Typed class: data CRC/checksum = 3, header/structure = 13.
    let lower = what.to_ascii_lowercase();
    if (lower.contains("crc") || lower.contains("checksum")) && !lower.contains("header") {
        crate::bad_checksum(format!("corrupt RAR5 archive: {what} (bad archive)"))
    } else {
        crate::bad_archive(format!("corrupt RAR5 archive: {what} (bad archive)"))
    }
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

// CRC32 (IEEE), const slicing-by-8 tables built at compile
// time; update processes 8 bytes per step.
const fn crc_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        tables[0][i] = c;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut i = 0usize;
        while i < 256 {
            let c = tables[t - 1][i];
            tables[t][i] = tables[0][(c & 0xFF) as usize] ^ (c >> 8);
            i += 1;
        }
        t += 1;
    }
    tables
}
static CRC_TABLES: [[u32; 256]; 8] = crc_tables();

struct Crc32 {
    state: u32,
}

impl Crc32 {
    fn new() -> Self {
        Crc32 { state: 0xFFFF_FFFF }
    }
    fn update(&mut self, data: &[u8]) {
        let mut crc = self.state;
        let mut chunks = data.chunks_exact(8);
        for ch in &mut chunks {
            let v = crc ^ u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
            crc = CRC_TABLES[7][(v & 0xFF) as usize]
                ^ CRC_TABLES[6][((v >> 8) & 0xFF) as usize]
                ^ CRC_TABLES[5][((v >> 16) & 0xFF) as usize]
                ^ CRC_TABLES[4][(v >> 24) as usize]
                ^ CRC_TABLES[3][ch[4] as usize]
                ^ CRC_TABLES[2][ch[5] as usize]
                ^ CRC_TABLES[1][ch[6] as usize]
                ^ CRC_TABLES[0][ch[7] as usize];
        }
        for &b in chunks.remainder() {
            crc = CRC_TABLES[0][((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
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
    /// Unix mtime seconds: header field, or the extra-area
    /// time record when the header field is absent (original
    /// -tsmca archives, interop wild-timestamps-years).
    pub mtime: Option<u32>,
    /// Creation/access unix seconds from the time record.
    pub ctime: i64,
    pub atime: i64,
    pub data_crc32: Option<u32>,
    /// BLAKE2sp digest from the hash extra record, when present.
    /// Verified against the unpacked data on extraction
    /// (tweaked with the hash key for encrypted entries whose
    /// encryption record sets flag 0x0002).
    pub blake2sp: Option<[u8; 32]>,
    /// Redirection extra record (type 5), when present: the
    /// entry is a link or file copy, not stored data.
    pub redirection: Option<Redirection>,
    /// Owner record (type 6) Unix uid/gid, when present (-ow).
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// Compression method 0 (store) .. 5.
    pub method: u64,
    pub solid: bool,
    /// Dictionary window bytes declared by compression info
    /// (128 KiB << code), used as the decoder window cap; the
    /// window grows only with bytes actually decoded.
    pub dictionary_size: u64,
    pub host_os: u64,
    pub is_encrypted: bool,
    /// Encryption extra record, when present.
    pub encryption: Option<Encryption>,
    /// Header flags: data continues from previous volume (0x0008)
    /// / in next volume (0x0010). After `next_entry` resolves a
    /// split entry these describe the first portion only;
    /// `portions` holds the full chain.
    pub split_before: bool,
    pub split_after: bool,
    /// Data portions in volume order. One portion for an
    /// unsplit entry; `packed_size` is the sum of portion
    /// lengths. Non-final portions carry the packed-portion
    /// checksum from their repeated header.
    pub portions: Vec<Portion>,
    data_offset: u64,
}

/// One volume's slice of an entry's packed data.
#[derive(Debug, Clone)]
pub struct Portion {
    pub path: PathBuf,
    pub offset: u64,
    pub len: u64,
    /// Packed-portion CRC32 from a non-final portion header
    /// (the header checksum field holds the packed portion
    /// checksum there instead of the unpacked-data CRC;
    /// tweaked with the hash key when the encryption record
    /// says so). None on the final portion, whose header
    /// carries the unpacked-data checksum.
    pub packed_crc32: Option<u32>,
    /// Packed-portion BLAKE2sp from a non-final portion header
    /// in hash mode. Verified as the portion is consumed.
    pub packed_blake2sp: Option<[u8; 32]>,
    /// Whether this portion's packed checksum is tweaked. The
    /// original clears the tweak bit on non-final portion
    /// headers (packed checksum stored plain) and sets it on
    /// the final header (unpacked checksum tweaked); archives
    /// written with the bit set throughout tweak both.
    pub packed_tweaked: bool,
}

/// Redirection record: kind 1 = Unix symlink, 2 = Windows
/// symlink, 3 = Windows junction, 4 = hard link, 5 = file
/// copy (data duplicates another archive entry). Flags
/// 0x0001 = target is a directory. Target is UTF-8.
/// UNVERIFIED kind numbering against original-created
/// link archives (published layout).
#[derive(Debug, Clone)]
pub struct Redirection {
    pub kind: u64,
    pub flags: u64,
    pub target: String,
}

impl Entry {
    pub fn name_lossy(&self) -> String {
        String::from_utf8_lossy(&self.name_bytes).into_owned()
    }
}

/// File-data encryption parameters from the encryption extra
/// record (type 1): version, flags (0x0001 password check
/// present, 0x0002 checksums tweaked with the hash key), KDF
/// count byte (iterations = 2^kdf), salt, IV, password check.
#[derive(Debug, Clone)]
pub struct Encryption {
    pub flags: u64,
    pub kdf: u8,
    pub salt: [u8; 16],
    pub iv: [u8; 16],
    pub check: Option<[u8; 12]>,
}

/// Derived keys for one (salt, kdf) pair: AES key, hash key for
/// tweaked checksums, password check value.
#[derive(Clone)]
struct Keys {
    key: [u8; 32],
    hash_key: [u8; 32],
    check: [u8; 12],
}

impl Keys {
    /// Constant-time password-check comparison: the stored
    /// value is archive-controlled, so an early-exit compare
    /// would leak how many leading bytes matched.
    fn check_matches(&self, stored: &[u8; 12]) -> bool {
        let mut diff = 0u8;
        for i in 0..12 {
            diff |= self.check[i] ^ stored[i];
        }
        diff == 0
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        // Derived key material must not linger in freed heap.
        for byte in self
            .key
            .iter_mut()
            .chain(self.hash_key.iter_mut())
            .chain(self.check.iter_mut())
        {
            // SAFETY: volatile writes keep the wipe from being
            // optimized away; the buffers stay valid throughout.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::hint::black_box(&self.key);
    }
}

fn wrong_password() -> io::Error {
    crate::bad_password("wrong password: password is incorrect for this archive")
}

fn password_required() -> io::Error {
    crate::bad_password("password required: this archive is encrypted")
}

/// AES-256-CBC decrypt one block in place chain.
fn decrypt_cbc_block(
    cipher: &aes::Aes256,
    prev: &mut [u8; 16],
    block: &mut [u8; 16],
) {
    use aes::cipher::BlockDecrypt;
    let cipher_block = *block;
    let mut ga = aes::cipher::generic_array::GenericArray::clone_from_slice(block);
    cipher.decrypt_block(&mut ga);
    for i in 0..16 {
        block[i] = ga[i] ^ prev[i];
    }
    *prev = cipher_block;
}

fn aes_cipher(key: &[u8; 32]) -> aes::Aes256 {
    use aes::cipher::KeyInit;
    aes::Aes256::new_from_slice(key).expect("32-byte key")
}

/// Streaming AES-256-CBC decryptor over a bounded ciphertext
/// reader. Yields the zero-padded plaintext; the caller knows
/// the true plaintext length (store) or parses self-terminating
/// blocks and validates the padding tail (LZ).
struct CbcDecryptReader<R: Read> {
    inner: R,
    cipher: aes::Aes256,
    prev: [u8; 16],
    plain: [u8; 16],
    plain_pos: usize,
    plain_len: usize,
    cipher_left: u64,
}

impl<R: Read> CbcDecryptReader<R> {
    fn new(inner: R, key: &[u8; 32], iv: &[u8; 16], cipher_len: u64) -> Self {
        CbcDecryptReader {
            inner,
            cipher: aes_cipher(key),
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

/// Parse `name.part<digits>.rar` (case-insensitive markers;
/// `.part1.exe` for SFX volume sets): returns (prefix incl.
/// ".part", number, digit width, suffix).
fn parse_part_name(name: &str) -> Option<(String, u32, usize, String)> {
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".rar") && !lower.ends_with(".exe") {
        return None;
    }
    let idx = lower.rfind(".part")?;
    let rest = &name[idx + 5..name.len() - 4];
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((
        name[..idx + 5].to_string(),
        rest.parse().ok()?,
        rest.len(),
        name[name.len() - 4..].to_string(),
    ))
}

/// Stem for old naming / recovery volumes: `name.rar` -> `name`,
/// `name.part3.rar` -> `name`.
fn volume_stem(name: &str) -> String {
    if let Some((prefix, _, _, _)) = parse_part_name(name) {
        return prefix[..prefix.len() - 5].to_string();
    }
    match name.rfind('.') {
        Some(idx) => name[..idx].to_string(),
        None => name.to_string(),
    }
}

/// Candidate paths for volume `n` (>1) beside the first volume,
/// in preference order, honouring an already-chosen scheme.
/// Writer naming is unpadded `.partN.rar`; padded sets
/// (`part01`..`part09`, `part10`) are tried too. A plain
/// `name.rar` first volume may be old naming (`name.r00`) or a
/// renamed part 1 (`name.part2.rar`); both are candidates
/// until one exists and fixes the scheme.
fn volume_candidates(first: &Path, n: u32, old_naming: Option<bool>) -> Vec<(PathBuf, bool)> {
    let dir = first.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let name = first
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut out: Vec<(PathBuf, bool)> = Vec::new();
    let mut push = |p: PathBuf, old: bool| {
        if !out.iter().any(|(q, _)| *q == p) {
            out.push((p, old));
        }
    };
    if let Some((prefix, _num, width, suffix)) = parse_part_name(&name) {
        if old_naming != Some(true) {
            // SFX sets: part 1 is .exe, later parts are .rar.
            let ext = if n == 1 { suffix.as_str() } else { ".rar" };
            push(dir.join(format!("{prefix}{n:0width$}{ext}")), false);
            push(dir.join(format!("{prefix}{n}{ext}")), false);
            if n > 1 {
                push(dir.join(format!("{prefix}{n:0width$}.exe")), false);
            }
        }
        return out;
    }
    let stem = volume_stem(&name);
    if old_naming != Some(false) {
        // Old naming: volume 2 is .r00, 3 is .r01, width grows.
        push(dir.join(format!("{stem}.r{:02}", n - 2)), true);
    }
    if old_naming != Some(true) {
        push(dir.join(format!("{stem}.part{n}.rar")), false);
    }
    out
}

/// First-volume path to name when a later part was opened.
fn first_volume_path(first: &Path) -> PathBuf {
    let dir = first.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let name = first
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if let Some((prefix, _num, width, suffix)) = parse_part_name(&name) {
        // SFX set opened at a later .rar part: first volume is
        // the .part1.exe beside it when that exists.
        let exe = dir.join(format!("{prefix}{:0width$}.exe", 1));
        if suffix.eq_ignore_ascii_case(".exe") || exe.is_file() {
            return exe;
        }
        return dir.join(format!("{prefix}{:0width$}{suffix}", 1));
    }
    // Old-naming part (.r00 etc.) or plain name: first is .rar.
    dir.join(format!("{}.rar", volume_stem(&name)))
}

/// Recovery volumes (`.rev`) beside the set, if any. Recovery
/// itself lives outside the decoder (`rc` rebuilds missing
/// volumes before extraction); the decoder only surfaces their
/// presence in missing-volume errors.
fn recovery_volumes_present(first: &Path) -> bool {
    let dir = first.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let name = first
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = volume_stem(&name);
    dir.join(format!("{stem}.part1.rev")).is_file()
        || dir.join(format!("{stem}.rev")).is_file()
}

/// Chained reader over an entry's portions in volume order.
/// Verifies each non-final portion's packed CRC32 as its last
/// byte is consumed (tweaked when the encryption record says
/// checksums are tweaked); a mismatch errors at the boundary,
/// so no bytes from a corrupt portion's successor are emitted.
/// The final portion is covered by the unpacked-data checksum
/// in the extraction paths.
struct PortionReader {
    portions: std::vec::IntoIter<Portion>,
    cur: Option<(File, u64, Option<u32>, Option<[u8; 32]>, bool)>,
    crc: Crc32,
    blake: crate::rar5_service::Blake2sp,
    hash_key: Option<[u8; 32]>,
    name: String,
}

impl PortionReader {
    fn new(entry: &Entry, keys: Option<&Keys>) -> PortionReader {
        PortionReader {
            portions: entry.portions.clone().into_iter(),
            cur: None,
            crc: Crc32::new(),
            blake: crate::rar5_service::Blake2sp::new(),
            hash_key: keys.map(|k| k.hash_key),
            name: entry.name_lossy(),
        }
    }

    fn open_next(&mut self) -> io::Result<bool> {
        match self.portions.next() {
            None => Ok(false),
            Some(p) => {
                let mut file = File::open(&p.path).map_err(|e| {
                    bad(format!(
                        "missing volume {}: cannot open volume part for {} ({e}) (bad archive)",
                        p.path.display(),
                        self.name
                    ))
                })?;
                file.seek(SeekFrom::Start(p.offset))?;
                self.crc = Crc32::new();
                self.blake = crate::rar5_service::Blake2sp::new();
                self.cur = Some((
                    file,
                    p.len,
                    p.packed_crc32,
                    p.packed_blake2sp,
                    p.packed_tweaked,
                ));
                Ok(true)
            }
        }
    }
}

impl Read for PortionReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.cur.is_none() && !self.open_next()? {
                return Ok(0);
            }
            let (file, left, expected, expected_blake, tweaked) =
                self.cur.as_mut().unwrap();
            if *left == 0 {
                let expected = *expected;
                let expected_blake = *expected_blake;
                let tweaked = *tweaked;
                self.cur = None;
                if let Some(stored) = expected {
                    let computed = match (&self.hash_key, tweaked) {
                        (Some(key), true) => {
                            crate::tweak_crc32(key, self.crc.finish())
                        }
                        _ => self.crc.finish(),
                    };
                    if computed != stored {
                        return Err(bad(format!(
                            "CRC failed for {} (packed portion checksum mismatch)",
                            self.name
                        )));
                    }
                }
                if let Some(stored) = expected_blake {
                    let digest = std::mem::replace(
                        &mut self.blake,
                        crate::rar5_service::Blake2sp::new(),
                    )
                    .finalize();
                    let computed = match (&self.hash_key, tweaked) {
                        (Some(key), true) => crate::tweak_blake2(key, &digest),
                        _ => digest,
                    };
                    if computed != stored {
                        return Err(bad(format!(
                            "BLAKE2 failed for {} (packed portion checksum mismatch)",
                            self.name
                        )));
                    }
                }
                continue;
            }
            let want = (*left).min(buf.len() as u64) as usize;
            let n = file.read(&mut buf[..want])?;
            if n == 0 {
                return Err(corrupt("truncated volume portion data"));
            }
            self.crc.update(&buf[..n]);
            self.blake.update(&buf[..n]);
            *left -= n as u64;
            return Ok(n);
        }
    }
}

pub struct Archive {
    file: File,
    file_len: u64,
    pos: u64,
    /// Path of the first volume opened; volume discovery for
    /// later parts derives from its name.
    first_path: PathBuf,
    /// Path of the volume currently being read.
    cur_path: PathBuf,
    /// Current volume number, 1-based.
    volume: u32,
    /// Naming scheme once a second volume has been located:
    /// true = old naming (`name.rar`, `name.r00`, ...),
    /// false = `.partN.rar`. None until first advance (or when
    /// the first name already fixes the scheme).
    old_naming: Option<bool>,
    /// Main header seen in the current volume.
    main_seen: bool,
    /// Any volume's main header seen (first-volume checks).
    any_main_seen: bool,
    /// First volume used header encryption; every later volume
    /// must carry its own encryption header too.
    header_encrypted: bool,
    pub archive_flags: u64,
    /// Archive comment from a CMT service block, when seen while
    /// iterating. Iteration must reach the block to populate it.
    pub comment: Option<String>,
    /// Raw comment bytes, byte-exact for restore paths that
    /// must not rewrite a non-UTF8 comment lossily.
    pub comment_bytes: Option<Vec<u8>>,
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
    /// Password supplied by the caller, if any. Held only for
    /// key derivation; never logged.
    password: Option<String>,
    /// Header-encryption key, set after the encryption header
    /// (type 4) password check passes. Every following block
    /// header is IV + AES-CBC ciphertext.
    header_key: Option<[u8; 32]>,
    /// Derived-key cache by (salt, kdf): solid/encrypted chains
    /// share one salt in practice, PBKDF2 is deliberately slow.
    /// Bounded: an archive that gives every entry a fresh salt
    /// must not grow this without limit or make each lookup
    /// scan every salt seen so far. Reuse is recent (one salt
    /// per chain or volume), so the oldest entries go first.
    key_cache: Vec<([u8; 16], u8, Keys)>,
    /// Fresh-derivation iterations charged by this archive
    /// pass, capped in `keys_for` beside the operation-wide
    /// total.
    kdf_work: u64,
    /// Service-block bytes materialized so far (comments).
    /// Each block is capped on its own; the running total is
    /// capped too, so repeated comment blocks cannot turn a
    /// listing into unbounded decompression work.
    service_bytes: u64,
}

impl Drop for Archive {
    fn drop(&mut self) {
        if let Some(password) = &mut self.password {
            crate::wipe_string(password);
        }
        if let Some(key) = &mut self.header_key {
            for byte in key.iter_mut() {
                // SAFETY: see Keys::drop.
                unsafe { std::ptr::write_volatile(byte, 0) };
            }
            std::hint::black_box(key);
        }
        // Cached Keys wipe themselves on drop.
        self.key_cache.clear();
    }
}

impl Archive {
    pub fn open(path: &Path) -> io::Result<Archive> {
        Self::open_with_password(path, None)
    }

    pub fn open_with_password(
        path: &Path,
        password: Option<String>,
    ) -> io::Result<Archive> {
        Self::open_at_offset(path, password, 0)
    }

    /// Open with an SFX payload offset: the signature sits at
    /// `offset` (validated by the caller's header-CRC scan),
    /// blocks follow it. Later volumes are plain (offset 0).
    pub fn open_at_offset(
        path: &Path,
        password: Option<String>,
        offset: u64,
    ) -> io::Result<Archive> {
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();
        let mut sig = [0u8; 8];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut sig)
            .map_err(|_| corrupt("truncated signature"))?;
        if &sig != SIGNATURE {
            return Err(corrupt("not a RAR5 archive"));
        }
        Ok(Archive {
            file,
            file_len,
            pos: offset + 8,
            first_path: path.to_path_buf(),
            cur_path: path.to_path_buf(),
            volume: 1,
            old_naming: None,
            main_seen: false,
            any_main_seen: false,
            header_encrypted: false,
            archive_flags: 0,
            comment: None,
            comment_bytes: None,
            finished: false,
            state: DecodeState::default(),
            pending: None,
            extraction_begun: false,
            password,
            header_key: None,
            key_cache: Vec::new(),
            kdf_work: 0,
            service_bytes: 0,
        })
    }

    /// Derive (or fetch cached) keys for a salt/kdf pair.
    /// Password check is the caller's job: file entries check
    /// before any plaintext is produced, the encryption header
    /// checks before any header is decrypted.
    fn keys_for(&mut self, salt: &[u8; 16], kdf: u8) -> io::Result<Keys> {
        if !crate::rar5_kdf_in_range(kdf) {
            return Err(corrupt("encryption KDF count out of range"));
        }
        if let Some((_, _, keys)) = self
            .key_cache
            .iter()
            .find(|(s, k, _)| s == salt && *k == kdf)
        {
            return Ok(keys.clone());
        }
        let password = self.password.as_deref().ok_or_else(password_required)?;
        // Aggregate budgets, per archive pass and across
        // the whole operation: 2^26 iterations is thousands
        // of derivations at the encoder's count (15) or a
        // few at the forged maximum (24). Past it the
        // archive is demanding hashing work out of
        // proportion to any real archive, so refuse instead
        // of hanging. Reopening the archive per entry or
        // per volume, parallel workers and retries charge
        // the same operation total (inside
        // `rar5_keys_charged`) and cannot restart it. An
        // already-cached derivation costs no work, so it
        // charges neither budget again.
        // The per-archive total commits only once the
        // derivation actually runs: a derivation refused
        // by an aggregate budget did no work, so it must
        // not spend this budget either.
        let archive_work = if crate::rar5_kdf_cached(password, salt, kdf) {
            self.kdf_work
        } else {
            let work = crate::rar5_kdf_work(kdf);
            self.kdf_work
                .checked_add(work)
                .filter(|total| *total <= 1 << 26)
                .ok_or_else(|| {
                    corrupt("encryption key derivation work limit exceeded")
                })?
        };
        let (key, hash_key, check) =
            crate::rar5_keys_charged(password, salt, kdf).ok_or_else(|| {
                corrupt("encryption key derivation work limit exceeded")
            })?;
        self.kdf_work = archive_work;
        let keys = Keys { key, hash_key, check };
        if self.key_cache.len() >= 64 {
            // Evicted keys wipe themselves on drop.
            self.key_cache.remove(0);
        }
        self.key_cache.push((*salt, kdf, keys.clone()));
        Ok(keys)
    }

    pub fn is_solid_archive(&self) -> bool {
        self.archive_flags & 0x0004 != 0
    }

    pub fn is_locked(&self) -> bool {
        self.archive_flags & 0x0010 != 0
    }

    /// Recovery record present (main flag 0x0008). The RR
    /// service block itself is skipped during iteration;
    /// repair lives outside the decoder.
    pub fn has_recovery_record(&self) -> bool {
        self.archive_flags & 0x0008 != 0
    }

    /// Current volume number (1-based) being read.
    pub fn volume_number(&self) -> u32 {
        self.volume
    }

    fn read_exact_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(off))?;
        self.file.read_exact(buf)
    }

    /// Next file entry, skipping main/service/end blocks and
    /// chaining volumes as needed. Split entries are resolved
    /// across volumes before being handed out, so `portions`
    /// always holds the full data chain and iteration resumes
    /// after the final portion. Service CMT data is captured
    /// into `self.comment`; RR/QO/AV service blocks are skipped
    /// (split ones included). Returns Ok(None) at the final
    /// end header or at a clean EOF on a block boundary
    /// (archives written without an end block).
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
            match block.htype {
                1 => {
                    self.handle_main_header(&block)?;
                    self.pos = block.data_end;
                }
                2 | 3 => {
                    if !self.main_seen {
                        return Err(corrupt("file block before main header"));
                    }
                    let mut entry = parse_file_header(&block)?;
                    self.pos = block.data_end;
                    if entry.split_before {
                        // A continuation header only ever appears
                        // inside resolve_split; surfacing here
                        // means a later volume was opened directly
                        // or the set is malformed.
                        return Err(self.need_first_volume());
                    }
                    self.resolve_split(&mut entry)?;
                    if block.htype == 3 {
                        if entry.name_bytes == b"CMT" {
                            let data = self.read_service_data(&entry)?;
                            self.comment =
                                Some(String::from_utf8_lossy(&data).into_owned());
                            self.comment_bytes = Some(data);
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
                    if self.main_seen
                        || self.header_key.is_some()
                        || (self.volume > 1 && !self.header_encrypted)
                    {
                        return Err(corrupt("misplaced encryption header"));
                    }
                    self.handle_encryption_header(&block)?;
                    self.pos = block.data_end;
                }
                5 => {
                    // End header: flags vint, 0x0001 = more
                    // volumes follow, 0x0002 = volume-number
                    // field present. A more-volumes end chains
                    // into the next volume even when no entry
                    // is split across the boundary.
                    let mut p = 0usize;
                    let flags = read_vint(&block.body, &mut p).unwrap_or(0);
                    self.pos = block.data_end;
                    if flags & 0x0001 != 0 {
                        self.advance_volume()?;
                        continue;
                    }
                    self.finished = true;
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

    /// Encryption header (type 4): version vint, flags vint
    /// (0x0001 password check present), KDF count byte, salt,
    /// optional password check. Every following header in this
    /// volume is encrypted; verify the password here so a wrong
    /// one fails before any name or plaintext is exposed.
    fn handle_encryption_header(&mut self, block: &Block) -> io::Result<()> {
        // The encryption header is a fixed record: no extra
        // area and no data area. Either one would be skipped
        // unread, hiding bytes no reader accounts for.
        if !block.extra.is_empty() || block.data_size != 0 {
            return Err(corrupt("encryption header carries extra or data area"));
        }
        let body = &block.body;
        let mut p = 0usize;
        let version = read_vint(body, &mut p)
            .ok_or_else(|| corrupt("encryption header version"))?;
        if version != 0 {
            return Err(corrupt("unknown encryption version"));
        }
        let flags = read_vint(body, &mut p)
            .ok_or_else(|| corrupt("encryption header flags"))?;
        if flags & !0x0001 != 0 {
            return Err(corrupt("unknown encryption header flags"));
        }
        let kdf = *body
            .get(p)
            .ok_or_else(|| corrupt("encryption header KDF count"))?;
        p += 1;
        let salt: [u8; 16] = body
            .get(p..p + 16)
            .ok_or_else(|| corrupt("encryption header salt"))?
            .try_into()
            .unwrap();
        p += 16;
        // The exact record shape is judged before any key
        // derivation: a damaged header must not be able to
        // spend the aggregate KDF budget on its way to a
        // trailing-bytes refusal.
        let check = if flags & 0x0001 != 0 {
            let check: [u8; 12] = body
                .get(p..p + 12)
                .ok_or_else(|| corrupt("encryption header password check"))?
                .try_into()
                .unwrap();
            p += 12;
            Some(check)
        } else {
            None
        };
        if p != body.len() {
            return Err(corrupt("encryption header has trailing bytes"));
        }
        let keys = self.keys_for(&salt, kdf)?;
        if let Some(check) = check {
            if !keys.check_matches(&check) {
                return Err(wrong_password());
            }
        }
        self.header_key = Some(keys.key);
        self.header_encrypted = true;
        Ok(())
    }

    fn need_first_volume(&self) -> io::Error {
        bad(format!(
            "this is not the first volume; open the first volume {} instead (bad archive)",
            first_volume_path(&self.first_path).display()
        ))
    }

    fn missing_volume(&self, n: u32, candidates: &[(PathBuf, bool)]) -> io::Error {
        let names: Vec<String> = candidates
            .iter()
            .map(|(p, _)| p.display().to_string())
            .collect();
        let mut msg = format!(
            "missing volume {}: volume {n} is required to continue",
            names.join(" (also tried ")
        );
        if names.len() > 1 {
            msg.push(')');
        }
        if recovery_volumes_present(&self.first_path) {
            msg.push_str(
                "; recovery volumes (.rev) are present and rc can rebuild the missing volume",
            );
        }
        msg.push_str(" (bad archive)");
        bad(msg)
    }

    /// Main header of one volume: archive flags vint, then the
    /// volume-number field (volume index - 1) when flag 0x0002
    /// is set. Locator extra area is ignored (never trusted).
    /// Validates volume sequence: opening a later part directly
    /// and wrong-part substitution both error here.
    fn handle_main_header(&mut self, block: &Block) -> io::Result<()> {
        if self.main_seen {
            return Err(corrupt("second main header"));
        }
        if self.header_encrypted && self.header_key.is_none() {
            return Err(corrupt(
                "volume is missing its encryption header",
            ));
        }
        let mut p = 0usize;
        let flags = read_vint(&block.body, &mut p)
            .ok_or_else(|| corrupt("main header flags"))?;
        let volume_number = if flags & 0x0002 != 0 {
            Some(
                read_vint(&block.body, &mut p)
                    .ok_or_else(|| corrupt("main header volume number"))?,
            )
        } else {
            None
        };
        if !self.any_main_seen {
            if let Some(n) = volume_number {
                if n > 0 {
                    return Err(self.need_first_volume());
                }
            }
        } else if let Some(n) = volume_number {
            if n != (self.volume - 1) as u64 {
                return Err(bad(format!(
                    "wrong volume {}: expected volume {} of the set (bad archive)",
                    self.cur_path.display(),
                    self.volume
                )));
            }
        }
        self.main_seen = true;
        self.any_main_seen = true;
        self.archive_flags = flags;
        Ok(())
    }

    /// Open the next volume in the set and reset per-volume
    /// state. Solid dictionary/repeat/table state, derived
    /// keys and the password deliberately persist.
    fn advance_volume(&mut self) -> io::Result<()> {
        let n = self.volume + 1;
        if n > 10000 {
            return Err(corrupt("too many volumes"));
        }
        let candidates = volume_candidates(&self.first_path, n, self.old_naming);
        // Fold-aware resolution, matching the set scans:
        // a part under a fold-equivalent spelling is this
        // volume, and duplicate spellings refuse as
        // ambiguous instead of picking the first.
        let paths: Vec<PathBuf> =
            candidates.iter().map(|(path, _)| path.clone()).collect();
        let resolved = match crate::resolve_volume_candidate(&paths) {
            Ok(resolved) => resolved,
            Err(ambiguous) => {
                return Err(bad(format!(
                    "ambiguous volume {n}: {} files match ({}) (bad archive)",
                    ambiguous.len(),
                    ambiguous
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        };
        let Some(path) = resolved else {
            return Err(self.missing_volume(n, &candidates));
        };
        let old = candidates
            .iter()
            .find(|(candidate, _)| {
                crate::volume_fold_key(
                    &candidate
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy(),
                ) == crate::volume_fold_key(
                    &path.file_name().unwrap_or_default().to_string_lossy(),
                )
            })
            .is_some_and(|(_, old)| *old);
        let mut file = File::open(&path).map_err(|e| {
            bad(format!(
                "missing volume {}: cannot open volume {n} ({e}) (bad archive)",
                path.display()
            ))
        })?;
        let file_len = file.metadata()?.len();
        let mut sig = [0u8; 8];
        file.read_exact(&mut sig)
            .map_err(|_| corrupt("truncated signature in next volume"))?;
        if &sig != SIGNATURE {
            return Err(bad(format!(
                "wrong volume {}: not a RAR5 volume (bad archive)",
                path.display()
            )));
        }
        self.file = file;
        self.file_len = file_len;
        self.pos = 8;
        self.cur_path = path;
        self.volume = n;
        self.old_naming = Some(old);
        self.main_seen = false;
        self.header_key = None;
        Ok(())
    }

    /// Resolve a possibly split entry: follow split-after
    /// portions through end headers into following volumes,
    /// consuming each continuation header, until the final
    /// portion. Fills `entry.portions`, sets `packed_size` to
    /// the total, and takes the unpacked-data checksum from
    /// the final portion header (non-final headers carry the
    /// packed-portion checksum instead).
    fn resolve_split(&mut self, entry: &mut Entry) -> io::Result<()> {
        entry.portions.push(Portion {
            path: self.cur_path.clone(),
            offset: entry.data_offset,
            len: entry.packed_size,
            packed_crc32: None,
            packed_blake2sp: None,
            packed_tweaked: entry
                .encryption
                .as_ref()
                .is_some_and(|e| e.flags & 0x0002 != 0),
        });
        let mut split_after = entry.split_after;
        while split_after {
            // Non-final portion: its header checksum field is
            // the packed-portion checksum.
            let last = entry.portions.last_mut().unwrap();
            last.packed_crc32 = entry.data_crc32;
            last.packed_blake2sp = entry.blake2sp;
            // The portion is the last file block of its volume,
            // but service blocks still follow it before the end
            // header: the original writes the volume's QO
            // (quick-open) record there, after the split portion
            // and before the end header, then zero padding to
            // the volume size (interop rar5-vol part1: portion,
            // QO, end, 8 zero bytes). Skip service blocks (a
            // split one resolves recursively, landing in the
            // volume that then holds our continuation) and
            // skip-if-unknown blocks until the end header with
            // the more-volumes flag (tolerate a bare EOF
            // boundary too).
            let mut need_advance = true;
            loop {
                if self.pos >= self.file_len {
                    break;
                }
                let block = self.read_block()?;
                match block.htype {
                    5 => {
                        let mut p = 0usize;
                        let flags = read_vint(&block.body, &mut p).unwrap_or(0);
                        if flags & 0x0001 == 0 {
                            return Err(corrupt(
                                "split entry continues but archive end header says no more volumes",
                            ));
                        }
                        self.pos = block.data_end;
                        break;
                    }
                    3 => {
                        let mut svc = parse_file_header(&block)?;
                        self.pos = block.data_end;
                        if svc.split_before {
                            return Err(corrupt(
                                "split entry portion followed by unexpected continuation header",
                            ));
                        }
                        if svc.split_after {
                            self.resolve_split(&mut svc)?;
                            if svc.name_bytes == b"CMT" {
                                let data = self.read_service_data(&svc)?;
                                self.comment = Some(
                                    String::from_utf8_lossy(&data).into_owned(),
                                );
                                self.comment_bytes = Some(data);
                            }
                            need_advance = false;
                            break;
                        }
                        if svc.name_bytes == b"CMT" {
                            let data = self.read_service_data(&svc)?;
                            self.comment =
                                Some(String::from_utf8_lossy(&data).into_owned());
                            self.comment_bytes = Some(data);
                        }
                    }
                    _ if block.hflags & 0x0004 != 0
                        && !matches!(block.htype, 1 | 2 | 4) =>
                    {
                        self.pos = block.data_end;
                    }
                    _ => {
                        return Err(corrupt(
                            "split entry portion not followed by end header",
                        ));
                    }
                }
            }
            if need_advance {
                self.advance_volume()?;
            }
            // Read headers until the continuation file/service
            // header. Empty volumes (end header with
            // more-volumes, no portion) chain onward, and
            // interleaved service blocks are skipped the same
            // way as before the end header above.
            let cont = loop {
                if self.pos >= self.file_len {
                    return Err(corrupt(
                        "volume ends before split entry continuation",
                    ));
                }
                let block = self.read_block()?;
                match block.htype {
                    1 => {
                        self.handle_main_header(&block)?;
                        self.pos = block.data_end;
                    }
                    4 => {
                        // Per-volume encryption header, same
                        // handling as in next_entry: verify
                        // before any header is decrypted.
                        if self.main_seen
                            || self.header_key.is_some()
                            || !self.header_encrypted
                        {
                            return Err(corrupt("misplaced encryption header"));
                        }
                        self.handle_encryption_header(&block)?;
                        self.pos = block.data_end;
                    }
                    2 | 3 => {
                        if !self.main_seen {
                            return Err(corrupt("file block before main header"));
                        }
                        let mut cand = parse_file_header(&block)?;
                        self.pos = block.data_end;
                        if cand.is_service && !cand.split_before {
                            if cand.split_after {
                                self.resolve_split(&mut cand)?;
                                if cand.name_bytes == b"CMT" {
                                    let data = self.read_service_data(&cand)?;
                                    self.comment = Some(
                                        String::from_utf8_lossy(&data).into_owned(),
                                    );
                                    self.comment_bytes = Some(data);
                                }
                            } else if cand.name_bytes == b"CMT" {
                                let data = self.read_service_data(&cand)?;
                                self.comment = Some(
                                    String::from_utf8_lossy(&data).into_owned(),
                                );
                                self.comment_bytes = Some(data);
                            }
                            continue;
                        }
                        break cand;
                    }
                    5 => {
                        let mut p = 0usize;
                        let flags = read_vint(&block.body, &mut p).unwrap_or(0);
                        if flags & 0x0001 == 0 {
                            return Err(corrupt(
                                "split entry continues but archive end header says no more volumes",
                            ));
                        }
                        self.pos = block.data_end;
                        self.advance_volume()?;
                    }
                    _ => {
                        if block.hflags & 0x0004 == 0 {
                            return Err(corrupt(&format!(
                                "unknown header type {}",
                                block.htype
                            )));
                        }
                        self.pos = block.data_end;
                    }
                }
            };
            if !cont.split_before {
                return Err(corrupt(
                    "split entry continuation header lacks split-before flag",
                ));
            }
            if cont.name_bytes != entry.name_bytes
                || cont.is_service != entry.is_service
                || cont.unpacked_size != entry.unpacked_size
                || cont.method != entry.method
                || cont.solid != entry.solid
            {
                return Err(corrupt(
                    "split entry continuation header does not match first portion",
                ));
            }
            // Encryption record repeats on continuation headers;
            // salt/IV/KDF must agree (the CBC stream is
            // continuous across portions). The tweak bit may
            // differ: the original clears it on non-final
            // portion headers (packed checksum plain) and sets
            // it on the final header (unpacked checksum
            // tweaked), interop enc-vol. The final header's
            // flags govern the unpacked checksum, so adopt
            // them; each portion keeps its own packed tweak.
            if let Some(enc) = &cont.encryption {
                match &mut entry.encryption {
                    Some(first)
                        if first.salt == enc.salt
                            && first.iv == enc.iv
                            && first.kdf == enc.kdf
                            && (first.flags ^ enc.flags) & !0x0002 == 0 =>
                    {
                        first.flags = enc.flags;
                    }
                    _ => {
                        return Err(corrupt(
                            "split entry continuation encryption record differs",
                        ))
                    }
                }
            }
            split_after = cont.split_after;
            // This portion header's checksum field becomes the
            // entry checksum: packed-portion CRC if another
            // portion follows (moved onto the portion at the
            // top of the loop), unpacked-data CRC on the final
            // portion.
            entry.data_crc32 = cont.data_crc32;
            entry.blake2sp = cont.blake2sp;
            entry.portions.push(Portion {
                path: self.cur_path.clone(),
                offset: cont.data_offset,
                len: cont.packed_size,
                packed_crc32: None,
                packed_blake2sp: None,
                packed_tweaked: cont
                    .encryption
                    .as_ref()
                    .or(entry.encryption.as_ref())
                    .is_some_and(|e| e.flags & 0x0002 != 0),
            });
        }
        entry.packed_size = entry.portions.iter().map(|p| p.len).sum();
        Ok(())
    }

    fn read_block(&mut self) -> io::Result<Block> {
        if let Some(key) = self.header_key {
            return self.read_encrypted_block(&key);
        }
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
        self.finish_block(&header, header_end)
    }

    /// Header-encrypted block: IV (16) + AES-256-CBC ciphertext
    /// of the whole plain block header (CRC + size + header),
    /// zero-padded to a block boundary. The data area follows
    /// the ciphertext and is encrypted separately per file.
    fn read_encrypted_block(&mut self, key: &[u8; 32]) -> io::Result<Block> {
        let start = self.pos;
        if self.file_len - start < 32 {
            return Err(corrupt("truncated encrypted header"));
        }
        let mut iv = [0u8; 16];
        self.read_exact_at(start, &mut iv)?;
        let cipher = aes_cipher(key);
        let mut prev = iv;
        let mut first = [0u8; 16];
        self.read_exact_at(start + 16, &mut first)?;
        decrypt_cbc_block(&cipher, &mut prev, &mut first);
        // Plain layout: header CRC (4) + size vint + header.
        let mut p = 4usize;
        let hsize = read_vint(&first, &mut p)
            .ok_or_else(|| corrupt("encrypted header size"))?;
        if hsize > MAX_HEADER_SIZE {
            return Err(corrupt("header too large"));
        }
        let plain_len = p as u64 + hsize;
        let cipher_len = plain_len.div_ceil(16) * 16;
        let data_offset = start
            .checked_add(16 + cipher_len)
            .filter(|&e| e <= self.file_len)
            .ok_or_else(|| corrupt("truncated encrypted header"))?;
        // One bounded read for the whole ciphertext (the
        // header cap bounds it), decrypted in place. Reading
        // block by block would cost a seek and a syscall per
        // 16 bytes of a header the archive controls.
        let mut plain = vec![0u8; cipher_len as usize];
        self.read_exact_at(start + 16, &mut plain)?;
        prev = iv;
        for chunk in plain.chunks_exact_mut(16) {
            let mut block: [u8; 16] = chunk.try_into().unwrap();
            decrypt_cbc_block(&cipher, &mut prev, &mut block);
            chunk.copy_from_slice(&block);
        }
        if plain[plain_len as usize..].iter().any(|&b| b != 0) {
            return Err(corrupt("encrypted header padding is not zero"));
        }
        plain.truncate(plain_len as usize);
        let stored_crc = u32::from_le_bytes(plain[..4].try_into().unwrap());
        if crc32(&plain[4..]) != stored_crc {
            return Err(corrupt("header CRC mismatch"));
        }
        self.finish_block(&plain[p..], data_offset)
    }

    fn finish_block(&self, header: &[u8], data_offset: u64) -> io::Result<Block> {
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
        let data_end = data_offset
            .checked_add(data_size)
            .filter(|&e| e <= self.file_len)
            .ok_or_else(|| corrupt("truncated data area"))?;
        Ok(Block {
            htype,
            hflags,
            body: header[hp..body_end].to_vec(),
            extra: header[body_end..].to_vec(),
            data_offset,
            data_size,
            data_end,
        })
    }

    fn read_service_data(&mut self, entry: &Entry) -> io::Result<Vec<u8>> {
        // Service data (comment). Cap hard, but large comments
        // are legitimate and must not be dropped. The cap is
        // cumulative across blocks: a comment is one block, so
        // repeated blocks each expanding to the cap are a
        // decompression bomb aimed at mere listing.
        let charge = if entry.unknown_unpacked_size {
            // Same expansion bound extraction applies when no
            // unpacked size is declared.
            entry
                .packed_size
                .saturating_mul(1024)
                .saturating_add(16 * 1024 * 1024)
        } else {
            entry.packed_size.max(entry.unpacked_size)
        };
        self.service_bytes = self
            .service_bytes
            .checked_add(charge)
            .filter(|total| *total <= 256 * 1024 * 1024)
            .ok_or_else(|| corrupt("service data too large"))?;
        // Compressed service data (our CMT writer compresses
        // like the original; a stored 147 KiB comment was
        // truncated by the original's listing, interop
        // wild-huge-comment-list-rr).
        if entry.method > 0 {
            let begun = self.extraction_begun;
            let pending = self.pending.take();
            let mut out = Vec::new();
            let result = self.extract_to(entry, &mut out).map(|_| out);
            self.extraction_begun = begun;
            self.pending = pending;
            return result;
        }
        let keys = match &entry.encryption {
            Some(enc) => {
                let keys = self.keys_for(&enc.salt, enc.kdf)?;
                if let Some(check) = enc.check {
                    if !keys.check_matches(&check) {
                        return Err(wrong_password());
                    }
                }
                Some(keys)
            }
            None => None,
        };
        let mut raw = Vec::new();
        PortionReader::new(entry, keys.as_ref()).read_to_end(&mut raw)?;
        let plain = match (&entry.encryption, &keys) {
            (Some(enc), Some(keys)) => {
                let mut reader = CbcDecryptReader::new(
                    &raw[..],
                    &keys.key,
                    &enc.iv,
                    raw.len() as u64,
                );
                let mut plain = Vec::new();
                reader.read_to_end(&mut plain)?;
                plain.truncate(entry.unpacked_size as usize);
                plain
            }
            _ => raw,
        };
        // A stored service block whose data is shorter than
        // its declared unpacked size is truncated, not a
        // short comment to capture silently.
        if !entry.unknown_unpacked_size
            && plain.len() as u64 != entry.unpacked_size
        {
            return Err(corrupt("service data size mismatch"));
        }
        Ok(plain)
    }

    /// Extract an entry (store or compressed methods 1-5) to
    /// `out`, verifying CRC32 when present. Returns bytes
    /// written. On checksum failure the caller must discard
    /// whatever was written (partial file policy is the
    /// caller's, matching existing extract). Entries must be
    /// extracted in archive order; a solid entry depends on the
    /// state left by its predecessors.
    pub fn extract_to(&mut self, entry: &Entry, out: &mut dyn Write) -> io::Result<u64> {
        self.extraction_begun = true;
        if self.pending.as_ref().is_some_and(|p| {
            p.data_offset == entry.data_offset
                && p.portions.first().map(|x| &x.path)
                    == entry.portions.first().map(|x| &x.path)
        }) {
            self.pending = None;
        }
        if entry.is_dir {
            return Ok(0);
        }
        if let Some(redir) = &entry.redirection {
            // Link/file-copy entries carry no data of their
            // own; the caller materializes the target. Test
            // mode validates the record shape only — the
            // source entry carries the real checksum.
            if !(1..=5).contains(&redir.kind) || redir.target.is_empty() {
                return Err(corrupt("invalid redirection record"));
            }
            return Ok(0);
        }
        if !entry.solid {
            self.state.reset();
        }
        // Declared dictionary bounds the retained window; the
        // window itself only grows with bytes actually decoded,
        // so a forged 1 GiB dictionary allocates nothing upfront.
        self.state.window_cap =
            (entry.dictionary_size.min(usize::MAX as u64) as usize).max(128 * 1024);
        // Resolve encryption before producing any plaintext: a
        // wrong password fails on the check value here, so no
        // partial plaintext is ever written for it.
        let keys = match &entry.encryption {
            Some(enc) => {
                let keys = self.keys_for(&enc.salt, enc.kdf)?;
                if let Some(check) = enc.check {
                    if !keys.check_matches(&check) {
                        return Err(wrong_password());
                    }
                }
                Some(keys)
            }
            None => None,
        };
        // Packed data may span volumes; the portion reader
        // chains them and verifies packed-portion checksums.
        // For encrypted entries the CBC stream is continuous
        // across portions (only the total is block-aligned).
        let bounded = PortionReader::new(entry, keys.as_ref());
        let written = match (&entry.encryption, &keys) {
            (Some(enc), Some(keys)) => {
                if entry.packed_size % 16 != 0 {
                    return Err(corrupt("encrypted data is not block aligned"));
                }
                let mut reader =
                    CbcDecryptReader::new(bounded, &keys.key, &enc.iv, entry.packed_size);
                self.extract_entry_data(entry, &mut reader, Some(keys), out)?
            }
            _ => {
                let mut reader = bounded;
                self.extract_entry_data(entry, &mut reader, None, out)?
            }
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

    fn extract_entry_data(
        &mut self,
        entry: &Entry,
        reader: &mut dyn Read,
        keys: Option<&Keys>,
        out: &mut dyn Write,
    ) -> io::Result<u64> {
        if entry.method == 0 {
            self.extract_store(entry, reader, keys, out)
        } else {
            self.extract_lz(entry, reader, keys, out)
        }
    }

    /// Stored CRC32, untweaked when the encryption record says
    /// checksums are tweaked with the hash key: compare the
    /// tweak of the computed CRC against the stored value.
    fn crc_matches(entry: &Entry, keys: Option<&Keys>, computed: u32) -> bool {
        match entry.data_crc32 {
            None => true,
            Some(stored) => {
                let tweaked = entry
                    .encryption
                    .as_ref()
                    .is_some_and(|e| e.flags & 0x0002 != 0);
                match (tweaked, keys) {
                    (true, Some(keys)) => {
                        crate::tweak_crc32(&keys.hash_key, computed) == stored
                    }
                    _ => computed == stored,
                }
            }
        }
    }

    /// Stored BLAKE2sp, tweaked variant likewise: stored
    /// digest is HMAC-SHA256(hash_key, plain digest) when the
    /// encryption record sets flag 0x0002. UNVERIFIED
    /// against original-created -htb encrypted archives.
    fn blake_matches(
        entry: &Entry,
        keys: Option<&Keys>,
        computed: &[u8; 32],
    ) -> bool {
        match entry.blake2sp {
            None => true,
            Some(stored) => {
                let tweaked = entry
                    .encryption
                    .as_ref()
                    .is_some_and(|e| e.flags & 0x0002 != 0);
                match (tweaked, keys) {
                    (true, Some(keys)) => {
                        crate::tweak_blake2(&keys.hash_key, computed) == stored
                    }
                    _ => *computed == stored,
                }
            }
        }
    }

    fn extract_store(
        &mut self,
        entry: &Entry,
        reader: &mut dyn Read,
        keys: Option<&Keys>,
        out: &mut dyn Write,
    ) -> io::Result<u64> {
        // Plaintext length: unpacked size when known. Encrypted
        // packed size is padded to a block boundary, so it only
        // equals the plaintext length for unencrypted entries.
        let plain_len = if entry.unknown_unpacked_size {
            entry.packed_size
        } else {
            entry.unpacked_size
        };
        if entry.encryption.is_none()
            && !entry.unknown_unpacked_size
            && entry.unpacked_size != entry.packed_size
        {
            return Err(corrupt("stored entry size mismatch"));
        }
        if plain_len > entry.packed_size {
            return Err(corrupt("stored entry size mismatch"));
        }
        let mut remaining = plain_len;
        let mut crc = Crc32::new();
        let mut blake = entry.blake2sp.map(|_| crate::rar5_service::Blake2sp::new());
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            crate::check_cancel()?;
            let want = remaining.min(buf.len() as u64) as usize;
            let n = reader.read(&mut buf[..want])?;
            if n == 0 {
                return Err(corrupt("truncated stored data"));
            }
            crc.update(&buf[..n]);
            if let Some(blake) = &mut blake {
                blake.update(&buf[..n]);
            }
            if entry.solid {
                self.state.push_window(&buf[..n]);
            }
            out.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
        // Encrypted padding tail: less than one block. The
        // original pads with random bytes (interop store-enc),
        // so only the length is checked, never the content.
        if entry.encryption.is_some() {
            let mut tail = Vec::new();
            reader.read_to_end(&mut tail)?;
            if tail.len() >= 16 {
                return Err(corrupt("encrypted padding tail too long"));
            }
        }
        if !Self::crc_matches(entry, keys, crc.finish()) {
            return Err(bad(format!(
                "CRC failed for {} (checksum mismatch)",
                entry.name_lossy()
            )));
        }
        let blake_digest = blake.map(|b| b.finalize()).unwrap_or([0u8; 32]);
        if !Self::blake_matches(entry, keys, &blake_digest) {
            return Err(bad(format!(
                "BLAKE2 failed for {} (checksum mismatch)",
                entry.name_lossy()
            )));
        }
        Ok(plain_len)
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
// (15 = zero-run escape, next nibble + 2 zero lengths; level
// symbols 0-15 literal length, 16/17 repeat previous, 18/19 zero
// run; verified against original-created
// fixtures — a 19-symbol renumbering is isomorphic on tables
// without a length-15 literal, which is how it hid), RLE lengths
// for Main 306 / Distance 64 / Align 16 / Length 44.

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

/// MSB-first bit reader over a block payload, 64-bit
/// reservoir: peek is shift+mask, refill is unaligned loads.
struct BitReader<'a> {
    data: &'a [u8],
    bitpos: usize,
    total_bits: usize,
    acc: u64,
    acc_bits: u32,
    bytepos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8], total_bits: usize) -> Self {
        BitReader { data, bitpos: 0, total_bits, acc: 0, acc_bits: 0, bytepos: 0 }
    }
    fn refill(&mut self) {
        // Unaligned 64-bit load instead of a byte loop: solid
        // decode is one Huffman symbol at a time, so refill
        // cost is per-symbol. acc holds acc_bits valid low
        // bits; top it up from the next bytes big-endian.
        if self.acc_bits > 56 || self.bytepos >= self.data.len() {
            return;
        }
        let want = ((64 - self.acc_bits) / 8) as usize;
        let avail = (self.data.len() - self.bytepos).min(want);
        if self.data.len() - self.bytepos >= 8 {
            let v = u64::from_be_bytes(
                self.data[self.bytepos..self.bytepos + 8].try_into().unwrap(),
            );
            self.acc = if avail == 8 {
                v
            } else {
                (self.acc << (avail * 8)) | (v >> (64 - avail * 8))
            };
            self.acc_bits += (avail * 8) as u32;
            self.bytepos += avail;
            return;
        }
        for _ in 0..avail {
            self.acc = (self.acc << 8) | self.data[self.bytepos] as u64;
            self.bytepos += 1;
            self.acc_bits += 8;
        }
    }
    fn peek(&mut self, bits: u32) -> u32 {
        if self.acc_bits < bits {
            self.refill();
        }
        if self.acc_bits >= bits {
            ((self.acc >> (self.acc_bits - bits)) & ((1u64 << bits) - 1)) as u32
        } else {
            // Past end: zero-pad on the right.
            ((self.acc << (bits - self.acc_bits)) & ((1u64 << bits) - 1)) as u32
        }
    }
    fn read(&mut self, bits: u32) -> io::Result<u32> {
        if bits == 0 {
            return Ok(0);
        }
        if self.bitpos + bits as usize > self.total_bits {
            return Err(corrupt("compressed block overruns its payload"));
        }
        let value = self.peek(bits);
        self.acc_bits -= bits;
        self.acc &= if self.acc_bits == 64 { u64::MAX } else { (1u64 << self.acc_bits) - 1 };
        self.bitpos += bits as usize;
        Ok(value)
    }
    fn skip(&mut self, bits: u32) -> io::Result<()> {
        if self.bitpos + bits as usize > self.total_bits {
            return Err(corrupt("compressed block overruns its payload"));
        }
        if self.acc_bits < bits {
            self.refill();
        }
        self.acc_bits -= bits;
        self.acc &= if self.acc_bits == 64 { u64::MAX } else { (1u64 << self.acc_bits) - 1 };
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

/// Decoder window buffer. Ordinary heap storage, unless
/// Settings > System "Use large memory pages" is on
/// (RUSTAR_LARGE_MEMORY_PAGES=1, exported by the GUI) and the
/// window grows past 2 MiB: then growth tries a Windows
/// large-page VirtualAlloc (SeLockMemoryPrivilege enabled
/// best-effort) and falls back to the heap when the privilege
/// or contiguous physical memory is unavailable. Contents and
/// semantics are identical either way.
#[derive(Default)]
struct WindowBuf {
    heap: Vec<u8>,
    large_ptr: *mut u8,
    large_len: usize,
    large_cap: usize,
}

// The buffer is owned by one DecodeState and only ever moved
// whole between threads, never shared.
unsafe impl Send for WindowBuf {}

impl WindowBuf {
    fn len(&self) -> usize {
        if self.large_ptr.is_null() {
            self.heap.len()
        } else {
            self.large_len
        }
    }
    fn capacity(&self) -> usize {
        if self.large_ptr.is_null() {
            self.heap.capacity()
        } else {
            self.large_cap
        }
    }
    fn clear(&mut self) {
        self.heap.clear();
        self.large_len = 0;
    }
    fn as_slice(&self) -> &[u8] {
        if self.large_ptr.is_null() {
            &self.heap
        } else {
            unsafe { std::slice::from_raw_parts(self.large_ptr, self.large_len) }
        }
    }
    fn reserve_for(&mut self, needed: usize) {
        if needed <= self.capacity() {
            return;
        }
        let new_cap = needed.max(self.capacity().saturating_mul(2)).max(256 * 1024);
        #[cfg(windows)]
        if self.large_ptr.is_null()
            && new_cap >= 2 * 1024 * 1024
            && std::env::var("RUSTAR_LARGE_MEMORY_PAGES").is_ok_and(|v| v == "1")
        {
            if let Some((ptr, cap)) = large_page_alloc(new_cap) {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        self.heap.as_ptr(),
                        ptr,
                        self.heap.len(),
                    );
                }
                self.large_len = self.heap.len();
                self.heap = Vec::new();
                self.large_ptr = ptr;
                self.large_cap = cap;
                return;
            }
        }
        if self.large_ptr.is_null() {
            self.heap.reserve(new_cap - self.heap.len());
        } else {
            // Large-page buffer full: grow into a fresh large
            // allocation when possible, else back to the heap.
            #[cfg(windows)]
            if let Some((ptr, cap)) = large_page_alloc(new_cap) {
                unsafe {
                    std::ptr::copy_nonoverlapping(self.large_ptr, ptr, self.large_len);
                    large_page_free(self.large_ptr);
                }
                self.large_ptr = ptr;
                self.large_cap = cap;
                return;
            }
            let mut heap = Vec::with_capacity(new_cap);
            heap.extend_from_slice(self.as_slice());
            #[cfg(windows)]
            unsafe {
                large_page_free(self.large_ptr);
            }
            self.large_ptr = std::ptr::null_mut();
            self.large_len = 0;
            self.large_cap = 0;
            self.heap = heap;
        }
    }
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.reserve_for(self.len() + bytes.len());
        if self.large_ptr.is_null() {
            self.heap.extend_from_slice(bytes);
        } else {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    self.large_ptr.add(self.large_len),
                    bytes.len(),
                );
            }
            self.large_len += bytes.len();
        }
    }
    fn extend_from_within(&mut self, range: std::ops::Range<usize>) {
        let n = range.end - range.start;
        self.reserve_for(self.len() + n);
        if self.large_ptr.is_null() {
            self.heap.extend_from_within(range);
        } else {
            unsafe {
                std::ptr::copy(
                    self.large_ptr.add(range.start),
                    self.large_ptr.add(self.large_len),
                    n,
                );
            }
            self.large_len += n;
        }
    }
    fn drain_front(&mut self, n: usize) {
        if self.large_ptr.is_null() {
            self.heap.drain(..n);
        } else {
            unsafe {
                std::ptr::copy(
                    self.large_ptr.add(n),
                    self.large_ptr,
                    self.large_len - n,
                );
            }
            self.large_len -= n;
        }
    }
}

impl std::ops::Deref for WindowBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Drop for WindowBuf {
    fn drop(&mut self) {
        #[cfg(windows)]
        if !self.large_ptr.is_null() {
            unsafe { large_page_free(self.large_ptr) };
            self.large_ptr = std::ptr::null_mut();
        }
    }
}

/// Try to allocate `needed` bytes in Windows large pages.
/// Enables SeLockMemoryPrivilege first (best effort; the
/// privilege must also be granted to the account). Returns
/// (ptr, capacity) with capacity rounded up to the large-page
/// size, or None on any failure.
#[cfg(windows)]
fn large_page_alloc(needed: usize) -> Option<(*mut u8, usize)> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLargePageMinimum() -> usize;
        fn VirtualAlloc(
            addr: *mut std::ffi::c_void,
            size: usize,
            alloc_type: u32,
            protect: u32,
        ) -> *mut std::ffi::c_void;
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process: *mut std::ffi::c_void,
            access: u32,
            token: *mut *mut std::ffi::c_void,
        ) -> i32;
        fn LookupPrivilegeValueW(
            system: *const u16,
            name: *const u16,
            luid: *mut u64,
        ) -> i32;
        fn AdjustTokenPrivileges(
            token: *mut std::ffi::c_void,
            disable_all: i32,
            new_state: *const u8,
            buffer_len: u32,
            prev_state: *mut u8,
            return_len: *mut u32,
        ) -> i32;
    }
    unsafe {
        let page = GetLargePageMinimum();
        if page == 0 {
            return None;
        }
        // TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY.
        let mut token: *mut std::ffi::c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, &mut token) != 0 {
            let name: Vec<u16> = "SeLockMemoryPrivilege\0".encode_utf16().collect();
            let mut luid: u64 = 0;
            if LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) != 0 {
                // TOKEN_PRIVILEGES { count=1, {luid, SE_PRIVILEGE_ENABLED} }
                let mut tp = [0u8; 16];
                tp[0..4].copy_from_slice(&1u32.to_le_bytes());
                tp[4..12].copy_from_slice(&luid.to_le_bytes());
                tp[12..16].copy_from_slice(&2u32.to_le_bytes());
                let _ = AdjustTokenPrivileges(
                    token,
                    0,
                    tp.as_ptr(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
            }
            let _ = CloseHandle(token);
        }
        let cap = needed.div_ceil(page) * page;
        // MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES, PAGE_READWRITE.
        let ptr = VirtualAlloc(
            std::ptr::null_mut(),
            cap,
            0x2000 | 0x1000 | 0x2000_0000,
            0x04,
        );
        if ptr.is_null() {
            None
        } else {
            Some((ptr as *mut u8, cap))
        }
    }
}

#[cfg(windows)]
unsafe fn large_page_free(ptr: *mut u8) {
    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualFree(addr: *mut std::ffi::c_void, size: usize, free_type: u32) -> i32;
    }
    // MEM_RELEASE.
    let _ = VirtualFree(ptr as *mut std::ffi::c_void, 0, 0x8000);
}

#[derive(Default)]
struct DecodeState {
    /// Transformed bytes retained for match distances. Grows
    /// only with decoded output; trimmed to `window_cap`.
    window: WindowBuf,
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
        self.trim_window();
    }
    fn trim_window(&mut self) {
        // Amortized drain: only when the window exceeds the
        // dictionary cap by a full slack band, drain back to
        // the cap. Trimming to the cap at every entry end
        // memmoved the whole retained window (32 MiB) for
        // every small solid file after the big ones — 5000
        // files x 32 MiB dominated solid extraction at scale
        // (14.0s vs 7.3s at that scale).
        // Retaining up to cap+slack is safe: copy_match still
        // rejects distances past the declared dictionary.
        let cap = self.window_cap.max(128 * 1024);
        if self.window.len() > cap + 32 * 1024 * 1024 {
            let excess = self.window.len() - cap;
            self.window.drain_front(excess);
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
    /// Only hashed when the entry carries a digest.
    blake: Option<crate::rar5_service::Blake2sp>,
    /// Staging buffer: final bytes accumulate here and flush
    /// in large chunks instead of per-symbol writes.
    stage: Vec<u8>,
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
        if let Some(blake) = &mut self.blake {
            blake.update(bytes);
        }
        self.written += bytes.len() as u64;
        if self.stage.len() + bytes.len() >= 256 * 1024 {
            crate::check_cancel()?;
            self.out.write_all(&self.stage)?;
            self.stage.clear();
            if bytes.len() >= 256 * 1024 {
                self.out.write_all(bytes)?;
                return Ok(());
            }
        }
        self.stage.extend_from_slice(bytes);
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

    fn finish(mut self) -> io::Result<(u64, u32, [u8; 32])> {
        if !self.filters.is_empty() {
            return Err(corrupt("filter block truncated by end of entry"));
        }
        if !self.stage.is_empty() {
            self.out.write_all(&self.stage)?;
            self.stage.clear();
        }
        let blake = self.blake.map(|b| b.finalize()).unwrap_or([0u8; 32]);
        Ok((self.written, self.crc.finish(), blake))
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
    // escape: the next nibble + 2 counts zero lengths. Our
    // encoder caps level lengths at 14 and never emits it.
    let mut level_lengths = [0u8; LEVEL_SYMBOLS];
    let mut i = 0usize;
    while i < LEVEL_SYMBOLS {
        let value = br.read(4)? as u8;
        if value == 15 {
            let zeros = 2 + br.read(4)? as usize;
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
                    // Final run may overrun the table; clip it.
                    let take = TABLE_SIZE - filled;
                    for slot in &mut lengths[filled..filled + take] {
                        *slot = prev;
                    }
                    filled = TABLE_SIZE;
                    break;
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
                filled = (filled + repeat).min(TABLE_SIZE);
            }
            _ => return Err(corrupt("invalid level symbol")),
        }
    }
    let (main, rest) = lengths.split_at(MAIN_SYMBOLS);
    let (dist, rest) = rest.split_at(DIST_SYMBOLS);
    let (align, length) = rest.split_at(ALIGN_SYMBOLS);
    // An empty main table is not corrupt per se: an encrypted
    // empty file carries a tables-only block whose lengths are
    // all zero (interop rar5-enc empty.txt), and a solid empty
    // file's block exists only to establish tables. Decoding a
    // symbol from it still errors in Huffman::decode, and a
    // zero quota never asks for one.
    Ok(Tables {
        main: Huffman::build(main)?,
        dist: Huffman::build(dist)?,
        align: Huffman::build(align)?,
        length: Huffman::build(length)?,
    })
}

impl Archive {
    fn extract_lz(
        &mut self,
        entry: &Entry,
        reader: &mut dyn Read,
        keys: Option<&Keys>,
        out: &mut dyn Write,
    ) -> io::Result<u64> {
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
            blake: entry.blake2sp.map(|_| crate::rar5_service::Blake2sp::new()),
            stage: Vec::with_capacity(256 * 1024),
            written: 0,
            pos: 0,
            quota,
            filters: std::collections::VecDeque::new(),
            last_filter_end: 0,
        };
        let mut packed_left = entry.packed_size;
        let mut saw_last = false;
        while packed_left > 0 {
            if saw_last {
                // Encrypted entries carry a padding tail of
                // less than one block after the last compressed
                // block (random bytes in the original, interop
                // store-enc); anything longer is trailing
                // garbage.
                if entry.encryption.is_some() && packed_left < 16 {
                    let mut tail = vec![0u8; packed_left as usize];
                    reader.read_exact(&mut tail)?;
                    break;
                }
                return Err(corrupt("data after last compressed block"));
            }
            if packed_left < 3 {
                return Err(corrupt("truncated compressed block header"));
            }
            let mut head = [0u8; 6];
            reader.read_exact(&mut head[..1])?;
            let size_bytes = ((head[0] >> 3) & 0x3) as usize + 1;
            if packed_left < 2 + size_bytes as u64 {
                return Err(corrupt("truncated compressed block header"));
            }
            reader.read_exact(&mut head[1..2 + size_bytes])?;
            let flags = head[0];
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
            let mut chunk = [0u8; 64 * 1024];
            while read_left > 0 {
                let want = read_left.min(chunk.len() as u64) as usize;
                let n = reader.read(&mut chunk[..want])?;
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
            packed_left -= block_total;
        }
        if !entry.unknown_unpacked_size && sink.pos != entry.unpacked_size {
            return Err(corrupt("decoded size does not match unpacked size"));
        }
        if entry.packed_size > 0 && !saw_last && sink.pos < quota {
            return Err(corrupt("compressed stream ended without last block"));
        }
        let (written, crc, blake) = sink.finish()?;
        if !Self::crc_matches(entry, keys, crc) {
            return Err(bad(format!(
                "CRC failed for {} (checksum mismatch)",
                entry.name_lossy()
            )));
        }
        if !Self::blake_matches(entry, keys, &blake) {
            return Err(bad(format!(
                "BLAKE2 failed for {} (checksum mismatch)",
                entry.name_lossy()
            )));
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
        let mut br = BitReader::new(payload, total_bits);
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
        // Zero declared output: the block carries tables only
        // (empty file, possibly establishing solid tables);
        // remaining bits are padding, never symbols.
        if sink.quota == 0 {
            return Ok(());
        }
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
        // Copy within the window in place (doubling runs for
        // overlap via extend_from_within = memcpy), then hand
        // the produced bytes to the sink in one push.
        let start_len = self.state.window.len();
        let mut produced = 0usize;
        while produced < len {
            let start = self.state.window.len() - dist;
            let run = (len - produced).min(dist);
            self.state.window.extend_from_within(start..start + run);
            produced += run;
        }
        // Borrow the produced slice directly: allocating a
        // Vec per match dominated solid decode at scale.
        sink.push(&self.state.window[start_len..start_len + len])?;
        self.state.trim_window();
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
    // Code 19 declares 64 GiB (128 KiB << 19), the largest
    // dictionary current archives carry; codes past that are
    // corrupt. The retained window grows only with decoded
    // output, so a huge declared dictionary allocates nothing.
    if dict_code > 19 {
        return Err(corrupt("dictionary size code too large"));
    }

    // Extra records: size vint (covers type + body), type vint.
    let mut blake2sp = None;
    let mut redirection = None;
    let mut encryption = None;
    let mut extra_mtime: Option<u32> = None;
    let mut ctime: i64 = 0;
    let mut atime: i64 = 0;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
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
            // version vint (0 = AES-256), flags vint (0x0001
            // password check present, 0x0002 tweaked checksums),
            // KDF count byte, salt (16), IV (16), optional
            // password check (12). Unverified type numbering
            // against original-created archives.
            1 => {
                // One encryption record per entry: a second
                // record makes the salt, IV and KDF ambiguous
                // between readers that take the first and
                // readers that take the last.
                if encryption.is_some() {
                    return Err(corrupt("duplicate encryption record"));
                }
                let version = read_vint(extra, &mut rp)
                    .ok_or_else(|| corrupt("encryption record version"))?;
                if version != 0 {
                    return Err(corrupt("unknown encryption version"));
                }
                let flags = read_vint(extra, &mut rp)
                    .ok_or_else(|| corrupt("encryption record flags"))?;
                if flags & !0x0003 != 0 {
                    return Err(corrupt("unknown encryption record flags"));
                }
                let kdf = *extra
                    .get(rp)
                    .filter(|_| rp < rec_end)
                    .ok_or_else(|| corrupt("encryption record KDF count"))?;
                // Refuse a forged count at parse time, not
                // only when keys are derived: listing and
                // extraction must agree the record is
                // corrupt, and no path may carry the count
                // into a derivation unchecked.
                if !crate::rar5_kdf_in_range(kdf) {
                    return Err(corrupt("encryption KDF count out of range"));
                }
                rp += 1;
                let salt: [u8; 16] = extra
                    .get(rp..rp + 16)
                    .filter(|_| rp + 16 <= rec_end)
                    .ok_or_else(|| corrupt("encryption record salt"))?
                    .try_into()
                    .unwrap();
                rp += 16;
                let iv: [u8; 16] = extra
                    .get(rp..rp + 16)
                    .filter(|_| rp + 16 <= rec_end)
                    .ok_or_else(|| corrupt("encryption record IV"))?
                    .try_into()
                    .unwrap();
                rp += 16;
                let check = if flags & 0x0001 != 0 {
                    let check: [u8; 12] = extra
                        .get(rp..rp + 12)
                        .filter(|_| rp + 12 <= rec_end)
                        .ok_or_else(|| corrupt("encryption record password check"))?
                        .try_into()
                        .unwrap();
                    rp += 12;
                    Some(check)
                } else {
                    None
                };
                if rp != rec_end {
                    return Err(corrupt("encryption record has trailing bytes"));
                }
                encryption = Some(Encryption { flags, kdf, salt, iv, check });
            }
            // Hash record: type vint (0 = BLAKE2sp) + digest.
            2 => {
                if blake2sp.is_some() {
                    return Err(corrupt("duplicate hash record"));
                }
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
            // Time record: flags vint (bit0 mtime, bit1 ctime,
            // bit2 atime, bit3 Unix format), then one value per
            // set bit in m/c/a order: u32 unix seconds, or u64
            // FILETIME without bit3.
            3 => {
                let flags = read_vint(extra, &mut rp)
                    .ok_or_else(|| corrupt("time record flags"))?;
                let count = (flags & 0x07).count_ones() as usize;
                let unix = rec_end - rp == count * 4;
                let mut take = |bit: u64, rp: &mut usize| -> io::Result<i64> {
                    if flags & bit == 0 {
                        return Ok(0);
                    }
                    if unix {
                        let b: [u8; 4] = extra
                            .get(*rp..*rp + 4)
                            .filter(|_| *rp + 4 <= rec_end)
                            .ok_or_else(|| corrupt("time record value"))?
                            .try_into()
                            .unwrap();
                        *rp += 4;
                        Ok(u32::from_le_bytes(b) as i64)
                    } else {
                        let b: [u8; 8] = extra
                            .get(*rp..*rp + 8)
                            .filter(|_| *rp + 8 <= rec_end)
                            .ok_or_else(|| corrupt("time record value"))?
                            .try_into()
                            .unwrap();
                        *rp += 8;
                        let raw = u64::from_le_bytes(b);
                        Ok(((raw / 10_000_000).saturating_sub(11644473600)) as i64)
                    }
                };
                let m = take(0x01, &mut rp)?;
                if m > 0 {
                    extra_mtime = Some(m.min(u32::MAX as i64) as u32);
                }
                ctime = take(0x02, &mut rp)?;
                atime = take(0x04, &mut rp)?;
            }
            // Redirection record: kind vint, flags vint,
            // target length vint, target bytes (UTF-8).
            5 => {
                if redirection.is_some() {
                    return Err(corrupt("duplicate redirection record"));
                }
                let kind = read_vint(extra, &mut rp)
                    .ok_or_else(|| corrupt("redirection record kind"))?;
                let flags = read_vint(extra, &mut rp)
                    .ok_or_else(|| corrupt("redirection record flags"))?;
                let name_len = read_vint(extra, &mut rp)
                    .ok_or_else(|| corrupt("redirection record target length"))?;
                if name_len > MAX_NAME_SIZE {
                    return Err(corrupt("redirection target too long"));
                }
                let bytes = extra
                    .get(rp..rp + name_len as usize)
                    .filter(|_| rp + name_len as usize <= rec_end)
                    .ok_or_else(|| corrupt("redirection record target"))?;
                redirection = Some(Redirection {
                    kind,
                    flags,
                    target: String::from_utf8_lossy(bytes).into_owned(),
                });
            }
            // Owner record: flags vint (bit0 user name, bit1
            // group name, bit2 uid, bit3 gid), then each present
            // field in that order; names are length vint + bytes,
            // ids are vints. Names are not needed for restore.
            6 => {
                let flags = read_vint(extra, &mut rp)
                    .ok_or_else(|| corrupt("owner record flags"))?;
                for bit in [0x01u64, 0x02] {
                    if flags & bit != 0 {
                        let len = read_vint(extra, &mut rp)
                            .ok_or_else(|| corrupt("owner record name length"))?
                            as usize;
                        rp = rp
                            .checked_add(len)
                            .filter(|&e| e <= rec_end)
                            .ok_or_else(|| corrupt("owner record name overruns"))?;
                    }
                }
                if flags & 0x04 != 0 {
                    uid = Some(
                        read_vint(extra, &mut rp)
                            .ok_or_else(|| corrupt("owner record uid"))?
                            .try_into()
                            .map_err(|_| corrupt("owner record uid too large"))?,
                    );
                }
                if flags & 0x08 != 0 {
                    gid = Some(
                        read_vint(extra, &mut rp)
                            .ok_or_else(|| corrupt("owner record gid"))?
                            .try_into()
                            .map_err(|_| corrupt("owner record gid too large"))?,
                    );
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
        mtime: mtime.filter(|&m| m > 0).or(extra_mtime),
        ctime,
        atime,
        data_crc32,
        blake2sp,
        redirection,
        uid,
        gid,
        method,
        solid: comp_info & 0x40 != 0,
        dictionary_size: 128 * 1024u64 << dict_code,
        host_os,
        is_encrypted: encryption.is_some(),
        encryption,
        split_before: block.hflags & 0x0008 != 0,
        split_after: block.hflags & 0x0010 != 0,
        portions: Vec::new(),
        data_offset: block.data_offset,
    })
}

#[cfg(test)]
mod enc_tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    const PW: &str = "correct horse battery staple";
    const SALT: [u8; 16] = [7u8; 16];
    const KDF: u8 = 12;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustrar-rar5-enc-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn compressible(n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            out.extend_from_slice(b"encrypted solid chain data 0123456789 ");
        }
        out.truncate(n);
        out
    }

    /// Hand-built encrypted archive mirroring our encoder:
    /// one salt for the archive, per-file IV, password check +
    /// tweaked CRC32, optional header encryption (type 4 block
    /// then IV + ciphertext per header).
    /// Entries: (name, unpacked, packed-plain, method, solid).
    fn build_encrypted(
        dir: &Path,
        entries: &[(&str, &[u8], &[u8], u64, bool)],
        header_encrypt: bool,
    ) -> PathBuf {
        let (key, hash_key, check) = crate::rar5_keys(PW, &SALT, KDF);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(SIGNATURE);
        if header_encrypt {
            let mut body = Vec::new();
            crate::write_vint(&mut body, 0); // version
            crate::write_vint(&mut body, 1); // check present
            body.push(KDF);
            body.extend_from_slice(&SALT);
            body.extend_from_slice(&check);
            bytes.extend_from_slice(&crate::rar5_block(4, 0, None, None, &body));
        }
        let mut iv_counter = 1u8;
        let mut write_hdr = |bytes: &mut Vec<u8>, block: &[u8]| {
            if header_encrypt {
                let iv = [iv_counter; 16];
                iv_counter += 1;
                bytes.extend_from_slice(&iv);
                bytes.extend_from_slice(&crate::aes256_cbc_encrypt(&key, &iv, block));
            } else {
                bytes.extend_from_slice(block);
            }
        };
        let solid_any = entries.iter().any(|e| e.4);
        let mut main_body = Vec::new();
        crate::write_vint(&mut main_body, if solid_any { 0x0004 } else { 0 });
        let main = crate::rar5_block(1, 0, None, None, &main_body);
        write_hdr(&mut bytes, &main);
        for (i, (name, data, packed, method, solid)) in entries.iter().enumerate() {
            let file_iv = [0xA0 + i as u8; 16];
            // Encryption extra record.
            let mut record = Vec::new();
            crate::write_vint(&mut record, 1);
            crate::write_vint(&mut record, 0);
            crate::write_vint(&mut record, 1 | 2);
            record.push(KDF);
            record.extend_from_slice(&SALT);
            record.extend_from_slice(&file_iv);
            record.extend_from_slice(&check);
            let mut extra = Vec::new();
            crate::write_vint(&mut extra, record.len() as u64);
            extra.extend_from_slice(&record);
            let cipher = crate::aes256_cbc_encrypt(&key, &file_iv, packed);
            let mut body = Vec::new();
            crate::write_vint(&mut body, 0x0004); // CRC present
            crate::write_vint(&mut body, data.len() as u64);
            crate::write_vint(&mut body, 0o100644);
            let stored_crc = crate::tweak_crc32(&hash_key, crc32(data));
            body.extend_from_slice(&stored_crc.to_le_bytes());
            crate::write_vint(
                &mut body,
                crate::rar5_compress::compression_info(*method, 0, *solid),
            );
            crate::write_vint(&mut body, 1);
            crate::write_vint(&mut body, name.len() as u64);
            body.extend_from_slice(name.as_bytes());
            let header = crate::rar5_block(
                2,
                0x0002 | 0x0001,
                Some(&extra),
                Some(cipher.len() as u64),
                &body,
            );
            write_hdr(&mut bytes, &header);
            bytes.extend_from_slice(&cipher);
        }
        let end = crate::rar_end_volume_header(false);
        write_hdr(&mut bytes, &end);
        let archive = dir.join("enc.rar");
        fs::write(&archive, &bytes).unwrap();
        archive
    }

    fn extract_all(archive: &Path, pw: Option<&str>) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut ar =
            Archive::open_with_password(archive, pw.map(str::to_string))?;
        let mut out = Vec::new();
        while let Some(e) = ar.next_entry()? {
            assert!(e.is_encrypted);
            let mut buf = Vec::new();
            ar.extract_to(&e, &mut buf)?;
            out.push((e.name_lossy(), buf));
        }
        Ok(out)
    }

    fn compress(data: &[u8], method: u64) -> Vec<u8> {
        let mut state = crate::rar5_compress::EncoderState::new();
        let mut packed = Vec::new();
        let mut reader: &[u8] = data;
        crate::rar5_compress::compress_stream_state(
            &mut reader,
            &mut packed,
            method,
            128 * 1024,
            &mut state,
        )
        .unwrap();
        packed
    }

    #[test]
    fn encrypted_store_and_compressed_roundtrip() {
        let dir = temp_dir("roundtrip");
        // Store: length not a block multiple, padding tail.
        let stored = compressible(5003);
        // Compressed method 3.
        let packed_data = compressible(200_000);
        let packed = compress(&packed_data, 3);
        // Empty encrypted file: zero packed bytes.
        let archive = build_encrypted(
            &dir,
            &[
                ("stored.bin", &stored, &stored, 0, false),
                ("packed.bin", &packed_data, &packed, 3, false),
                ("empty.bin", b"", b"", 0, false),
            ],
            false,
        );
        let got = extract_all(&archive, Some(PW)).unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].1, stored);
        assert_eq!(got[1].1, packed_data);
        assert!(got[2].1.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_solid_chain() {
        let dir = temp_dir("solid");
        let first = compressible(80_000);
        let mut second = first.clone();
        second.extend_from_slice(b"solid tail");
        let mut state = crate::rar5_compress::EncoderState::new();
        state.solid_chain = true;
        let mut pack = |data: &[u8]| {
            let mut packed = Vec::new();
            let mut reader: &[u8] = data;
            crate::rar5_compress::compress_stream_state(
                &mut reader,
                &mut packed,
                3,
                128 * 1024,
                &mut state,
            )
            .unwrap();
            packed
        };
        let packed1 = pack(&first);
        let packed2 = pack(&second);
        let archive = build_encrypted(
            &dir,
            &[
                ("one.bin", &first, &packed1, 3, false),
                ("two.bin", &second, &packed2, 3, true),
            ],
            false,
        );
        let got = extract_all(&archive, Some(PW)).unwrap();
        assert_eq!(got[0].1, first);
        assert_eq!(got[1].1, second);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn header_encrypted_listing_and_extract() {
        let dir = temp_dir("headers");
        let data = compressible(60_000);
        let packed = compress(&data, 3);
        let stored = compressible(1234);
        let archive = build_encrypted(
            &dir,
            &[
                ("secret-name.bin", &data, &packed, 3, false),
                ("stored.bin", &stored, &stored, 0, false),
            ],
            true,
        );
        // Listing needs the password and reveals names only then.
        let got = extract_all(&archive, Some(PW)).unwrap();
        assert_eq!(got[0].0, "secret-name.bin");
        assert_eq!(got[0].1, data);
        assert_eq!(got[1].1, stored);
        // No password: password-required class (11), no names.
        let err = extract_all(&archive, None).unwrap_err();
        assert_eq!(crate::exit_code_for(&err), 11, "{err}");
        // Wrong password: fails at the encryption header check.
        let err = extract_all(&archive, Some("wrong")).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        assert_eq!(crate::exit_code_for(&err), 11);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_password_no_plaintext() {
        let dir = temp_dir("wrongpw");
        let data = compressible(10_000);
        let archive =
            build_encrypted(&dir, &[("a.bin", &data, &data, 0, false)], false);
        // Listing plain headers works without a password...
        let mut ar = Archive::open(&archive).unwrap();
        let e = ar.next_entry().unwrap().unwrap();
        // ...extraction without one is password-required...
        let mut out = Vec::new();
        let err = ar.extract_to(&e, &mut out).unwrap_err();
        assert_eq!(crate::exit_code_for(&err), 11, "{err}");
        assert!(out.is_empty());
        // ...and a wrong one fails on the check value before a
        // single plaintext byte is written.
        let mut ar =
            Archive::open_with_password(&archive, Some("nope".to_string())).unwrap();
        let e = ar.next_entry().unwrap().unwrap();
        let mut out = Vec::new();
        let err = ar.extract_to(&e, &mut out).unwrap_err();
        assert!(err.to_string().contains("wrong password"), "{err}");
        assert_eq!(crate::exit_code_for(&err), 11);
        assert!(out.is_empty(), "no partial plaintext on wrong password");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Plain-header archive whose single entry carries the
    /// given extra area, for record-shape probes.
    fn build_with_extra(dir: &Path, extra: &[u8]) -> PathBuf {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(SIGNATURE);
        let mut main_body = Vec::new();
        crate::write_vint(&mut main_body, 0);
        bytes.extend_from_slice(&crate::rar5_block(1, 0, None, None, &main_body));
        let data = b"payload";
        let mut body = Vec::new();
        crate::write_vint(&mut body, 0);
        crate::write_vint(&mut body, data.len() as u64);
        crate::write_vint(&mut body, 0o100644);
        crate::write_vint(
            &mut body,
            crate::rar5_compress::compression_info(0, 0, false),
        );
        crate::write_vint(&mut body, 1);
        crate::write_vint(&mut body, 5);
        body.extend_from_slice(b"a.bin");
        let header = crate::rar5_block(
            2,
            0x0002 | 0x0001,
            Some(extra),
            Some(data.len() as u64),
            &body,
        );
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(data);
        bytes.extend_from_slice(&crate::rar_end_volume_header(false));
        let archive = dir.join("extra.rar");
        fs::write(&archive, &bytes).unwrap();
        archive
    }

    fn encryption_record(flags: u64, trailing: &[u8]) -> Vec<u8> {
        let (_, _, check) = crate::rar5_keys(PW, &SALT, KDF);
        let mut record = Vec::new();
        crate::write_vint(&mut record, 1);
        crate::write_vint(&mut record, 0);
        crate::write_vint(&mut record, flags);
        record.push(KDF);
        record.extend_from_slice(&SALT);
        record.extend_from_slice(&[0xA0; 16]);
        if flags & 0x0001 != 0 {
            record.extend_from_slice(&check);
        }
        record.extend_from_slice(trailing);
        let mut extra = Vec::new();
        crate::write_vint(&mut extra, record.len() as u64);
        extra.extend_from_slice(&record);
        extra
    }

    #[test]
    fn hybrid_encryption_records_refused() {
        let dir = temp_dir("hybrid-records");
        // Duplicate encryption records: salt/IV/KDF would be
        // ambiguous between first-wins and last-wins readers.
        let mut extra = encryption_record(0x0003, &[]);
        extra.extend_from_slice(&encryption_record(0x0003, &[]));
        let archive = build_with_extra(&dir, &extra);
        let mut ar = Archive::open_with_password(&archive, Some(PW.to_string())).unwrap();
        let err = ar.next_entry().unwrap_err();
        assert!(err.to_string().contains("duplicate encryption"), "{err}");
        // Unknown encryption flags.
        let archive = build_with_extra(&dir, &encryption_record(0x0007, &[]));
        let mut ar = Archive::open_with_password(&archive, Some(PW.to_string())).unwrap();
        let err = ar.next_entry().unwrap_err();
        assert!(err.to_string().contains("unknown encryption"), "{err}");
        // Trailing bytes inside the record.
        let archive = build_with_extra(&dir, &encryption_record(0x0003, &[0xEE]));
        let mut ar = Archive::open_with_password(&archive, Some(PW.to_string())).unwrap();
        let err = ar.next_entry().unwrap_err();
        assert!(err.to_string().contains("trailing"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hybrid_encryption_header_refused() {
        let dir = temp_dir("hybrid-header");
        let (_, _, check) = crate::rar5_keys(PW, &SALT, KDF);
        let build = |flags: u64, trailing: &[u8], extra: Option<&[u8]>| {
            let mut body = Vec::new();
            crate::write_vint(&mut body, 0);
            crate::write_vint(&mut body, flags);
            body.push(KDF);
            body.extend_from_slice(&SALT);
            if flags & 0x0001 != 0 {
                body.extend_from_slice(&check);
            }
            body.extend_from_slice(trailing);
            let mut bytes = Vec::new();
            bytes.extend_from_slice(SIGNATURE);
            let hflags = if extra.is_some() { 0x0001 } else { 0 };
            bytes.extend_from_slice(&crate::rar5_block(4, hflags, extra, None, &body));
            let archive = dir.join("hp.rar");
            fs::write(&archive, &bytes).unwrap();
            archive
        };
        for archive in [
            build(0x0003, &[], None),
            build(0x0001, &[0xEE], None),
            build(0x0001, &[], Some(&[1, 9])),
        ] {
            let mut ar =
                Archive::open_with_password(&archive, Some(PW.to_string())).unwrap();
            assert!(ar.next_entry().is_err(), "hybrid encryption header accepted");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_cache_bounded_under_fresh_salts() {
        let dir = temp_dir("cache-bound");
        let data = compressible(100);
        let archive =
            build_encrypted(&dir, &[("a.bin", &data, &data, 0, false)], true);
        let mut ar =
            Archive::open_with_password(&archive, Some(PW.to_string())).unwrap();
        // Fresh salt per derivation, cheap KDF count: the
        // cache must stay bounded and keep the recent salt.
        for i in 0..200u16 {
            let mut salt = [0u8; 16];
            salt[..2].copy_from_slice(&i.to_le_bytes());
            ar.keys_for(&salt, 0).unwrap();
        }
        assert!(ar.key_cache.len() <= 64, "cache grew to {}", ar.key_cache.len());
        let mut last = [0u8; 16];
        last[..2].copy_from_slice(&199u16.to_le_bytes());
        assert!(ar.key_cache.iter().any(|(s, _, _)| *s == last));
        // Aggregate derivation budget: with the budget
        // spent, a fresh salt refuses instead of hashing
        // without limit, while a cached salt still serves.
        // Reopening the archive does not reset it.
        crate::exhaust_rar5_kdf_budget_for_test();
        assert!(ar.keys_for(&[9u8; 16], 0).is_err());
        assert!(ar.keys_for(&last, 0).is_ok());
        let mut reopened =
            Archive::open_with_password(&archive, Some(PW.to_string())).unwrap();
        assert!(reopened.keys_for(&[10u8; 16], 0).is_err());
        crate::reset_rar5_kdf_budget();
        assert!(reopened.keys_for(&[10u8; 16], 0).is_ok());
        crate::reset_rar5_kdf_budget();
        // A forged count refuses before any derivation.
        assert!(ar.keys_for(&[8u8; 16], 25).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn kdf_budget_aggregates_across_reopens_in_one_operation() {
        let dir = temp_dir("kdf-operation");
        let data = compressible(100);
        let archive =
            build_encrypted(&dir, &[("a.bin", &data, &data, 0, false)], true);
        {
            let _operation = crate::KdfOperationGuard::begin();
            // Spend all but one count-10 derivation of the
            // operation budget (2^10 key rounds plus the
            // hash-key and check rounds past them), as
            // earlier archives or workers in the same
            // operation would have.
            assert!(crate::charge_kdf_operation(
                crate::KDF_OPERATION_LIMIT - crate::rar5_kdf_work(10)
            ));
            let mut ar = Archive::open_with_password(
                &archive,
                Some(PW.to_string()),
            )
            .unwrap();
            // A fresh reader does not restart the budget:
            // a derivation past the remaining total refuses
            // even though this archive pass spent nothing.
            assert!(ar.keys_for(&[1u8; 16], 11).is_err());
            assert!(ar.keys_for(&[1u8; 16], 10).is_ok());
            // The budget is now spent; another reopen still
            // refuses a fresh salt.
            let mut ar2 = Archive::open_with_password(
                &archive,
                Some(PW.to_string()),
            )
            .unwrap();
            assert!(ar2.keys_for(&[2u8; 16], 0).is_err());
            // A worker thread carrying the operation
            // context charges the same total.
            let worker_archive = archive.clone();
            let context = crate::kdf_operation_context().unwrap();
            let worker = std::thread::spawn(move || {
                let _installed =
                    crate::install_kdf_operation_context(Some(context));
                let mut ar = Archive::open_with_password(
                    &worker_archive,
                    Some(PW.to_string()),
                )
                .unwrap();
                ar.keys_for(&[3u8; 16], 0).is_err()
            });
            assert!(worker.join().unwrap());
        }
        // A new operation starts with a fresh budget.
        let _operation = crate::KdfOperationGuard::begin();
        let mut ar =
            Archive::open_with_password(&archive, Some(PW.to_string()))
                .unwrap();
        assert!(ar.keys_for(&[2u8; 16], 0).is_ok());
        drop(_operation);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn forged_kdf_record_refused_at_parse() {
        let dir = temp_dir("forged-kdf-record");
        let data = compressible(100);
        let archive =
            build_encrypted(&dir, &[("a.bin", &data, &data, 0, false)], false);
        // Patch the encryption record's KDF count to a
        // forged value and repair the header CRC, so only
        // the count itself is wrong.
        let mut bytes = fs::read(&archive).unwrap();
        let pattern = [1u8, 0, 3, KDF, 7, 7, 7, 7];
        let at = bytes
            .windows(pattern.len())
            .position(|w| w == pattern)
            .unwrap();
        bytes[at + 3] = 31;
        let scan = crate::rar5_service::scan(&archive).unwrap();
        let block = scan.blocks.iter().find(|b| b.htype == 2).unwrap();
        let crc = crc32(&bytes[block.start as usize + 4..block.header_end as usize]);
        bytes[block.start as usize..block.start as usize + 4]
            .copy_from_slice(&crc.to_le_bytes());
        fs::write(&archive, &bytes).unwrap();
        // Listing (next_entry) refuses the record itself,
        // before any key derivation is attempted.
        let mut ar =
            Archive::open_with_password(&archive, Some(PW.to_string())).unwrap();
        let err = ar.next_entry().unwrap_err();
        assert!(err.to_string().contains("KDF"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_data_cumulative_cap() {
        let dir = temp_dir("service-cap");
        // One small stored CMT block before a file entry.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(SIGNATURE);
        let mut main_body = Vec::new();
        crate::write_vint(&mut main_body, 0);
        bytes.extend_from_slice(&crate::rar5_block(1, 0, None, None, &main_body));
        let comment = b"hello comment";
        let mut body = Vec::new();
        crate::write_vint(&mut body, 0);
        crate::write_vint(&mut body, comment.len() as u64);
        crate::write_vint(&mut body, 0);
        crate::write_vint(
            &mut body,
            crate::rar5_compress::compression_info(0, 0, false),
        );
        crate::write_vint(&mut body, 1);
        crate::write_vint(&mut body, 3);
        body.extend_from_slice(b"CMT");
        bytes.extend_from_slice(&crate::rar5_block(
            3,
            0x0002,
            None,
            Some(comment.len() as u64),
            &body,
        ));
        bytes.extend_from_slice(comment);
        bytes.extend_from_slice(&crate::rar_end_volume_header(false));
        let archive = dir.join("cmt.rar");
        fs::write(&archive, &bytes).unwrap();
        // Under the cumulative cap the comment is captured.
        let mut ar = Archive::open(&archive).unwrap();
        assert!(ar.next_entry().unwrap().is_none());
        assert_eq!(ar.comment.as_deref(), Some("hello comment"));
        // With the budget already spent by earlier blocks,
        // one more comment block refuses instead of
        // materializing without limit during listing.
        let mut ar = Archive::open(&archive).unwrap();
        ar.service_bytes = 256 * 1024 * 1024;
        let err = ar.next_entry().unwrap_err();
        assert!(err.to_string().contains("service data"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn header_encrypted_large_header_roundtrip() {
        // A header near the size cap (large unknown extra
        // record) under header encryption: the whole
        // ciphertext is read and decrypted correctly.
        let dir = temp_dir("large-header");
        let mut record = Vec::new();
        crate::write_vint(&mut record, 99);
        record.extend_from_slice(&vec![0x5Au8; 1024 * 1024]);
        let mut extra = Vec::new();
        crate::write_vint(&mut extra, record.len() as u64);
        extra.extend_from_slice(&record);
        let plain = build_with_extra(&dir, &extra);
        let plain_bytes = fs::read(&plain).unwrap();
        // Rebuild as header-encrypted: encryption header,
        // then IV + ciphertext per plain block header. The
        // plain archive is main, file, end; walk it with
        // the service scanner to find block boundaries.
        let scan = crate::rar5_service::scan(&plain).unwrap();
        let (key, _, check) = crate::rar5_keys(PW, &SALT, KDF);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(SIGNATURE);
        let mut body = Vec::new();
        crate::write_vint(&mut body, 0);
        crate::write_vint(&mut body, 1);
        body.push(KDF);
        body.extend_from_slice(&SALT);
        body.extend_from_slice(&check);
        bytes.extend_from_slice(&crate::rar5_block(4, 0, None, None, &body));
        let mut iv_counter = 1u8;
        // The scan keeps the main header out of `blocks`;
        // it is encrypted like every other block header and
        // must come before the file block.
        {
            let header =
                &plain_bytes[scan.main.start as usize..scan.main.header_end as usize];
            let iv = [iv_counter; 16];
            iv_counter += 1;
            bytes.extend_from_slice(&iv);
            bytes.extend_from_slice(&crate::aes256_cbc_encrypt(&key, &iv, header));
        }
        for block in &scan.blocks {
            let header = &plain_bytes[block.start as usize..block.header_end as usize];
            let iv = [iv_counter; 16];
            iv_counter += 1;
            bytes.extend_from_slice(&iv);
            bytes.extend_from_slice(&crate::aes256_cbc_encrypt(&key, &iv, header));
            bytes.extend_from_slice(
                &plain_bytes[block.header_end as usize..block.data_end as usize],
            );
        }
        let iv = [iv_counter; 16];
        bytes.extend_from_slice(&iv);
        bytes.extend_from_slice(&crate::aes256_cbc_encrypt(
            &key,
            &iv,
            &crate::rar_end_volume_header(false),
        ));
        let archive = dir.join("hp-large.rar");
        fs::write(&archive, &bytes).unwrap();
        let mut ar =
            Archive::open_with_password(&archive, Some(PW.to_string())).unwrap();
        let entry = ar.next_entry().unwrap().unwrap();
        assert_eq!(entry.name_lossy(), "a.bin");
        let mut out = Vec::new();
        ar.extract_to(&entry, &mut out).unwrap();
        assert_eq!(out, b"payload");
        let _ = fs::remove_dir_all(&dir);
    }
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
    fn table_grammar_20_level_symbols() {
        // Block payload of an original-created RAR5 -m3 archive
        // (interop fixture rar5-m3, text.txt). Level alphabet is
        // 20 symbols: 0-15 literal lengths, 16/17 repeat previous,
        // 18/19 zero runs, nibble escape 15 = next nibble + 2
        // zero lengths. All four tables must parse complete.
        // (A 19-symbol renumbering parses this payload to the
        // same bit position and literals — the isomorphism that
        // hid the bug until random/audio tables desynced.)
        let hex = "24554333f65053a5556a9c6c6d91f821c70212fbc90893a0a51fa096ee86f865519ffde74e1ca7727a5329caec399cb19ebad637e1a5abc29e33d37da5efab1d7f9cbf79ef68779d29f6d2b95d7d65af996d5f7ace5beb9f6e2daa56ae32de55df8db9ab956dc7f800000001f19c8ff0000000011fe0000000023fc0000000047f8000000008ff0000000011fe0000000023fc0000000047f8000000008ff0000000011fe0000000023fc000000007f400";
        let payload: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut br = BitReader::new(&payload, payload.len() * 8);
        let tables = parse_tables(&mut br).unwrap();
        assert_eq!(br.bitpos, 318);
        assert!(tables.main.max_len > 0);
        assert!(tables.dist.max_len > 0);
        assert!(tables.align.max_len > 0);
        assert!(tables.length.max_len > 0);
        // First literal symbols spell the start of the text.
        let mut first = Vec::new();
        for _ in 0..5 {
            first.push(tables.main.decode(&mut br).unwrap() as u8);
        }
        assert_eq!(&first, b"alpha");
    }

    #[test]
    fn table_grammar_random_and_audio_blocks() {
        // Table headers of original-created blocks that the
        // 19-symbol reading desynced on (oversubscribed level
        // table): rar5-m3-solid random.bin block 0 and
        // rar5-audio-m5 tone.wav block 1. Both must parse to
        // Kraft-complete tables at the exact bit position.
        let cases: &[(&str, usize, [usize; 4])] = &[
            (
                "3052f2454f34333c7fdb3fe3551eed56242080e14d824788480a86952d39a115",
                214,
                [10, 3, 3, 0],
            ),
            (
                "4064533334466660456569a6b0b69e04d626d2693d9bac975b4575b217582eb635ec7a79536b03589a69b49b5963cbbbec177df9f7def027bef03a88b8b8834594502083ad4ea6674785885d206483240ea7168022041ff0e08f64cda4d63a6f",
                716,
                [14, 10, 7, 6],
            ),
        ];
        for (hex, bitpos, max_lens) in cases {
            let payload: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            let mut br = BitReader::new(&payload, payload.len() * 8);
            let tables = parse_tables(&mut br).unwrap();
            assert_eq!(br.bitpos, *bitpos);
            assert_eq!(
                [
                    tables.main.max_len as usize,
                    tables.dist.max_len as usize,
                    tables.align.max_len as usize,
                    tables.length.max_len as usize,
                ],
                *max_lens
            );
        }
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

#[cfg(test)]
mod vol_tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    const PW: &str = "volume password";
    const SALT: [u8; 16] = [9u8; 16];
    const KDF: u8 = 12;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustrar-rar5-vol-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn compressible(n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            out.extend_from_slice(b"multi volume solid chain data 0123456789 ");
        }
        out.truncate(n);
        out
    }

    fn compress_state(
        data: &[u8],
        method: u64,
        state: &mut crate::rar5_compress::EncoderState,
    ) -> Vec<u8> {
        let mut packed = Vec::new();
        let mut reader: &[u8] = data;
        crate::rar5_compress::compress_stream_state(
            &mut reader,
            &mut packed,
            method,
            128 * 1024,
            state,
        )
        .unwrap();
        packed
    }

    /// One entry to place, possibly split: packed data is cut
    /// into `cuts` portions (byte lengths, last takes the rest).
    struct Spec<'a> {
        name: &'a str,
        data: &'a [u8],
        packed: &'a [u8],
        method: u64,
        solid: bool,
        cuts: &'a [usize],
        encrypted: bool,
    }

    /// Hand-built volume set mirroring our volume writer:
    /// per volume signature + main header (volume flag, volume
    /// number field from part 2), repeated portion headers
    /// (split flags, packed-portion CRC on non-final parts,
    /// unpacked CRC on the final), end header more-volumes
    /// flag. Entries flow across volumes in order; a volume
    /// boundary falls at every portion cut and between entries
    /// when `break_between` is set. Returns first volume path.
    fn build_volumes(
        dir: &Path,
        stem: &str,
        specs: &[Spec],
        break_between: bool,
        header_encrypt: bool,
    ) -> PathBuf {
        let (key, hash_key, check) = crate::rar5_keys(PW, &SALT, KDF);
        // Flatten to (spec index, portion bytes, first, last).
        let mut portions: Vec<(usize, &[u8], bool, bool)> = Vec::new();
        for (i, spec) in specs.iter().enumerate() {
            let mut off = 0usize;
            let mut bounds: Vec<usize> = spec.cuts.to_vec();
            bounds.push(spec.packed.len() - off - spec.cuts.iter().sum::<usize>());
            let total = bounds.len();
            for (j, len) in bounds.into_iter().enumerate() {
                portions.push((i, &spec.packed[off..off + len], j == 0, j + 1 == total));
                off += len;
            }
        }
        // Group portions into volumes.
        let mut volumes: Vec<Vec<(usize, &[u8], bool, bool)>> = vec![Vec::new()];
        for (k, portion) in portions.iter().enumerate() {
            if k > 0 && (!portion.2 || break_between) {
                volumes.push(Vec::new());
            }
            volumes.last_mut().unwrap().push(*portion);
        }
        let solid_any = specs.iter().any(|s| s.solid);
        let nvol = volumes.len();
        for (v, vol_portions) in volumes.iter().enumerate() {
            let part = v + 1;
            let mut bytes = Vec::new();
            bytes.extend_from_slice(SIGNATURE);
            if header_encrypt {
                let mut body = Vec::new();
                crate::write_vint(&mut body, 0);
                crate::write_vint(&mut body, 1);
                body.push(KDF);
                body.extend_from_slice(&SALT);
                body.extend_from_slice(&check);
                bytes.extend_from_slice(&crate::rar5_block(4, 0, None, None, &body));
            }
            let mut iv_counter = (part * 16) as u8;
            let mut write_hdr = |bytes: &mut Vec<u8>, block: &[u8]| {
                if header_encrypt {
                    let iv = [iv_counter; 16];
                    iv_counter += 1;
                    bytes.extend_from_slice(&iv);
                    bytes.extend_from_slice(&crate::aes256_cbc_encrypt(&key, &iv, block));
                } else {
                    bytes.extend_from_slice(block);
                }
            };
            let mut main_body = Vec::new();
            let mut flags = 0x0001u64; // volume
            if solid_any {
                flags |= 0x0004;
            }
            if part > 1 {
                flags |= 0x0002;
            }
            crate::write_vint(&mut main_body, flags);
            if part > 1 {
                crate::write_vint(&mut main_body, (part - 1) as u64);
            }
            let main = crate::rar5_block(1, 0, None, None, &main_body);
            write_hdr(&mut bytes, &main);
            for (i, portion, first, last) in vol_portions {
                let spec = &specs[*i];
                // Extra records: encryption (when set) plus
                // a BLAKE2sp hash record on every portion —
                // packed-portion digest on non-final parts,
                // unpacked digest on the final, tweaked
                // variant for encrypted entries. This makes
                // every volume test exercise hash
                // verification too.
                let extra = {
                    let mut extra = Vec::new();
                    if spec.encrypted {
                        let mut record = Vec::new();
                        crate::write_vint(&mut record, 1);
                        crate::write_vint(&mut record, 0);
                        crate::write_vint(&mut record, 1 | 2);
                        record.push(KDF);
                        record.extend_from_slice(&SALT);
                        record.extend_from_slice(&[0xB0 + *i as u8; 16]);
                        record.extend_from_slice(&check);
                        crate::write_vint(&mut extra, record.len() as u64);
                        extra.extend_from_slice(&record);
                    }
                    let digest = if *last {
                        crate::rar5_service::blake2sp(spec.data)
                    } else {
                        crate::rar5_service::blake2sp(portion)
                    };
                    let digest = if spec.encrypted {
                        crate::tweak_blake2(&hash_key, &digest)
                    } else {
                        digest
                    };
                    let mut record = Vec::new();
                    crate::write_vint(&mut record, 2);
                    crate::write_vint(&mut record, 0);
                    record.extend_from_slice(&digest);
                    crate::write_vint(&mut extra, record.len() as u64);
                    extra.extend_from_slice(&record);
                    Some(extra)
                };
                let stored_crc = if *last {
                    let crc = crc32(spec.data);
                    if spec.encrypted {
                        crate::tweak_crc32(&hash_key, crc)
                    } else {
                        crc
                    }
                } else {
                    let crc = crc32(portion);
                    if spec.encrypted {
                        crate::tweak_crc32(&hash_key, crc)
                    } else {
                        crc
                    }
                };
                let mut body = Vec::new();
                crate::write_vint(&mut body, 0x0004);
                crate::write_vint(&mut body, spec.data.len() as u64);
                crate::write_vint(&mut body, 0o100644);
                body.extend_from_slice(&stored_crc.to_le_bytes());
                crate::write_vint(
                    &mut body,
                    crate::rar5_compress::compression_info(spec.method, 0, spec.solid),
                );
                crate::write_vint(&mut body, 1);
                crate::write_vint(&mut body, spec.name.len() as u64);
                body.extend_from_slice(spec.name.as_bytes());
                let mut hflags = 0x0002u64;
                if !first {
                    hflags |= 0x0008;
                }
                if !last {
                    hflags |= 0x0010;
                }
                if extra.is_some() {
                    hflags |= 0x0001;
                }
                let header = crate::rar5_block(
                    2,
                    hflags,
                    extra.as_deref(),
                    Some(portion.len() as u64),
                    &body,
                );
                write_hdr(&mut bytes, &header);
                bytes.extend_from_slice(portion);
            }
            let end = crate::rar_end_volume_header(part < nvol);
            write_hdr(&mut bytes, &end);
            fs::write(dir.join(format!("{stem}.part{part}.rar")), &bytes).unwrap();
        }
        dir.join(format!("{stem}.part1.rar"))
    }

    fn extract_all(first: &Path, pw: Option<&str>) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut ar =
            Archive::open_with_password(first, pw.map(str::to_string))?;
        let mut out = Vec::new();
        while let Some(e) = ar.next_entry()? {
            let mut buf = Vec::new();
            ar.extract_to(&e, &mut buf)?;
            out.push((e.name_lossy(), buf));
        }
        Ok(out)
    }

    #[test]
    fn split_store_and_compressed_across_volumes() {
        let dir = temp_dir("split-basic");
        let stored = compressible(50_000);
        let data = compressible(200_000);
        let mut state = crate::rar5_compress::EncoderState::new();
        let packed = compress_state(&data, 3, &mut state);
        let third = packed.len() / 3;
        let first = build_volumes(
            &dir,
            "set",
            &[
                Spec {
                    name: "stored.bin",
                    data: &stored,
                    packed: &stored,
                    method: 0,
                    solid: false,
                    cuts: &[10_000, 25_000],
                    encrypted: false,
                },
                Spec {
                    name: "packed.bin",
                    data: &data,
                    packed: &packed,
                    method: 3,
                    solid: false,
                    cuts: &[third, third],
                    encrypted: false,
                },
            ],
            false,
            false,
        );
        let got = extract_all(&first, None).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].1, stored);
        assert_eq!(got[1].1, data);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_entry_with_qo_service_before_end_header() {
        // Interop rar5-vol / rar5-solid-vol / rar5-henc-vol:
        // the original writes the volume's QO service block
        // after a split entry's portion and before the end
        // header, then zero padding to the volume size. That
        // layout must resolve, not error with "split entry
        // portion not followed by end header".
        let dir = temp_dir("split-qo");
        let data = compressible(120_000);
        let tail = compressible(5_000);
        let mut state = crate::rar5_compress::EncoderState::new();
        let packed = compress_state(&data, 3, &mut state);
        let first = build_volumes(
            &dir,
            "qo",
            &[
                Spec {
                    name: "packed.bin",
                    data: &data,
                    packed: &packed,
                    method: 3,
                    solid: false,
                    cuts: &[packed.len() / 2],
                    encrypted: false,
                },
                Spec {
                    name: "tail.bin",
                    data: &tail,
                    packed: &tail,
                    method: 0,
                    solid: false,
                    cuts: &[],
                    encrypted: false,
                },
            ],
            false,
            false,
        );
        // Splice a QO service block into part 1 just before
        // its end header, plus 8 zero padding bytes after it.
        let qo_data = [0xA5u8; 55];
        let mut qo_body = Vec::new();
        crate::write_vint(&mut qo_body, 0); // file flags
        crate::write_vint(&mut qo_body, qo_data.len() as u64);
        crate::write_vint(&mut qo_body, 0); // attributes
        crate::write_vint(&mut qo_body, 0); // compression info
        crate::write_vint(&mut qo_body, 0); // host OS
        crate::write_vint(&mut qo_body, 2);
        qo_body.extend_from_slice(b"QO");
        let mut qo = crate::rar5_block(
            3,
            0x0006, // data area + skip if unknown, as written
            None,
            Some(qo_data.len() as u64),
            &qo_body,
        );
        qo.extend_from_slice(&qo_data);
        let end = crate::rar_end_volume_header(true);
        let mut part1 = fs::read(&first).unwrap();
        assert!(part1.ends_with(&end[..]));
        part1.truncate(part1.len() - end.len());
        part1.extend_from_slice(&qo);
        part1.extend_from_slice(&end);
        part1.extend_from_slice(&[0u8; 8]);
        fs::write(&first, &part1).unwrap();

        let got = extract_all(&first, None).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].1, data);
        assert_eq!(got[1].1, tail);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn whole_entries_per_volume_and_solid_across_volumes() {
        let dir = temp_dir("solid-vol");
        let first_data = compressible(80_000);
        let mut second_data = first_data.clone();
        second_data.extend_from_slice(b"solid tail across volumes");
        let mut state = crate::rar5_compress::EncoderState::new();
        state.solid_chain = true;
        let packed1 = compress_state(&first_data, 3, &mut state);
        let packed2 = compress_state(&second_data, 3, &mut state);
        // Entry 1 whole in volume 1, entry 2 (solid) split
        // across volumes 2-3: dictionary must persist.
        let first = build_volumes(
            &dir,
            "solid",
            &[
                Spec {
                    name: "one.txt",
                    data: &first_data,
                    packed: &packed1,
                    method: 3,
                    solid: false,
                    cuts: &[],
                    encrypted: false,
                },
                Spec {
                    name: "two.txt",
                    data: &second_data,
                    packed: &packed2,
                    method: 3,
                    solid: true,
                    cuts: &[packed2.len() / 2],
                    encrypted: false,
                },
            ],
            true,
            false,
        );
        let got = extract_all(&first, None).unwrap();
        assert_eq!(got[0].1, first_data);
        assert_eq!(got[1].1, second_data);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encrypted_and_header_encrypted_volumes() {
        let dir = temp_dir("enc-vol");
        let data = compressible(60_000);
        let mut state = crate::rar5_compress::EncoderState::new();
        let plain = compress_state(&data, 3, &mut state);
        let (key, _, _) = crate::rar5_keys(PW, &SALT, KDF);
        let cipher = crate::aes256_cbc_encrypt(&key, &[0xB0; 16], &plain);
        // Split mid-ciphertext at a non-block boundary: the CBC
        // stream is continuous across portions.
        let cut = cipher.len() / 2 + 3;
        let first = build_volumes(
            &dir,
            "enc",
            &[Spec {
                name: "secret.bin",
                data: &data,
                packed: &cipher,
                method: 3,
                solid: false,
                cuts: &[cut],
                encrypted: true,
            }],
            false,
            true,
        );
        let got = extract_all(&first, Some(PW)).unwrap();
        assert_eq!(got[0].1, data);
        // Wrong password fails at the first volume's
        // encryption header check.
        let err = extract_all(&first, Some("nope")).unwrap_err();
        assert_eq!(crate::exit_code_for(&err), 11, "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_wrong_and_later_volume_errors() {
        let dir = temp_dir("missing");
        let data = compressible(30_000);
        let first = build_volumes(
            &dir,
            "gone",
            &[Spec {
                name: "a.bin",
                data: &data,
                packed: &data,
                method: 0,
                solid: false,
                cuts: &[10_000, 10_000],
                encrypted: false,
            }],
            false,
            false,
        );
        // Opening part 2 directly names the first volume.
        let err = extract_all(&dir.join("gone.part2.rar"), None).unwrap_err();
        assert!(err.to_string().contains("gone.part1.rar"), "{err}");
        // Missing middle volume names the expected file; a
        // .rev beside the set is mentioned.
        fs::remove_file(dir.join("gone.part2.rar")).unwrap();
        fs::write(dir.join("gone.part1.rev"), b"rev").unwrap();
        let err = extract_all(&first, None).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("missing volume"), "{msg}");
        assert!(msg.contains("gone.part2.rar"), "{msg}");
        assert!(msg.contains(".rev"), "{msg}");
        assert_eq!(crate::exit_code_for(&err), 13, "{msg}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_portion_crc_errors() {
        let dir = temp_dir("portion-crc");
        let data = compressible(30_000);
        let first = build_volumes(
            &dir,
            "bad",
            &[Spec {
                name: "a.bin",
                data: &data,
                packed: &data,
                method: 0,
                solid: false,
                cuts: &[10_000],
                encrypted: false,
            }],
            false,
            false,
        );
        // Flip a byte inside volume 1's portion data.
        let part1 = dir.join("bad.part1.rar");
        let mut bytes = fs::read(&part1).unwrap();
        let pos = bytes.len() - 5_000;
        bytes[pos] ^= 0xff;
        fs::write(&part1, &bytes).unwrap();
        let err = extract_all(&first, None).unwrap_err();
        assert!(err.to_string().contains("CRC"), "{err}");
        assert_eq!(crate::exit_code_for(&err), 3, "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- BLAKE2sp, redirection, SFX ----

    fn extra_record(rec_type: u64, fields: &[u8]) -> Vec<u8> {
        let mut record = Vec::new();
        crate::write_vint(&mut record, rec_type);
        record.extend_from_slice(fields);
        let mut extra = Vec::new();
        crate::write_vint(&mut extra, record.len() as u64);
        extra.extend_from_slice(&record);
        extra
    }

    fn build_with_extra(
        dir: &Path,
        name: &str,
        data: &[u8],
        extra: Option<Vec<u8>>,
    ) -> PathBuf {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(SIGNATURE);
        let mut main_body = Vec::new();
        crate::write_vint(&mut main_body, 0);
        bytes.extend_from_slice(&crate::rar5_block(1, 0, None, None, &main_body));
        let mut body = Vec::new();
        crate::write_vint(&mut body, 0x0004);
        crate::write_vint(&mut body, data.len() as u64);
        crate::write_vint(&mut body, 0o100644);
        body.extend_from_slice(&crc32(data).to_le_bytes());
        crate::write_vint(
            &mut body,
            crate::rar5_compress::compression_info(0, 0, false),
        );
        crate::write_vint(&mut body, 1);
        crate::write_vint(&mut body, name.len() as u64);
        body.extend_from_slice(name.as_bytes());
        let hflags = if extra.is_some() { 0x0003 } else { 0x0002 };
        bytes.extend_from_slice(&crate::rar5_block(
            2,
            hflags,
            extra.as_deref(),
            Some(data.len() as u64),
            &body,
        ));
        bytes.extend_from_slice(data);
        bytes.extend_from_slice(&crate::rar_end_volume_header(false));
        let archive = dir.join("extra.rar");
        fs::write(&archive, &bytes).unwrap();
        archive
    }

    #[test]
    fn blake2sp_verified_store() {
        let dir = temp_dir("blake-store");
        let data = compressible(10_000);
        let mut fields = Vec::new();
        crate::write_vint(&mut fields, 0);
        fields.extend_from_slice(&crate::rar5_service::blake2sp(&data));
        let archive = build_with_extra(&dir, "a.bin", &data, Some(extra_record(2, &fields)));
        let got = extract_all(&archive, None).unwrap();
        assert_eq!(got[0].1, data);
        // Wrong digest with correct CRC: BLAKE2 failure.
        let mut fields = Vec::new();
        crate::write_vint(&mut fields, 0);
        fields.extend_from_slice(&[0u8; 32]);
        let archive = build_with_extra(&dir, "a.bin", &data, Some(extra_record(2, &fields)));
        let err = extract_all(&archive, None).unwrap_err();
        assert!(err.to_string().contains("BLAKE2"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redirection_records_all_kinds() {
        let dir = temp_dir("redir");
        for kind in 1..=5u64 {
            let mut fields = Vec::new();
            crate::write_vint(&mut fields, kind);
            crate::write_vint(&mut fields, 0);
            crate::write_vint(&mut fields, 6);
            fields.extend_from_slice(b"target");
            let archive =
                build_with_extra(&dir, "link", &[], Some(extra_record(5, &fields)));
            let mut ar = Archive::open(&archive).unwrap();
            let entry = ar.next_entry().unwrap().unwrap();
            let redir = entry.redirection.as_ref().unwrap();
            assert_eq!(redir.kind, kind);
            assert_eq!(redir.target, "target");
            let mut buf = Vec::new();
            assert_eq!(ar.extract_to(&entry, &mut buf).unwrap(), 0);
            assert!(buf.is_empty());
        }
        // Invalid kind is an explicit error, never a skip.
        let mut fields = Vec::new();
        crate::write_vint(&mut fields, 9);
        crate::write_vint(&mut fields, 0);
        crate::write_vint(&mut fields, 6);
        fields.extend_from_slice(b"target");
        let archive = build_with_extra(&dir, "link", &[], Some(extra_record(5, &fields)));
        let mut ar = Archive::open(&archive).unwrap();
        let entry = ar.next_entry().unwrap().unwrap();
        let mut buf = Vec::new();
        assert!(ar.extract_to(&entry, &mut buf).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sfx_prefix_offset_open() {
        let dir = temp_dir("sfx");
        let data = compressible(5_000);
        let archive = build_with_extra(&dir, "a.bin", &data, None);
        let plain = fs::read(&archive).unwrap();
        let mut sfx = b"MZ-stub-bytes".to_vec();
        let offset = sfx.len() as u64;
        sfx.extend_from_slice(&plain);
        let sfx_path = dir.join("sfx.exe");
        fs::write(&sfx_path, &sfx).unwrap();
        assert!(is_rar5_at(&sfx_path, offset));
        assert!(!is_rar5(&sfx_path));
        let mut ar = Archive::open_at_offset(&sfx_path, None, offset).unwrap();
        let entry = ar.next_entry().unwrap().unwrap();
        let mut buf = Vec::new();
        ar.extract_to(&entry, &mut buf).unwrap();
        assert_eq!(buf, data);
        let _ = fs::remove_dir_all(&dir);
    }
}
