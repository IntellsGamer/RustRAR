//! Native RAR5 decoder, batch 1: container parsing, listing
//! metadata, and store-method (method 0) extraction.
//!
//! Clean-room basis: our own encoder (`create_rar5`,
//! `rar5_compress`), the published RAR5 format layout, and
//! observed behavior. No UnRAR source was read for this module.
//!
//! Scope limits (explicit errors, never wrong bytes):
//! - Compressed methods 1-5: not yet (batch 2, LZ decoder).
//! - Encrypted entries / header encryption: not yet (batch 3).
//! - Split/volume continuation: not yet (batch 4).
//! - BLAKE2sp checksum verification: digest is surfaced on the
//!   entry but not yet verified (CRC32 is verified).
//!
//! Wiring: only used when `RUSTRAR_NATIVE_DECODE=1`; the default
//! extraction path is unchanged.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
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

    /// Extract a store-method entry to `out`, verifying CRC32
    /// when present. Returns bytes written. On checksum failure
    /// the caller must discard whatever was written (partial
    /// file policy is the caller's, matching existing extract).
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
        if entry.method != 0 {
            return Err(bad(format!(
                "unsupported compression method {} in native decoder yet (bad archive)",
                entry.method
            )));
        }
        if entry.is_dir {
            return Ok(0);
        }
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

    /// Verify a store-method entry without writing it out.
    pub fn test_entry(&mut self, entry: &Entry) -> io::Result<()> {
        let mut sink = io::sink();
        self.extract_to(entry, &mut sink)?;
        Ok(())
    }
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
