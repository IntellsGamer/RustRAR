//! RAR5 recovery volumes (.rev), clean-room from the published format
//! description at fileformats.org/data/archive/rar/rar5/ :
//! mark "Rar!\x1aRev", header CRC32, header size, version 1,
//! DataCount/RecCount/RecNum u16 LE, data-area CRC32, then per volume
//! size u64 + CRC32. Data area is L = largest volume size rounded up
//! to even, holding 16-bit LE words: word c of recovery volume r is
//! sum_j word_c(volume j, zero-padded) * inv((r+DataCount) xor j)
//! in GF(2^16) with polynomial 0x1100B. Naming: stem.partN.rev.
//! Non-RAR sets keep RustRAR's own RUSTAR-REV1 format in main.rs;
//! this module only handles .rar volume sets, matching the original.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::{
    bad, check_cancel, crc32, crc32_update, file_crc32, force,
    install_staged_set, read_exact_at, remove_staged_file_id,
    rename_damaged_volumes_bad, rollback_damaged_volumes_bad,
    sibling_temp_file, stable_file_identity,
};

const MARK: &[u8; 8] = b"Rar!\x1aRev";

fn gf_mul(mut a: u16, mut b: u16) -> u16 {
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

fn gf_inv(a: u16) -> u16 {
    // a^(2^16-2) by square-and-multiply; a != 0 for all coefficients
    // because RecNum >= DataCount > j, so RecNum xor j != 0.
    let mut result: u16 = 1;
    let mut base = a;
    let mut exp: u32 = 65534;
    while exp != 0 {
        if exp & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

fn coeff(rec_num: usize, j: usize) -> u16 {
    gf_inv((rec_num ^ j) as u16)
}

pub fn is_rar_set(volumes: &[PathBuf]) -> bool {
    // stem.partN.rar, stem.rar, split naming stem.rar.001,
    // old naming stem.rar + stem.r00..., and an SFX first
    // volume (stem.part1.exe, or a renamed stem.exe heading a
    // multi-volume set).
    !volumes.is_empty()
        && volumes.iter().enumerate().all(|(i, v)| {
            v.file_name()
                .map(|n| {
                    let n = n.to_string_lossy().to_lowercase();
                    let old_part = i > 0
                        && n.rsplit_once(".r").is_some_and(|(_, d)| {
                            d.len() >= 2 && d.bytes().all(|b| b.is_ascii_digit())
                        });
                    n.ends_with(".rar")
                        || (i == 0 && n.ends_with(".part1.exe"))
                        || (i == 0 && volumes.len() > 1 && n.ends_with(".exe"))
                        || old_part
                        || n.rsplit_once(".rar.").is_some_and(|(_, d)| {
                            !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
                        })
                })
                .unwrap_or(false)
        })
}

/// Number padding width consistent with a set of volume
/// markers, or None when no single width explains them.
/// A width explains a marker when zero-padding the number
/// to that width reproduces its digits exactly, so a
/// two-digit set widening naturally at volume 100
/// (part01 .. part99, part100) is one width, while part1
/// beside part02 is none. The smallest explaining width
/// wins: part10 alone is unpadded, part01 alone is width
/// two. Validation and name generation share this rule so
/// they cannot diverge on sets with ten or more volumes.
fn volume_number_width(markers: &[(u32, &str)]) -> Option<usize> {
    if markers.is_empty() {
        return Some(1);
    }
    let max_len = markers.iter().map(|(_, digits)| digits.len()).max()?;
    (1..=max_len).find(|&width| {
        markers
            .iter()
            .all(|(number, digits)| format!("{number:0width$}") == *digits)
    })
}

fn rev_name(dir: &Path, stem: &str, r: usize, width: usize) -> PathBuf {
    dir.join(format!("{stem}.part{:0width$}.rev", r + 1))
}

/// Recovery-volume number width matching the volume set:
/// part01.rar volumes get part01.rev, unpadded volumes
/// (and old/split naming, which carries no part number)
/// get part1.rev.
fn rev_width(stem: &str, volumes: &[PathBuf]) -> usize {
    let stem_l = stem.to_lowercase();
    let mut markers: Vec<(u32, String)> = Vec::new();
    for volume in volumes {
        let Some(name) = volume.file_name().map(|n| n.to_string_lossy().to_lowercase()) else {
            continue;
        };
        if let Some(digits) = name
            .strip_prefix(&format!("{stem_l}.part"))
            .and_then(|rest| rest.strip_suffix(".rar").or_else(|| rest.strip_suffix(".exe")))
            .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        {
            if let Ok(number) = digits.parse::<u32>() {
                markers.push((number, digits.to_string()));
            }
        }
    }
    let refs: Vec<(u32, &str)> = markers
        .iter()
        .map(|(number, digits)| (*number, digits.as_str()))
        .collect();
    volume_number_width(&refs).unwrap_or(1)
}

/// Create the recovery set; returns the created paths.
pub fn create(
    dir: &Path,
    stem: &str,
    volumes: &[PathBuf],
    sizes: &[u64],
    count: u32,
) -> io::Result<Vec<PathBuf>> {
    let data_count = volumes.len();
    if data_count == 0
        || data_count > 10000
        || count == 0
        || count > 100
        || data_count + count as usize > 10100
    {
        return Err(bad(
            "too many volumes for RAR5 recovery volumes (data <= 10000, recovery <= 100)",
        ));
    }
    let largest = sizes.iter().copied().max().unwrap_or(0);
    let area = largest
        .checked_add(largest & 1)
        .ok_or_else(|| bad("volume too large for RAR5 recovery volumes"))?;
    let width = rev_width(stem, volumes);
    for r in 0..count as usize {
        let out = rev_name(dir, stem, r, width);
        if fs::symlink_metadata(&out).is_ok() && !force() {
            return Err(bad(&format!("{} already exists (use -y to overwrite)", out.display())));
        }
    }
    let mut vol_crcs = Vec::new();
    for v in volumes {
        vol_crcs.push(file_crc32(v)?);
    }
    let anchor = rev_name(dir, stem, 0, width);
    let (tmp_path, tmp_file) = sibling_temp_file(&anchor)?;
    let tmp_id = stable_file_identity(&tmp_path);
    drop(tmp_file);
    let mut tmp = OpenOptions::new().read(true).write(true).open(&tmp_path)?;
    // Stage every recovery volume, rename the set into place
    // only when all are complete (no half-written set on
    // failure, previous set untouched).
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut stage_ids: Vec<Option<(u64, u64)>> = Vec::new();
    let result = (|| -> io::Result<()> {
        let mut vol_files: Vec<File> =
            volumes.iter().map(File::open).collect::<io::Result<Vec<_>>>()?;
        let mut chunk = vec![0u8; 256 * 1024];
        let mut parity = vec![0u8; 256 * 1024];
        for r in 0..count as usize {
            check_cancel()?;
            let rec_num = data_count + r;
            tmp.set_len(0)?;
            tmp.seek(SeekFrom::Start(0))?;
            let mut crc_state = 0xFFFF_FFFFu32;
            let mut offset = 0u64;
            while offset < area {
                check_cancel()?;
                let want = ((area - offset).min(parity.len() as u64)) as usize;
                parity[..want].fill(0);
                for (j, vf) in vol_files.iter_mut().enumerate() {
                    if offset >= sizes[j] {
                        continue;
                    }
                    let n = ((sizes[j] - offset).min(want as u64)) as usize;
                    chunk[..want].fill(0);
                    read_exact_at(vf, offset, &mut chunk[..n])?;
                    // Odd tail byte pairs with a zero high byte: chunk
                    // beyond n is zero from the fill when n is odd and
                    // want > n; when want == n odd cannot happen
                    // because area is even and chunks are even except
                    // possibly the last, which ends at even area.
                    let c = coeff(rec_num, j);
                    let words = want / 2;
                    for w in 0..words {
                        let word = u16::from_le_bytes([chunk[2 * w], chunk[2 * w + 1]]);
                        if word != 0 {
                            let cur =
                                u16::from_le_bytes([parity[2 * w], parity[2 * w + 1]]);
                            let v = cur ^ gf_mul(c, word);
                            parity[2 * w..2 * w + 2].copy_from_slice(&v.to_le_bytes());
                        }
                    }
                }
                crc_state = crc32_update(crc_state, &parity[..want]);
                tmp.write_all(&parity[..want])?;
                offset += want as u64;
            }
            tmp.flush()?;
            let header_size = 11 + 12 * data_count;
            let mut header = Vec::with_capacity(header_size);
            header.push(1u8);
            header.extend_from_slice(&(data_count as u16).to_le_bytes());
            header.extend_from_slice(&(count as u16).to_le_bytes());
            header.extend_from_slice(&(rec_num as u16).to_le_bytes());
            header.extend_from_slice(&(crc_state ^ 0xFFFF_FFFF).to_le_bytes());
            for (i, &size) in sizes.iter().enumerate() {
                header.extend_from_slice(&size.to_le_bytes());
                header.extend_from_slice(&vol_crcs[i].to_le_bytes());
            }
            debug_assert_eq!(header.len(), header_size);
            let mut crc_input = Vec::with_capacity(4 + header.len());
            crc_input.extend_from_slice(&(header_size as u32).to_le_bytes());
            crc_input.extend_from_slice(&header);
            let out = rev_name(dir, stem, r, width);
            let (stage, stage_file) = sibling_temp_file(&out)?;
            let stage_id = stable_file_identity(&stage);
            let write_result = (|| -> io::Result<()> {
                let mut f = io::BufWriter::new(stage_file);
                f.write_all(MARK)?;
                f.write_all(&crc32(&crc_input).to_le_bytes())?;
                f.write_all(&(header_size as u32).to_le_bytes())?;
                f.write_all(&header)?;
                tmp.seek(SeekFrom::Start(0))?;
                crate::copy_cancel(&mut Read::by_ref(&mut tmp).take(area), &mut f)?;
                f.flush()?;
                f.get_ref().sync_all()
            })();
            if let Err(e) = write_result {
                let _ = remove_staged_file_id(&stage, stage_id);
                return Err(e);
            }
            staged.push((stage, out));
            stage_ids.push(stage_id);
        }
        Ok(())
    })();
    let _ = remove_staged_file_id(&tmp_path, tmp_id);
    if let Err(e) = result {
        for ((stage, _), stage_id) in staged.iter().zip(&stage_ids) {
            let _ = remove_staged_file_id(stage, *stage_id);
        }
        return Err(e);
    }
    install_staged_set(&staged)?;
    for (_, out) in &staged {
        println!("created recovery volume {}", out.display());
    }
    println!(
        "{count} recovery volume(s) for {data_count} volume(s); rc can rebuild up to {count} missing volume(s)"
    );
    Ok(staged.into_iter().map(|(_, out)| out).collect())
}

#[derive(Debug)]
struct RarRev {
    rec_num: usize,
    data_count: usize,
    #[allow(dead_code)]
    rec_count: usize,
    sizes: Vec<u64>,
    vol_crcs: Vec<u32>,
    area: u64,
    path: PathBuf,
    data_off: u64,
}

/// Strict RAR5 recovery-volume parse: checked caps (data
/// volumes <= 10000, recovery volumes <= 100, total
/// <= 10100), checked data-area size, header and data CRCs,
/// and a filename whose part number equals the recovery
/// index. Garbage is a named error.
fn parse_strict(path: &Path) -> Result<RarRev, String> {
    let garbage = |why: &str| -> String {
        format!(
            "{} is not a readable recovery volume ({why})",
            path.display()
        )
    };
    let mut file = File::open(path).map_err(|e| garbage(&format!("cannot open: {e}")))?;
    let file_len = file
        .metadata()
        .map_err(|e| garbage(&format!("cannot inspect: {e}")))?
        .len();
    if file_len < 16 {
        return Err(garbage("truncated header"));
    }
    let mut head = [0u8; 16];
    file.read_exact(&mut head)
        .map_err(|e| garbage(&format!("cannot read header: {e}")))?;
    if &head[..8] != MARK {
        return Err(garbage("bad RAR5 recovery mark"));
    }
    let header_crc = u32::from_le_bytes(head[8..12].try_into().unwrap());
    let header_size = u32::from_le_bytes(head[12..16].try_into().unwrap()) as usize;
    if header_size < 11 || (header_size - 11) % 12 != 0 {
        return Err(garbage("bad header size"));
    }
    let data_count = (header_size - 11) / 12;
    if data_count == 0 || data_count > 10000 {
        return Err(garbage("data volume count outside 1-10000"));
    }
    if 16u64.checked_add(header_size as u64).is_none_or(|end| end > file_len) {
        return Err(garbage("header past end of file"));
    }
    let mut header = vec![0u8; header_size];
    file.read_exact(&mut header)
        .map_err(|e| garbage(&format!("cannot read header: {e}")))?;
    let mut crc_input = Vec::with_capacity(4 + header_size);
    crc_input.extend_from_slice(&head[12..16]);
    crc_input.extend_from_slice(&header);
    if crc32(&crc_input) != header_crc {
        return Err(garbage("header CRC mismatch"));
    }
    if header[0] != 1 {
        return Err(garbage("unsupported recovery volume version"));
    }
    let dc = u16::from_le_bytes(header[1..3].try_into().unwrap()) as usize;
    let rec_count = u16::from_le_bytes(header[3..5].try_into().unwrap()) as usize;
    let rec_num = u16::from_le_bytes(header[5..7].try_into().unwrap()) as usize;
    let data_crc = u32::from_le_bytes(header[7..11].try_into().unwrap());
    if dc != data_count {
        return Err(garbage("data count does not match the header size"));
    }
    if rec_count == 0 || rec_count > 100 || dc + rec_count > 10100 {
        return Err(garbage("recovery count outside 1-100"));
    }
    if rec_num < dc || rec_num >= dc + rec_count {
        return Err(garbage("recovery number outside the recovery count"));
    }
    // Strict filename: stem.part<N>.rev with
    // N = rec_num - data_count + 1 (the recovery index).
    let rec_index = rec_num - dc + 1;
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower = fname.to_lowercase();
    let name_ok = lower.rsplit_once(".part").is_some_and(|(stem, rest)| {
        !stem.is_empty()
            && rest
                .strip_suffix(".rev")
                .is_some_and(|d| {
                    !d.is_empty()
                        && d.bytes().all(|b| b.is_ascii_digit())
                        && d.parse::<usize>() == Ok(rec_index)
                })
    });
    if !name_ok {
        return Err(garbage(&format!(
            "filename does not match recovery index {rec_index} (expected stem.part{rec_index}.rev)"
        )));
    }
    let mut sizes = Vec::new();
    let mut vol_crcs = Vec::new();
    for i in 0..data_count {
        let off = 11 + 12 * i;
        sizes.push(u64::from_le_bytes(header[off..off + 8].try_into().unwrap()));
        vol_crcs.push(u32::from_le_bytes(
            header[off + 8..off + 12].try_into().unwrap(),
        ));
    }
    let largest = sizes.iter().copied().max().unwrap_or(0);
    if largest == 0 {
        return Err(garbage("all data volumes are empty"));
    }
    let area = largest
        .checked_add(largest & 1)
        .ok_or_else(|| garbage("data area size overflow"))?;
    let data_off = 16 + header_size as u64;
    if file_len.checked_sub(data_off) != Some(area) {
        return Err(garbage("data area size does not match the header"));
    }
    // Data-area CRC, streamed.
    let mut state = 0xFFFF_FFFFu32;
    let mut pos = data_off;
    let mut buf = vec![0u8; 256 * 1024];
    while pos < file_len {
        if crate::cancel_requested() {
            return Err(garbage("cancelled while verifying data area"));
        }
        let want = ((file_len - pos).min(buf.len() as u64)) as usize;
        read_exact_at(&mut file, pos, &mut buf[..want])
            .map_err(|e| garbage(&format!("cannot read data area: {e}")))?;
        state = crc32_update(state, &buf[..want]);
        pos += want as u64;
    }
    if state ^ 0xFFFF_FFFF != data_crc {
        return Err(garbage("data area CRC mismatch"));
    }
    Ok(RarRev {
        rec_num,
        data_count,
        rec_count,
        sizes,
        vol_crcs,
        area,
        path: path.to_path_buf(),
        data_off,
    })
}

/// Validated recovery volume, when the file is one.
fn parse(path: &Path) -> Option<RarRev> {
    parse_strict(path).ok()
}

/// Sizes/CRCs recorded in a RAR5 recovery volume, when the
/// file parses as one. Lets callers tell a stale recovery
/// volume for the current set from an unrelated one.
pub fn rev_file_info(path: &Path) -> Option<(Vec<u64>, Vec<u32>)> {
    parse(path).map(|info| (info.sizes, info.vol_crcs))
}

/// Validate the naming markers around a set before choosing
/// a scheme: competing schemes (part vs old vs split),
/// duplicate numbers, part0 or out-of-range markers, mixed
/// padding, competing first-volume forms, and unreadable
/// marker files all refuse. The hint is a marker too, and
/// a volume-like hint must end up naming a volume of the
/// generated set: a hint that is present is a survivor, a
/// hint used as the sole scheme signal must be the missing
/// volume it names.
fn validate_volume_naming(
    dir: &Path,
    stem: &str,
    data_count: usize,
    hint: Option<&str>,
) -> Result<(), String> {
    let scan_dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let rd = fs::read_dir(scan_dir).map_err(|e| {
        format!(
            "cannot inspect sibling volumes in {}: {e}",
            scan_dir.display()
        )
    })?;
    let stem_l = stem.to_lowercase();
    // (scheme, number, digits, name, present)
    let mut markers: Vec<(&str, u32, String, String, bool)> = Vec::new();
    // (name, present): a missing plain first volume named by
    // the hint is the renamed first volume to rebuild, not a
    // duplicate beside the later parts.
    let mut first_forms: Vec<(String, bool)> = Vec::new();
    let mut classify = |name: &str,
                        present: bool,
                        markers: &mut Vec<(&str, u32, String, String, bool)>,
                        first_forms: &mut Vec<(String, bool)>|
     -> Result<(), String> {
        let lower = name.to_lowercase();
        if lower == format!("{stem_l}.rar") || lower == format!("{stem_l}.exe") {
            first_forms.push((lower, present));
            return Ok(());
        }
        let mut push = |scheme: &'static str,
                        digits: &str,
                        number: u32,
                        markers: &mut Vec<(&str, u32, String, String, bool)>| {
            markers.push((scheme, number, digits.to_string(), name.to_string(), present));
        };
        if let Some(digits) = lower
            .strip_prefix(&format!("{stem_l}.part"))
            .and_then(|rest| rest.strip_suffix(".rar").or_else(|| rest.strip_suffix(".exe")))
            .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        {
            let number = digits
                .parse::<u32>()
                .map_err(|_| format!("invalid volume name {name}"))?;
            push("part naming", digits, number, markers);
        } else if let Some(digits) = lower
            .strip_prefix(&format!("{stem_l}.rar."))
            .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        {
            let number = digits
                .parse::<u32>()
                .map_err(|_| format!("invalid volume name {name}"))?;
            push("split naming", digits, number, markers);
        } else if let Some(digits) = lower
            .strip_prefix(&format!("{stem_l}.r"))
            .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        {
            if digits.len() < 2 {
                return Err(format!("invalid volume name {name}"));
            }
            let parsed = digits
                .parse::<u32>()
                .map_err(|_| format!("invalid volume name {name}"))?;
            // Old naming pads to two digits and widens
            // naturally past .r99 when reading; .r000 is a
            // padding variant of .r00, not another volume
            // name. A number too large to offset is invalid,
            // never a wrapped volume number.
            if digits.len() != format!("{parsed:02}").len() {
                return Err(format!("invalid volume name {name}"));
            }
            let number = parsed
                .checked_add(2)
                .ok_or_else(|| format!("invalid volume name {name}"))?;
            push("old naming", digits, number, markers);
        }
        Ok(())
    };
    let mut sibling_names: Vec<String> = Vec::new();
    for entry in rd {
        let entry =
            entry.map_err(|e| format!("cannot inspect a sibling volume: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        sibling_names.push(name.clone());
        let before = markers.len() + first_forms.len();
        classify(&name, true, &mut markers, &mut first_forms)?;
        if markers.len() + first_forms.len() > before {
            match fs::symlink_metadata(entry.path()) {
                Ok(m) if m.is_file() && !m.file_type().is_symlink() => {}
                _ => {
                    return Err(format!(
                        "sibling volume {name} is unreadable or not a regular file"
                    ))
                }
            }
        }
    }
    // The hint counts as a marker; when it is not among the
    // siblings it must be the missing volume it names.
    let hint_present = hint.is_some_and(|h| {
        sibling_names.iter().any(|s| s.eq_ignore_ascii_case(h))
    });
    if let Some(h) = hint {
        if !hint_present {
            classify(h, false, &mut markers, &mut first_forms)?;
        }
    }
    let schemes: Vec<&str> = {
        let mut seen: Vec<&str> = Vec::new();
        for (scheme, _, _, _, _) in &markers {
            if !seen.contains(scheme) {
                seen.push(scheme);
            }
        }
        seen
    };
    if schemes.len() > 1 {
        return Err(format!(
            "competing volume naming schemes for {stem} ({}); cannot tell which set the recovery volumes belong to",
            schemes.join(" and ")
        ));
    }
    for (scheme, number, _, name, _) in &markers {
        if *number == 0 || *number as usize > data_count {
            return Err(format!(
                "volume marker {name} is outside the {data_count}-volume set ({scheme})"
            ));
        }
    }
    let mut numbers: Vec<u32> = markers.iter().map(|(_, n, _, _, _)| *n).collect();
    numbers.sort_unstable();
    if let Some(dup) = numbers.windows(2).find(|w| w[0] == w[1]).map(|w| w[0]) {
        return Err(format!("duplicate volume {dup} for {stem}"));
    }
    // Padding: one width must explain every marker, the
    // same rule name generation uses.
    if schemes.first().is_some_and(|s| *s != "old naming") && markers.len() > 1 {
        let refs: Vec<(u32, &str)> = markers
            .iter()
            .map(|(_, n, digits, _, _)| (*n, digits.as_str()))
            .collect();
        if volume_number_width(&refs).is_none() {
            return Err(format!(
                "competing volume number padding for {stem}; cannot tell which naming the set uses"
            ));
        }
    }
    let plain_rar = first_forms
        .iter()
        .any(|(f, present)| *present && *f == format!("{stem_l}.rar"));
    let plain_exe = first_forms
        .iter()
        .any(|(f, present)| *present && *f == format!("{stem_l}.exe"));
    // Two present plain files are two candidates for the
    // first volume, whether they differ by extension
    // (stem.rar beside stem.exe, single-volume sets
    // included) or only by case (stem.rar beside
    // STEM.RAR). A missing plain name in the hint is an
    // alias for the present form, not a second candidate.
    let present_plain: Vec<&String> = first_forms
        .iter()
        .filter(|(_, present)| *present)
        .map(|(f, _)| f)
        .collect();
    if present_plain.len() > 1 {
        return Err(format!(
            "duplicate first volume for {stem} ({} plain first-volume files present)",
            present_plain.len()
        ));
    }
    let first_marker = markers.iter().any(|(_, n, _, _, _)| *n == 1);
    match schemes.first().copied() {
        // A plain first volume beside part2+ is the renamed
        // first form; a part1 marker beside a present plain
        // file duplicates volume one, and so do both plain
        // forms beside later parts: two candidates for the
        // first volume, with no way to tell which belongs
        // to the set.
        Some("part naming")
            if ((plain_rar || plain_exe) && first_marker)
                || (plain_rar && plain_exe) =>
        {
            return Err(format!(
                "duplicate first volume for {stem} (plain name beside part naming)"
            ));
        }
        Some("split naming")
            if ((plain_rar || plain_exe) && first_marker)
                || (plain_rar && plain_exe) =>
        {
            return Err(format!(
                "competing first volume for {stem} (plain name beside split naming)"
            ));
        }
        // Old naming with an .exe first volume is the SFX
        // form; only both plain forms present compete.
        Some("old naming") if plain_exe && plain_rar => {
            return Err(format!(
                "competing first volumes for {stem} (.rar old naming beside .exe)"
            ));
        }
        None if data_count > 1 && plain_rar && plain_exe => {
            return Err(format!(
                "competing first volumes for {stem} (.rar beside .exe with no later parts)"
            ));
        }
        _ => {}
    }
    Ok(())
}

/// Volume file names for a set, in volume order, after
/// validating the naming markers and the hint.
fn volume_names(
    dir: &Path,
    stem: &str,
    data_count: usize,
    hint: Option<&str>,
) -> Result<Vec<String>, String> {
    validate_volume_naming(dir, stem, data_count, hint)?;
    let generated = volume_names_inner(dir, stem, data_count, hint);
    // Generated names carry the invoked stem's case, which
    // may differ from the set on disk (a bare stem typed in
    // another case). A present volume is its actual sibling
    // name, never a case variant treated as missing and
    // rebuilt beside the original. Two siblings matching
    // one generated name are a duplicate volume.
    let scan_dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let mut siblings: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(scan_dir) {
        for e in rd.flatten() {
            siblings.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    let mut names: Vec<String> = Vec::new();
    for name in generated {
        let matches: Vec<&String> = siblings
            .iter()
            .filter(|s| s.eq_ignore_ascii_case(&name))
            .collect();
        match matches.len() {
            0 => names.push(name),
            1 => names.push(matches[0].clone()),
            _ => {
                return Err(format!(
                    "duplicate volume for {stem} ({} present)",
                    matches
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(" and ")
                ));
            }
        }
    }
    // A volume-like hint must name a volume of this set.
    if let Some(h) = hint {
        let lower = h.to_lowercase();
        let stem_l = stem.to_lowercase();
        let volume_like = lower == format!("{stem_l}.rar")
            || lower == format!("{stem_l}.exe")
            || lower
                .strip_prefix(&format!("{stem_l}.part"))
                .is_some_and(|rest| {
                    rest.strip_suffix(".rar")
                        .or_else(|| rest.strip_suffix(".exe"))
                        .is_some_and(|d| {
                            !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
                        })
                })
            || lower
                .strip_prefix(&format!("{stem_l}.rar."))
                .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
            || lower
                .strip_prefix(&format!("{stem_l}.r"))
                .is_some_and(|d| d.len() >= 2 && d.bytes().all(|b| b.is_ascii_digit()));
        // A plain stem name invokes the set by its stem; it
        // aliases the first volume whatever its file name is.
        let plain_alias = lower == format!("{stem_l}.rar")
            || lower == format!("{stem_l}.exe");
        if volume_like
            && !plain_alias
            && !names.iter().any(|n| n.eq_ignore_ascii_case(h))
        {
            return Err(format!(
                "invoked name {h} is not a volume of the {stem} set ({}); refusing to guess the naming",
                names.join(", ")
            ));
        }
    }
    Ok(names)
}

/// Naming-scheme selection from surviving siblings first,
/// then from the name rc was invoked with (`hint`), which
/// is the only signal left when the first volume itself is
/// the missing one: an SFX first volume rebuilt as `.rar`,
/// or an old-naming set rebuilt under part names, would not
/// be the set that was lost even though the bytes are right.
/// Callers validate competing markers first.
fn volume_names_inner(
    dir: &Path,
    stem: &str,
    data_count: usize,
    hint: Option<&str>,
) -> Vec<String> {
    let scan_dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let mut siblings: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(scan_dir) {
        for e in rd.flatten() {
            siblings.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    let has = |name: &str| {
        siblings
            .iter()
            .any(|s| s.eq_ignore_ascii_case(name))
    };
    let mut known_names = siblings.clone();
    if let Some(h) = hint {
        known_names.push(h.to_string());
    }
    let stem_l = stem.to_lowercase();
    let hint_l = hint.map(|h| h.to_lowercase());
    // Split naming stem.rar.001, from a survivor or the
    // hint. Width comes from every marker under the shared
    // rule: stem.rar.01 beside stem.rar.10 is width two,
    // stem.rar.1 beside stem.rar.10 is unpadded, whichever
    // name the directory listing happens to yield first.
    let split_markers: Vec<(u32, String)> = known_names
        .iter()
        .filter_map(|name| {
            let lower = name.to_lowercase();
            lower
                .strip_prefix(&format!("{stem_l}.rar."))
                .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|d| d.parse::<u32>().ok().map(|n| (n, d.to_string())))
        })
        .collect();
    let split_width = if split_markers.is_empty() {
        None
    } else {
        let refs: Vec<(u32, &str)> = split_markers
            .iter()
            .map(|(n, d)| (*n, d.as_str()))
            .collect();
        Some(volume_number_width(&refs).unwrap_or(1))
    };
    if let Some(width) = split_width {
        return (1..=data_count)
            .map(|n| format!("{stem}.rar.{n:0width$}"))
            .collect();
    }
    // Old naming stem.rar + stem.r00..., from a surviving
    // .rNN part or an old-style hint name.
    let old_survivor = siblings.iter().any(|name| {
        let lower = name.to_lowercase();
        lower
            .strip_prefix(&format!("{stem_l}.r"))
            .is_some_and(|d| d.len() >= 2 && d.bytes().all(|b| b.is_ascii_digit()))
    });
    let old_hint = hint_l.as_deref().is_some_and(|h| {
        h.strip_prefix(&format!("{stem_l}.r"))
            .is_some_and(|d| d.len() >= 2 && d.bytes().all(|b| b.is_ascii_digit()))
    });
    // A lone stem.rar first volume with no part-naming
    // survivor or hint is the old naming scheme: a renamed
    // first volume is only recognisable beside its partN
    // siblings, and the standard scheme wins the ambiguity.
    let part_signal = known_names.iter().any(|name| {
        let lower = name.to_lowercase();
        lower
            .strip_prefix(&format!("{stem_l}.part"))
            .is_some_and(|rest| {
                rest.strip_suffix(".rar")
                    .or_else(|| rest.strip_suffix(".exe"))
                    .is_some_and(|d| {
                        !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
                    })
            })
    });
    let lone_rar_first = has(&format!("{stem}.rar"))
        || hint_l.as_deref() == Some(format!("{stem_l}.rar").as_str());
    if data_count > 1 && (old_survivor || old_hint || (lone_rar_first && !part_signal)) {
        return (1..=data_count)
            .map(|n| {
                if n == 1 {
                    format!("{stem}.rar")
                } else {
                    format!("{stem}.r{:02}", n - 2)
                }
            })
            .collect();
    }
    if data_count == 1 {
        let single = format!("{stem}.rar");
        let part = format!("{stem}.part1.rar");
        let exe = format!("{stem}.exe");
        // A present form is the volume; a missing hinted
        // form is only an alias for it, never a second
        // volume to rebuild beside it. With nothing
        // present, the invoked name wins: a missing SFX
        // volume is rebuilt as .exe, not .rar.
        if has(&single) {
            return vec![single];
        }
        if has(&exe) {
            return vec![exe];
        }
        if has(&part) {
            return vec![part];
        }
        // A padded part1 (stem.part01.rar) is the present
        // form under its own width.
        for name in &siblings {
            let lower = name.to_lowercase();
            if let Some(digits) = lower
                .strip_prefix(&format!("{stem_l}.part"))
                .and_then(|rest| rest.strip_suffix(".rar").or_else(|| rest.strip_suffix(".exe")))
                .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
            {
                if digits.parse::<u32>() == Ok(1) {
                    return vec![name.clone()];
                }
            }
        }
        if let Some(h) = hint {
            let hl = h.to_lowercase();
            if hl == format!("{stem_l}.exe")
                || hl == format!("{stem_l}.rar")
                || (hl.starts_with(&format!("{stem_l}.part"))
                    && (hl.ends_with(".rar") || hl.ends_with(".exe")))
            {
                return vec![h.to_string()];
            }
        }
        return vec![single];
    }
    // Width under the shared rule: part1/part10 is
    // unpadded, part01/part10 is width two. A canonical
    // multi-digit number beside a leading-zero name does
    // not reset the width.
    let mut markers: Vec<(u32, String)> = Vec::new();
    let mut part_survivor = false;
    let mut first_exe_present = false;
    let mut first_rar_present = false;
    for name in &known_names {
        let lower = name.to_lowercase();
        let prefix = format!("{stem_l}.part");
        if let Some(rest) = lower.strip_prefix(&prefix) {
            let parsed = rest
                .strip_suffix(".rar")
                .map(|digits| (digits, false))
                .or_else(|| rest.strip_suffix(".exe").map(|digits| (digits, true)));
            if let Some((digits, is_exe)) = parsed {
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    part_survivor = true;
                    if let Ok(number) = digits.parse::<u32>() {
                        markers.push((number, digits.to_string()));
                        if number == 1 && is_exe {
                            first_exe_present = true;
                        }
                        if number == 1 && !is_exe {
                            first_rar_present = true;
                        }
                    }
                }
            }
        }
    }
    let refs: Vec<(u32, &str)> = markers
        .iter()
        .map(|(n, d)| (*n, d.as_str()))
        .collect();
    let width = volume_number_width(&refs).unwrap_or(1);
    // First-volume form: part1.exe (padded form included),
    // a renamed stem.exe / stem.rar heading partN siblings,
    // or the hinted name when the first volume is missing.
    // A present plain form wins over a missing hinted
    // plain form: the hint aliases the present first
    // volume instead of naming a second one to rebuild.
    let first = if first_exe_present {
        format!("{stem}.part{:0width$}.exe", 1)
    } else if has(&format!("{stem}.exe")) {
        format!("{stem}.exe")
    } else if has(&format!("{stem}.rar"))
        && (part_survivor || hint_l.is_some())
        && !first_rar_present
    {
        // Renamed first volume. With no part survivor and no
        // hint this would be ambiguous with old naming, which
        // the survivor check above already claimed.
        format!("{stem}.rar")
    } else if hint_l.as_deref() == Some(format!("{stem_l}.exe").as_str()) {
        format!("{stem}.exe")
    } else if hint_l.as_deref() == Some(format!("{stem_l}.rar").as_str())
        && !first_rar_present
    {
        format!("{stem}.rar")
    } else {
        format!("{stem}.part{:0width$}.rar", 1)
    };
    (1..=data_count)
        .map(|n| {
            if n == 1 {
                first.clone()
            } else {
                format!("{stem}.part{n:0width$}.rar")
            }
        })
        .collect()
}

/// Best survivor match among the RAR recovery sets for a
/// stem: (volumes matching a set's recorded size and CRC,
/// that set's volume count). None when no readable recovery
/// volume exists or the naming cannot be validated, so a
/// bare-stem caller can tell a set its survivors support
/// from a stale set they do not.
pub fn best_survivor_match(
    dir: &Path,
    stem: &str,
    hint: Option<&str>,
) -> Option<(usize, usize)> {
    let scan = if dir.as_os_str().is_empty() { PathBuf::from(".") } else { dir.to_path_buf() };
    let mut revs: Vec<RarRev> = Vec::new();
    for entry in fs::read_dir(&scan).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let lower = name.to_lowercase();
        if lower.starts_with(&format!("{}.part", stem.to_lowercase()))
            && lower.ends_with(".rev")
        {
            revs.push(parse_strict(&entry.path()).ok()?);
        }
    }
    if revs.is_empty() {
        return None;
    }
    let mut groups: Vec<Vec<RarRev>> = Vec::new();
    for rev in revs {
        match groups.iter_mut().find(|g| {
            g[0].data_count == rev.data_count
                && g[0].rec_count == rev.rec_count
                && g[0].sizes == rev.sizes
                && g[0].vol_crcs == rev.vol_crcs
                && g[0].area == rev.area
        }) {
            Some(group) => group.push(rev),
            None => groups.push(vec![rev]),
        }
    }
    let mut best: Option<(usize, bool, usize)> = None;
    for group in groups {
        let names = volume_names(dir, stem, group[0].data_count, hint).ok()?;
        let matching = names
            .iter()
            .enumerate()
            .filter(|(i, name)| {
                let p = dir.join(name);
                fs::metadata(&p).is_ok_and(|m| m.len() == group[0].sizes[*i])
                    && file_crc32(&p).is_ok_and(|crc| crc == group[0].vol_crcs[*i])
            })
            .count();
        let complete = (group[0].data_count..group[0].data_count + group[0].rec_count)
            .all(|n| group.iter().any(|r| r.rec_num == n));
        let candidate = (matching, complete, group[0].data_count);
        if best.is_none_or(|b| candidate > b) {
            best = Some(candidate);
        }
    }
    best.map(|(matching, _, total)| (matching, total))
}

/// rc for RAR5 .rev files. Returns None when no RAR5 recovery volume
/// for this stem exists, so the caller falls back to RUSTAR-REV1.
/// `hint` is the file name rc was invoked with.
pub fn try_rc(dir: &Path, stem: &str, hint: Option<&str>) -> Option<io::Result<()>> {
    let scan = if dir.as_os_str().is_empty() { PathBuf::from(".") } else { dir.to_path_buf() };
    let mut revs: Vec<RarRev> = Vec::new();
    let mut garbage: Vec<String> = Vec::new();
    match fs::read_dir(&scan) {
        Ok(rd) => {
            for entry in rd {
                let entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        garbage.push(format!("cannot inspect a sibling volume: {e}"));
                        continue;
                    }
                };
                let name = entry.file_name().to_string_lossy().into_owned();
                let lower = name.to_lowercase();
                if lower.starts_with(&format!("{}.part", stem.to_lowercase()))
                    && lower.ends_with(".rev")
                {
                    match fs::symlink_metadata(entry.path()) {
                        Ok(m) if m.is_file() && !m.file_type().is_symlink() => {}
                        _ => {
                            garbage.push(format!(
                                "{} is not a readable recovery volume (not a regular file)",
                                entry.path().display()
                            ));
                            continue;
                        }
                    }
                    match parse_strict(&entry.path()) {
                        Ok(info) => revs.push(info),
                        Err(msg) => garbage.push(msg),
                    }
                }
            }
        }
        Err(e) => {
            // An unreadable directory cannot prove there is
            // no RAR recovery set; only fall back when the
            // hint itself is not a RAR recovery name.
            let hint_is_rev = hint.is_some_and(|h| {
                let lower = h.to_lowercase();
                lower.starts_with(&format!("{}.part", stem.to_lowercase()))
                    && lower.ends_with(".rev")
            });
            if hint_is_rev {
                return Some(Err(bad(&format!(
                    "cannot inspect sibling volumes in {}: {e}",
                    scan.display()
                ))));
            }
            return None;
        }
    }
    if !garbage.is_empty() {
        return Some(Err(bad(&garbage.join("; "))));
    }
    if revs.is_empty() {
        return None;
    }
    // A hint naming a recovery volume must name one that
    // exists in the set; rc on a missing stem.part9.rev is
    // not a signal to rebuild from part1.rev.
    if let Some(h) = hint {
        let lower = h.to_lowercase();
        if lower.starts_with(&format!("{}.part", stem.to_lowercase()))
            && lower.ends_with(".rev")
            && !revs.iter().any(|r| {
                r.path
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(h))
            })
        {
            return Some(Err(bad(&format!(
                "recovery volume {h} does not exist for {stem}; refusing to guess"
            ))));
        }
    }
    // Group by the volume set each recovery volume describes.
    // The group whose recorded sizes/CRCs match the most
    // surviving volumes wins; a tie (including several
    // groups matching nothing) is ambiguous and refuses
    // instead of guessing by recency.
    let mut groups: Vec<Vec<RarRev>> = Vec::new();
    for rev in revs {
        match groups.iter_mut().find(|g| {
            g[0].data_count == rev.data_count
                && g[0].rec_count == rev.rec_count
                && g[0].sizes == rev.sizes
                && g[0].vol_crcs == rev.vol_crcs
                && g[0].area == rev.area
        }) {
            Some(group) => group.push(rev),
            None => groups.push(vec![rev]),
        }
    }
    // Naming validation is part of scoring: competing
    // markers refuse before any group is chosen. A complete
    // recovery set (every recorded index present) outranks
    // a fragment at the same survivor match: a stale tail
    // left by a replaced set is exactly such a fragment,
    // its first indexes overwritten by the newer set.
    let mut scored: Vec<(usize, bool, Vec<RarRev>)> = Vec::new();
    for group in groups {
        let names = match volume_names(dir, stem, group[0].data_count, hint) {
            Ok(names) => names,
            Err(msg) => return Some(Err(bad(&msg))),
        };
        let matching = names
            .iter()
            .enumerate()
            .filter(|(i, name)| {
                let p = dir.join(name);
                fs::metadata(&p).is_ok_and(|m| m.len() == group[0].sizes[*i])
                    && file_crc32(&p).is_ok_and(|crc| crc == group[0].vol_crcs[*i])
            })
            .count();
        let complete = (group[0].data_count..group[0].data_count + group[0].rec_count)
            .all(|n| group.iter().any(|r| r.rec_num == n));
        scored.push((matching, complete, group));
    }
    scored.sort_by_key(|(score, complete, _)| std::cmp::Reverse((*score, *complete)));
    if scored.len() > 1 && scored[0].0 == scored[1].0 && scored[0].1 == scored[1].1 {
        let tied: Vec<&(usize, bool, Vec<RarRev>)> = scored
            .iter()
            .take_while(|(score, complete, _)| *score == scored[0].0 && *complete == scored[0].1)
            .collect();
        let names: Vec<String> = tied
            .iter()
            .flat_map(|(_, _, g)| g.iter().map(|r| r.path.display().to_string()))
            .collect();
        return Some(Err(bad(&format!(
            "ambiguous recovery volumes for {stem}: {} sets match {} surviving volume(s) equally ({}); remove the set that does not belong",
            tied.len(),
            scored[0].0,
            names.join(", ")
        ))));
    }
    let mut group = scored.into_iter().next().unwrap().2;
    group.sort_by_key(|r| r.rec_num);
    // Duplicate recovery numbers must be byte-identical
    // copies; different parity for one number is ambiguous.
    for pair in group.windows(2) {
        if pair[0].rec_num == pair[1].rec_num
            && file_crc32(&pair[0].path).ok() != file_crc32(&pair[1].path).ok()
        {
            return Some(Err(bad(&format!(
                "ambiguous recovery volumes {} and {}: same recovery number, different parity",
                pair[0].path.display(),
                pair[1].path.display()
            ))));
        }
    }
    group.dedup_by_key(|r| r.rec_num);
    // The recovery file's own stem case is the set's case;
    // a bare stem typed in another case must not generate
    // case-variant volume names beside the set.
    let set_stem = group[0]
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .and_then(|name| {
            let lower = name.to_lowercase();
            lower
                .rfind(".part")
                .map(|idx| name[..idx].to_string())
        })
        .unwrap_or_else(|| stem.to_string());
    Some(reconstruct(dir, &set_stem, group, hint))
}

fn reconstruct(
    dir: &Path,
    stem: &str,
    mut revs: Vec<RarRev>,
    hint: Option<&str>,
) -> io::Result<()> {
    revs.sort_by_key(|r| r.rec_num);
    revs.dedup_by_key(|r| r.rec_num);
    let first = &revs[0];
    let (data_count, sizes, vol_crcs, area) =
        (first.data_count, first.sizes.clone(), first.vol_crcs.clone(), first.area);
    if revs.iter().any(|r| {
        r.data_count != data_count
            || r.rec_count != first.rec_count
            || r.sizes != sizes
            || r.vol_crcs != vol_crcs
            || r.area != area
    }) {
        return Err(bad("recovery volumes do not belong to the same volume set"));
    }
    let names = volume_names(dir, stem, data_count, hint).map_err(|msg| bad(&msg))?;
    let mut present: Vec<Option<PathBuf>> = Vec::new();
    let mut missing: Vec<usize> = Vec::new();
    let mut damaged: Vec<usize> = Vec::new();
    // Identity of each damaged volume as scanned, so a
    // different file swapped in during reconstruction is
    // not replaced as if it were the damaged original.
    let mut damaged_ids: Vec<(usize, Option<(u64, u64)>)> = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let p = dir.join(name);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(bad(&format!("volume {} is a symlink; refusing to follow it", p.display())));
            }
            Ok(m) if m.is_file() => {
                let bad_size = m.len() != sizes[i];
                let bad_crc = !bad_size
                    && file_crc32(&p).map(|got| got != vol_crcs[i]).unwrap_or(true);
                if bad_size || bad_crc {
                    println!(
                        "volume {} is damaged ({}); rebuilding it from recovery volumes",
                        p.display(),
                        if bad_size { "wrong size" } else { "CRC mismatch" }
                    );
                    present.push(None);
                    missing.push(i);
                    damaged.push(i);
                    damaged_ids.push((i, stable_file_identity(&p)));
                } else {
                    present.push(Some(p));
                }
            }
            Ok(_) => return Err(bad(&format!("volume {} is not a regular file", p.display()))),
            Err(_) => {
                present.push(None);
                missing.push(i);
            }
        }
    }
    if missing.is_empty() {
        println!("all {data_count} volume(s) present; nothing to reconstruct");
        return Ok(());
    }
    if missing.len() > revs.len() {
        return Err(bad(&format!(
            "{} volume(s) missing but only {} recovery volume(s) available; cannot reconstruct",
            missing.len(),
            revs.len()
        )));
    }
    // Solve A x = rhs over GF(2^16), A[e][k] = coeff(rec_num_e, missing_k).
    let m = missing.len();
    let used = &revs[..m];
    let mut a: Vec<Vec<u16>> = used
        .iter()
        .map(|rev| missing.iter().map(|&j| coeff(rev.rec_num, j)).collect())
        .collect();
    let mut inv: Vec<Vec<u16>> = (0..m)
        .map(|i| (0..m).map(|j| if i == j { 1 } else { 0 }).collect())
        .collect();
    for col in 0..m {
        let pivot = (col..m)
            .find(|&row| a[row][col] != 0)
            .ok_or_else(|| bad("recovery volumes are not independent; cannot reconstruct"))?;
        a.swap(col, pivot);
        inv.swap(col, pivot);
        let d = gf_inv(a[col][col]);
        for j in 0..m {
            a[col][j] = gf_mul(a[col][j], d);
            inv[col][j] = gf_mul(inv[col][j], d);
        }
        for row in 0..m {
            if row != col && a[row][col] != 0 {
                let factor = a[row][col];
                for j in 0..m {
                    a[row][j] ^= gf_mul(factor, a[col][j]);
                    inv[row][j] ^= gf_mul(factor, inv[col][j]);
                }
            }
        }
    }
    let mut present_files: Vec<Option<File>> = present
        .iter()
        .map(|p| p.as_ref().map(File::open).transpose())
        .collect::<io::Result<Vec<_>>>()?;
    let mut rev_files: Vec<File> =
        used.iter().map(|rev| File::open(&rev.path)).collect::<io::Result<Vec<_>>>()?;
    // Damaged volumes move aside to <name>.bad before any
    // reconstruction writes; a failure below rolls them back
    // to their original names. A damaged volume swapped since
    // the scan is not the file that was measured, so refuse
    // rather than move a different file aside.
    for (i, id) in &damaged_ids {
        if id.is_some() && stable_file_identity(&dir.join(&names[*i])) != *id {
            return Err(bad(&format!(
                "volume {} changed during reconstruction scan; refusing to rebuild it",
                names[*i]
            )));
        }
    }
    let bad_pairs = rename_damaged_volumes_bad(
        &damaged.iter().map(|&i| dir.join(&names[i])).collect::<Vec<_>>(),
    )?;
    let mut out_temps: Vec<(PathBuf, File, PathBuf)> = Vec::new();
    let mut temp_ids: Vec<Option<(u64, u64)>> = Vec::new();
    for &vol_idx in &missing {
        let out = dir.join(&names[vol_idx]);
        match sibling_temp_file(&out) {
            Ok((tmp, f)) => {
                temp_ids.push(stable_file_identity(&tmp));
                out_temps.push((tmp, f, out));
            }
            Err(e) => {
                for ((tmp, _, _), id) in out_temps.iter().zip(&temp_ids) {
                    let _ = remove_staged_file_id(tmp, *id);
                }
                rollback_damaged_volumes_bad(&bad_pairs);
                return Err(e);
            }
        }
    }
    let cleanup_temps = |out_temps: &[(PathBuf, File, PathBuf)]| {
        for ((tmp, _, _), id) in out_temps.iter().zip(&temp_ids) {
            let _ = remove_staged_file_id(tmp, *id);
        }
    };
    let result = (|| -> io::Result<()> {
        let mut chunk = vec![0u8; 256 * 1024];
        let mut rhs: Vec<Vec<u8>> = (0..m).map(|_| vec![0u8; 256 * 1024]).collect();
        let mut rebuilt = vec![0u8; 256 * 1024];
        let mut offset = 0u64;
        while offset < area {
            check_cancel()?;
            let want = ((area - offset).min(chunk.len() as u64)) as usize;
            for e in 0..m {
                read_exact_at(&mut rev_files[e], used[e].data_off + offset, &mut rhs[e][..want])?;
                for (j, pf) in present_files.iter_mut().enumerate() {
                    if let Some(pf) = pf {
                        if offset >= sizes[j] {
                            continue;
                        }
                        let n = ((sizes[j] - offset).min(want as u64)) as usize;
                        chunk[..want].fill(0);
                        read_exact_at(pf, offset, &mut chunk[..n])?;
                        let c = coeff(used[e].rec_num, j);
                        for w in 0..want / 2 {
                            let word = u16::from_le_bytes([chunk[2 * w], chunk[2 * w + 1]]);
                            if word != 0 {
                                let cur = u16::from_le_bytes([rhs[e][2 * w], rhs[e][2 * w + 1]]);
                                let v = cur ^ gf_mul(c, word);
                                rhs[e][2 * w..2 * w + 2].copy_from_slice(&v.to_le_bytes());
                            }
                        }
                    }
                }
            }
            for (k, &vol_idx) in missing.iter().enumerate() {
                if offset >= sizes[vol_idx] {
                    continue;
                }
                let n = ((sizes[vol_idx] - offset).min(want as u64)) as usize;
                rebuilt[..want].fill(0);
                for e in 0..m {
                    let c = inv[k][e];
                    if c == 0 {
                        continue;
                    }
                    for w in 0..want / 2 {
                        let word = u16::from_le_bytes([rhs[e][2 * w], rhs[e][2 * w + 1]]);
                        if word != 0 {
                            let cur = u16::from_le_bytes([rebuilt[2 * w], rebuilt[2 * w + 1]]);
                            let v = cur ^ gf_mul(c, word);
                            rebuilt[2 * w..2 * w + 2].copy_from_slice(&v.to_le_bytes());
                        }
                    }
                }
                out_temps[k].1.write_all(&rebuilt[..n])?;
            }
            offset += want as u64;
        }
        for (_, f, _) in &mut out_temps {
            f.flush()?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        cleanup_temps(&out_temps);
        rollback_damaged_volumes_bad(&bad_pairs);
        return Err(e);
    }
    // Verify rebuilt CRCs before installing anything.
    for (k, &vol_idx) in missing.iter().enumerate() {
        let got = match file_crc32(&out_temps[k].0) {
            Ok(got) => got,
            Err(e) => {
                cleanup_temps(&out_temps);
                rollback_damaged_volumes_bad(&bad_pairs);
                return Err(e);
            }
        };
        if got != vol_crcs[vol_idx] {
            cleanup_temps(&out_temps);
            rollback_damaged_volumes_bad(&bad_pairs);
            return Err(bad(&format!(
                "rebuilt volume {} failed its CRC check; not installing it",
                names[vol_idx]
            )));
        }
    }
    // A volume that appeared while rebuilding is not ours to
    // overwrite. Damaged volumes were renamed to .bad before
    // reconstruction, so every target must still be absent.
    for (k, _vol_idx) in missing.iter().enumerate() {
        let out = &out_temps[k].2;
        let appeared = match fs::symlink_metadata(out) {
            Ok(_) => true,
            Err(e) => e.kind() != io::ErrorKind::NotFound,
        };
        if appeared {
            cleanup_temps(&out_temps);
            rollback_damaged_volumes_bad(&bad_pairs);
            return Err(bad(&format!(
                "{} appeared or changed during reconstruction; refusing to overwrite",
                out.display()
            )));
        }
    }
    // Install the rebuilt set all-or-nothing; sequential
    // renames left a half-rebuilt set when a later rename
    // failed.
    let staged: Vec<(PathBuf, PathBuf)> = out_temps
        .into_iter()
        .map(|(tmp, f, out)| {
            drop(f);
            (tmp, out)
        })
        .collect();
    if let Err(e) = install_staged_set(&staged) {
        rollback_damaged_volumes_bad(&bad_pairs);
        return Err(e);
    }
    for (_, out) in &staged {
        println!("rebuilt volume {}", out.display());
    }
    println!("reconstructed {} volume(s) from recovery volumes", missing.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf16_inverse_roundtrip() {
        for a in [1u16, 2, 3, 0x1234, 0x8000, 0xffff, 0x00ff] {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "a={a:#x}");
        }
        // Coefficient denominators never zero for valid rec_num/j.
        for rec_num in 1..64usize {
            for j in 0..rec_num {
                assert_ne!(rec_num ^ j, 0);
                assert_eq!(gf_mul(coeff(rec_num, j), (rec_num ^ j) as u16), 1);
            }
        }
    }

    #[test]
    fn volume_padding_width_consistent() {
        // One width explains every marker; natural widening
        // past the width is the same naming, mixed padding
        // is none.
        assert_eq!(volume_number_width(&[(1, "1"), (10, "10")]), Some(1));
        assert_eq!(volume_number_width(&[(1, "01"), (10, "10")]), Some(2));
        assert_eq!(volume_number_width(&[(1, "01"), (100, "100")]), Some(2));
        assert_eq!(volume_number_width(&[(1, "001"), (10, "010")]), Some(3));
        assert_eq!(volume_number_width(&[(1, "1"), (2, "02")]), None);
        assert_eq!(volume_number_width(&[(1, "001"), (10, "10")]), None);
        assert_eq!(volume_number_width(&[(10, "10")]), Some(1));
        assert_eq!(volume_number_width(&[(1, "01")]), Some(2));

        let dir = std::env::temp_dir().join(format!(
            "rustrar-rev-padding-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        // Padded twelve-volume set with the first volume
        // missing: generation keeps width two past part09.
        for n in 2..=12 {
            fs::write(dir.join(format!("pad.part{n:02}.rar")), vec![b'A'; 40]).unwrap();
        }
        let names = volume_names(&dir, "pad", 12, Some("pad.part01.rar")).unwrap();
        assert_eq!(names[0], "pad.part01.rar");
        assert_eq!(names[8], "pad.part09.rar");
        assert_eq!(names[11], "pad.part12.rar");
        // Recovery volumes follow the volume padding.
        let vols: Vec<PathBuf> = (1..=12)
            .map(|n| dir.join(format!("pad.part{n:02}.rar")))
            .collect();
        fs::write(&vols[0], vec![b'A'; 40]).unwrap();
        let created = create(&dir, "pad", &vols, &[40; 12], 1).unwrap();
        assert_eq!(created, vec![dir.join("pad.part01.rev")]);
        assert!(parse(&dir.join("pad.part01.rev")).is_some());
        // Padded SFX first volume is rebuilt as .exe.
        fs::write(dir.join("kit.part01.exe"), vec![b'E'; 40]).unwrap();
        for n in 2..=10 {
            fs::write(dir.join(format!("kit.part{n:02}.rar")), vec![b'F'; 40]).unwrap();
        }
        let names = volume_names(&dir, "kit", 10, Some("kit.part01.exe")).unwrap();
        assert_eq!(names[0], "kit.part01.exe");
        assert_eq!(names[9], "kit.part10.rar");
        // Split naming: padded and unpadded widths are not
        // decided by directory listing order.
        fs::write(dir.join("split.rar.02"), vec![b'S'; 40]).unwrap();
        fs::write(dir.join("split.rar.10"), vec![b'S'; 40]).unwrap();
        let names = volume_names(&dir, "split", 10, Some("split.rar.01")).unwrap();
        assert_eq!(names[0], "split.rar.01");
        assert_eq!(names[9], "split.rar.10");
        fs::write(dir.join("plain.rar.2"), vec![b'P'; 40]).unwrap();
        fs::write(dir.join("plain.rar.10"), vec![b'P'; 40]).unwrap();
        let names = volume_names(&dir, "plain", 10, Some("plain.rar.1")).unwrap();
        assert_eq!(names[0], "plain.rar.1");
        assert_eq!(names[9], "plain.rar.10");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_strict_filename_caps_and_garbage() {
        let dir = std::env::temp_dir().join(format!(
            "rustrar-rev-strict-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let vols = vec![dir.join("set.part1.rar"), dir.join("set.part2.rar")];
        fs::write(&vols[0], vec![b'A'; 50]).unwrap();
        fs::write(&vols[1], vec![b'B'; 40]).unwrap();
        create(&dir, "set", &vols, &[50, 40], 1).unwrap();
        // Renamed recovery volume: filename number must equal
        // the recovery index.
        fs::copy(dir.join("set.part1.rev"), dir.join("set.part2.rev")).unwrap();
        let err = parse_strict(&dir.join("set.part2.rev")).unwrap_err();
        assert!(err.contains("set.part2.rev"), "{err}");
        assert!(parse(&dir.join("set.part2.rev")).is_none());
        // Garbage is named.
        fs::write(dir.join("set.part3.rev"), b"garbage").unwrap();
        let err = parse_strict(&dir.join("set.part3.rev")).unwrap_err();
        assert!(err.contains("set.part3.rev"), "{err}");
        // Caps: recovery count above 100 refuses at create.
        assert!(create(&dir, "set", &vols, &[50, 40], 101).is_err());
        // Competing naming markers and a hint that is not a
        // volume of the set refuse.
        fs::write(dir.join("set.r00"), vec![b'B'; 40]).unwrap();
        assert!(volume_names(&dir, "set", 2, Some("set.part1.rar")).is_err());
        fs::remove_file(dir.join("set.r00")).unwrap();
        // A plain stem name invokes the set by its stem and
        // aliases the first volume.
        assert_eq!(
            volume_names(&dir, "set", 2, Some("set.rar")).unwrap(),
            vec!["set.part1.rar".to_string(), "set.part2.rar".to_string()]
        );
        assert_eq!(
            volume_names(&dir, "set", 2, Some("set.part1.rar")).unwrap(),
            vec!["set.part1.rar".to_string(), "set.part2.rar".to_string()]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // Spec conformance against the published RAR5 recovery-volume
    // layout (fileformats.org/data/archive/rar/rar5/), checked
    // field by field with parity words recomputed here from the
    // spec formula, not via create()'s chunking code. This is the
    // stand-in when no independent .rev reader is at hand; the
    // cross-check script additionally rebuilds with rarpar when
    // that tool is present.
    #[test]
    fn rev_header_and_parity_match_published_spec() {
        let dir = std::env::temp_dir().join(format!(
            "rustrar-rev-spec-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        // Odd largest size exercises the even-rounded data area.
        let vols: Vec<Vec<u8>> = vec![
            (0..101u32).map(|i| (i * 7 + 1) as u8).collect(),
            (0..64u32).map(|i| (i * 13 + 5) as u8).collect(),
            vec![0xAB; 33],
        ];
        let mut paths = Vec::new();
        let mut sizes = Vec::new();
        for (i, v) in vols.iter().enumerate() {
            let p = dir.join(format!("set.part{}.rar", i + 1));
            fs::write(&p, v).unwrap();
            sizes.push(v.len() as u64);
            paths.push(p);
        }
        create(&dir, "set", &paths, &sizes, 2).unwrap();
        for r in 0..2usize {
            let bytes = fs::read(dir.join(format!("set.part{}.rev", r + 1))).unwrap();
            let data_count = 3usize;
            let header_size = 11 + 12 * data_count;
            let area = 102usize; // largest 101 rounded up to even
            assert_eq!(bytes.len(), 16 + header_size + area, "rev {r} length");
            assert_eq!(&bytes[..8], b"Rar!\x1aRev", "mark");
            let header_crc = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
            assert_eq!(
                u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize,
                header_size,
                "header size field"
            );
            let header = &bytes[16..16 + header_size];
            let mut crc_input = bytes[12..16].to_vec();
            crc_input.extend_from_slice(header);
            assert_eq!(crc32(&crc_input), header_crc, "header CRC covers size+header");
            assert_eq!(header[0], 1, "version");
            assert_eq!(u16::from_le_bytes(header[1..3].try_into().unwrap()), 3, "DataCount");
            assert_eq!(u16::from_le_bytes(header[3..5].try_into().unwrap()), 2, "RecCount");
            assert_eq!(
                u16::from_le_bytes(header[5..7].try_into().unwrap()) as usize,
                data_count + r,
                "RecNum"
            );
            let data = &bytes[16 + header_size..];
            assert_eq!(
                u32::from_le_bytes(header[7..11].try_into().unwrap()),
                crc32(data),
                "data-area CRC"
            );
            for (i, v) in vols.iter().enumerate() {
                let off = 11 + 12 * i;
                assert_eq!(
                    u64::from_le_bytes(header[off..off + 8].try_into().unwrap()),
                    v.len() as u64,
                    "volume {i} size"
                );
                assert_eq!(
                    u32::from_le_bytes(header[off + 8..off + 12].try_into().unwrap()),
                    crc32(v),
                    "volume {i} CRC"
                );
            }
            // Parity: word c = sum_j word_c(vol j zero-padded) *
            // inv((RecNum) xor j) in GF(2^16), poly 0x1100B.
            let rec_num = data_count + r;
            for c in 0..area / 2 {
                let mut expect: u16 = 0;
                for (j, v) in vols.iter().enumerate() {
                    let lo = v.get(2 * c).copied().unwrap_or(0);
                    let hi = v.get(2 * c + 1).copied().unwrap_or(0);
                    let word = u16::from_le_bytes([lo, hi]);
                    expect ^= gf_mul(coeff(rec_num, j), word);
                }
                let got = u16::from_le_bytes([data[2 * c], data[2 * c + 1]]);
                assert_eq!(got, expect, "rev {r} parity word {c}");
            }
            // parse() accepts the spec-shaped file, rejects tampering.
            let rev_path = dir.join(format!("set.part{}.rev", r + 1));
            assert!(parse(&rev_path).is_some(), "parse accepts rev {r}");
            let mut bad = bytes.clone();
            bad[20] ^= 0xFF; // inside header
            fs::write(&rev_path, &bad).unwrap();
            assert!(parse(&rev_path).is_none(), "parse rejects header tamper");
            let mut bad = bytes.clone();
            let last = bad.len() - 1;
            bad[last] ^= 0xFF; // inside data area
            fs::write(&rev_path, &bad).unwrap();
            assert!(parse(&rev_path).is_none(), "parse rejects data tamper");
            fs::write(&rev_path, &bytes).unwrap();
        }
        // Rebuild two missing volumes from the two recovery volumes.
        fs::remove_file(dir.join("set.part1.rar")).unwrap();
        fs::remove_file(dir.join("set.part3.rar")).unwrap();
        try_rc(&dir, "set", Some("set.part1.rar")).unwrap().unwrap();
        assert_eq!(fs::read(dir.join("set.part1.rar")).unwrap(), vols[0]);
        assert_eq!(fs::read(dir.join("set.part3.rar")).unwrap(), vols[2]);
        // Same-size corruption and truncation also rebuild byte-exact.
        let mut bad = vols[1].clone();
        bad[10] ^= 0xff;
        fs::write(dir.join("set.part2.rar"), &bad).unwrap();
        fs::write(dir.join("set.part3.rar"), &vols[2][..10]).unwrap();
        try_rc(&dir, "set", Some("set.part1.rar")).unwrap().unwrap();
        assert_eq!(fs::read(dir.join("set.part2.rar")).unwrap(), vols[1]);
        assert_eq!(fs::read(dir.join("set.part3.rar")).unwrap(), vols[2]);
        // Damaged volumes were renamed aside, not overwritten.
        assert_eq!(fs::read(dir.join("set.part2.rar.bad")).unwrap(), bad);
        assert_eq!(
            fs::read(dir.join("set.part3.rar.bad")).unwrap(),
            vols[2][..10]
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
