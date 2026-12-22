//! RustRAR: personal clean-room archiver.
//! Behavior surface modeled on the WinRAR 7.30 evaluation copy analyzed
//! with REA/Ghidra. All code here is original; archive formats are handled
//! through public Rust crates implementing the open format specifications.

mod gui;

use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rustrar: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage() {
    println!(
        "RustRAR 0.3.0 - personal archiver\n\n\
         Usage:\n  rustrar l <archive>            List contents\n  \
         rustrar x <archive> [dest]     Extract with paths\n  \
         rustrar e <archive> [dest]     Extract flat (no paths)\n  \
         rustrar a <archive> <files...> Create archive (zip/7z/tar.*)\n  \
         rustrar t <archive>            Test archive integrity\n  \
         rustrar repair <broken.zip> [out.zip]  Rebuild ZIP from local headers\n  \
         rustrar convert <in> <out>     Convert archive format\n  \
         rustrar comment <archive.zip> [text]   Get/set ZIP comment\n  \
         rustrar split <file> <bytes> | join <file.part001>\n  \
         rustrar sfx <out> <files...> | bench | info <archive>\n\n\
         Options: -p<password>  -0..-9 compression level (0 = store)\n\
         Formats: ZIP, 7z, RAR/RAR5 (extract), TAR, TAR.GZ, TAR.BZ2, TAR.XZ, TAR.ZST, GZ, BZ2, XZ, ZST"
    );
}

pub fn password() -> Option<String> {
    env::var("RUSTAR_PASSWORD").ok().filter(|p| !p.is_empty())
}

pub fn compression_level() -> i64 {
    env::var("RUSTAR_LEVEL").ok().and_then(|v| v.parse().ok()).unwrap_or(9).clamp(0, 9)
}

fn run(raw_args: &[String]) -> io::Result<()> {
    let mut owned: Vec<String> = Vec::new();
    let mut it = raw_args.iter();
    while let Some(a) = it.next() {
        if a == "-p" {
            if let Some(pw) = it.next() { env::set_var("RUSTAR_PASSWORD", pw); }
        } else if let Some(pw) = a.strip_prefix("-p") {
            if !pw.is_empty() { env::set_var("RUSTAR_PASSWORD", pw); }
        } else if a.len() == 2 && a.starts_with('-') && a[1..].chars().all(|c| c.is_ascii_digit()) {
            env::set_var("RUSTAR_LEVEL", &a[1..]);
        } else { owned.push(a.clone()); }
    }
    let args: &[String] = &owned;
    if args.is_empty() {
        return gui::run(None);
    }
    if args.len() == 1 && Path::new(&args[0]).is_file() {
        return gui::run(Some(PathBuf::from(&args[0])));
    }
    match args[0].as_str() {
        "l" | "list" => list(Path::new(req(args, 1)?)),
        "x" | "extract" => extract(Path::new(req(args, 1)?), dest(args, 2), true),
        "e" => extract(Path::new(req(args, 1)?), dest(args, 2), false),
        "a" | "add" => {
            if args.len() < 3 {
                return Err(bad("a needs an archive and at least one file"));
            }
            create_archive(Path::new(&args[1]), &args[2..])
        }
        "t" | "test" => test(Path::new(req(args, 1)?)),
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        "extract-here" => {
            let p = Path::new(req(args, 1)?);
            extract(p, p.parent().map(|d| d.to_path_buf()).unwrap_or_default(), true)
        }
        "extract-to" => {
            let p = Path::new(req(args, 1)?);
            let stem = p.file_stem().unwrap_or_default();
            let dest = p.parent().map(|d| d.join(stem)).unwrap_or_else(|| PathBuf::from(stem));
            extract(p, dest, true)
        }
        "add-to-zip" => {
            let first = Path::new(req(args, 1)?);
            let out = first.with_extension("zip");
            create_zip(&out, &args[1..])
        }
        "bench" | "b" => bench(),
        "info" | "i" => info(Path::new(req(args, 1)?)),
        "sfx" => sfx(Path::new(req(args, 1)?), &args[2..]),
        "split" => split(Path::new(req(args, 1)?), req(args, 2)?.parse().map_err(|_| bad("split size in bytes"))?),
        "join" => join(Path::new(req(args, 1)?)),
        "repair" => repair(Path::new(req(args, 1)?), args.get(2).map(Path::new)),
        "convert" => convert(Path::new(req(args, 1)?), Path::new(req(args, 2)?)),
        "comment" => comment(Path::new(req(args, 1)?), args.get(2).map(|s| s.as_str())),
        other => Err(bad(&format!("unknown command {other}"))),
    }
}

fn req<'a>(args: &'a [String], i: usize) -> io::Result<&'a str> {
    args.get(i).map(|s| s.as_str()).ok_or_else(|| bad("missing argument"))
}
fn dest(args: &[String], i: usize) -> PathBuf {
    args.get(i).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}
fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum Format {
    Zip,
    SevenZ,
    Tar,
    TarGz,
    TarBz2,
    TarXz,
    TarZst,
    Gz,
    Bz2,
    Xz,
    Zst,
    Rar,
}

fn detect(path: &Path) -> io::Result<Format> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 8];
    let n = f.read(&mut magic)?;
    let m = &magic[..n];
    if m.starts_with(b"PK\x03\x04") || m.starts_with(b"PK\x05\x06") || m.starts_with(b"PK\x07\x08") {
        return Ok(Format::Zip);
    }
    if m.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Ok(Format::SevenZ);
    }
    if m.starts_with(b"Rar!\x1a\x07") {
        return Ok(Format::Rar);
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    let tar = name.contains(".tar.");
    if m.starts_with(&[0x1f, 0x8b]) {
        return Ok(if tar { Format::TarGz } else { Format::Gz });
    }
    if m.starts_with(b"BZh") {
        return Ok(if tar { Format::TarBz2 } else { Format::Bz2 });
    }
    if m.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        return Ok(if tar { Format::TarXz } else { Format::Xz });
    }
    if m.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Ok(if tar { Format::TarZst } else { Format::Zst });
    }
    if name.ends_with(".tar") {
        return Ok(Format::Tar);
    }
    Err(bad("unknown archive format"))
}

fn list(path: &Path) -> io::Result<()> {
    match detect(path)? {
        Format::Zip => {
            let mut z = zip::ZipArchive::new(File::open(path)?).map_err(io::Error::other)?;
            println!("{:>12} {:>12}  Name", "Size", "Packed");
            for i in 0..z.len() {
                let e = z.by_index(i).map_err(io::Error::other)?;
                println!("{:>12} {:>12}  {}", e.size(), e.compressed_size(), e.name());
            }
            println!("{} files", z.len());
        }
        Format::SevenZ => {
            let mut sz = sevenz_rust::SevenZArchiveEntry::new();
            let _ = &mut sz;
            let mut reader = sevenz_rust::SevenZReader::open(path, sevenz_rust::Password::empty())
                .map_err(io::Error::other)?;
            let mut count = 0;
            reader
                .for_each_entries(|entry, _| {
                    println!("{:>12}  {}", entry.size(), entry.name());
                    count += 1;
                    Ok(true)
                })
                .map_err(io::Error::other)?;
            println!("{count} files");
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            let mut count = 0;
            for e in ar.entries()? {
                let e = e?;
                println!("{:>12}  {}", e.size(), e.path()?.display());
                count += 1;
            }
            println!("{count} files");
        }
        Format::Rar => {
            let entries = rar_entries(path)?;
            for e in &entries { println!("{e}"); }
            println!("{} files", entries.len());
        }
        _ => println!("{} (single compressed stream)", path.display()),
    }
    Ok(())
}

fn is_tar(f: Format) -> bool {
    matches!(f, Format::Tar | Format::TarGz | Format::TarBz2 | Format::TarXz | Format::TarZst)
}

fn tar_reader(path: &Path, f: Format) -> io::Result<Box<dyn Read>> {
    let file = File::open(path)?;
    Ok(match f {
        Format::Tar => Box::new(file),
        Format::TarGz => Box::new(flate2::read::GzDecoder::new(file)),
        Format::TarBz2 => Box::new(bzip2::read::BzDecoder::new(file)),
        Format::TarXz => Box::new(xz2::read::XzDecoder::new(file)),
        Format::TarZst => Box::new(zstd::Decoder::new(file)?),
        _ => return Err(bad("not a tar archive")),
    })
}

fn safe_join(dest: &Path, name: &str) -> io::Result<PathBuf> {
    let mut out = dest.to_path_buf();
    for part in Path::new(name).components() {
        match part {
            std::path::Component::Normal(c) => {
                let name = c.to_string_lossy();
                if name.contains(':') {
                    return Err(bad(&format!("unsafe path in archive: {name}")));
                }
                let stem = name.split('.').next().unwrap_or("").to_uppercase();
                if ["CON","PRN","AUX","NUL","COM1","COM2","COM3","COM4","COM5","COM6","COM7","COM8","COM9","LPT1","LPT2","LPT3","LPT4","LPT5","LPT6","LPT7","LPT8","LPT9"].contains(&stem.as_str()) {
                    return Err(bad(&format!("reserved name in archive: {name}")));
                }
                out.push(c)
            }
            std::path::Component::CurDir => {}
            _ => return Err(bad(&format!("unsafe path in archive: {name}"))),
        }
    }
    Ok(out)
}

pub fn extract(path: &Path, dest: PathBuf, keep_paths: bool) -> io::Result<()> {
    fs::create_dir_all(&dest)?;
    match detect(path)? {
        Format::Zip => {
            let mut z = zip::ZipArchive::new(File::open(path)?).map_err(io::Error::other)?;
            for i in 0..z.len() {
                let mut e = zip_entry(&mut z, i)?;
                let name = e.name().to_string();
                let target = if keep_paths {
                    safe_join(&dest, &name)?
                } else {
                    dest.join(Path::new(&name).file_name().unwrap_or_default())
                };
                if e.is_dir() {
                    fs::create_dir_all(&target)?;
                } else {
                    if let Some(p) = target.parent() {
                        fs::create_dir_all(p)?;
                    }
                    let mut out = File::create(&target)?;
                    io::copy(&mut e, &mut out)?;
                    println!("{}", target.display());
                }
            }
        }
        Format::SevenZ => {
            sevenz_rust::decompress_file(path, &dest).map_err(io::Error::other)?;
            println!("extracted to {}", dest.display());
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            for e in ar.entries()? {
                let mut e = e?;
                let p = e.path()?.into_owned();
                let target = if keep_paths {
                    safe_join(&dest, &p.to_string_lossy())?
                } else {
                    dest.join(p.file_name().unwrap_or_default())
                };
                if e.header().entry_type().is_symlink() || e.header().entry_type().is_hard_link() {
                    println!("skipping link {}", p.display());
                    continue;
                }
                if e.header().entry_type().is_dir() {
                    fs::create_dir_all(&target)?;
                } else {
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let mut out = File::create(&target)?;
                    io::copy(&mut e, &mut out)?;
                    println!("{}", target.display());
                }
            }
        }
        Format::Rar => rar_extract(path, &dest, keep_paths)?,
        f => {
            let stem = path.file_stem().unwrap_or_default();
            let target = dest.join(stem);
            let file = File::open(path)?;
            let mut reader: Box<dyn Read> = match f {
                Format::Gz => Box::new(flate2::read::GzDecoder::new(file)),
                Format::Bz2 => Box::new(bzip2::read::BzDecoder::new(file)),
                Format::Xz => Box::new(xz2::read::XzDecoder::new(file)),
                Format::Zst => Box::new(zstd::Decoder::new(file)?),
                _ => unreachable!(),
            };
            let mut out = File::create(&target)?;
            io::copy(&mut reader, &mut out)?;
            println!("{}", target.display());
        }
    }
    Ok(())
}

pub fn create_zip(archive: &Path, inputs: &[String]) -> io::Result<()> {
    let file = File::create(archive)?;
    let mut zip = zip::ZipWriter::new(file);
    let level = compression_level();
    let mut options = if level == 0 {
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
    } else {
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(level))
    };
    if let Some(pw) = password() {
        let pw: &'static str = Box::leak(pw.into_boxed_str());
        options = options.with_aes_encryption(zip::AesMode::Aes256, pw);
    }
    for input in inputs {
        let p = Path::new(input);
        if p.is_dir() {
            for entry in walkdir::WalkDir::new(p) {
                let entry = entry.map_err(io::Error::other)?;
                if entry.file_type().is_file() {
                    add_file(&mut zip, entry.path(), options)?;
                }
            }
        } else {
            add_file(&mut zip, p, options)?;
        }
    }
    zip.finish().map_err(io::Error::other)?;
    println!("created {}", archive.display());
    Ok(())
}

fn add_file(
    zip: &mut zip::ZipWriter<File>,
    path: &Path,
    options: zip::write::SimpleFileOptions,
) -> io::Result<()> {
    let name = path.to_string_lossy().replace('\\', "/");
    zip.start_file(name.trim_start_matches("./"), options)
        .map_err(io::Error::other)?;
    let mut f = File::open(path)?;
    io::copy(&mut f, zip)?;
    Ok(())
}

pub fn test(path: &Path) -> io::Result<()> {
    match detect(path)? {
        Format::Zip => {
            let mut z = zip::ZipArchive::new(File::open(path)?).map_err(io::Error::other)?;
            for i in 0..z.len() {
                let mut e = z.by_index(i).map_err(io::Error::other)?;
                io::copy(&mut e, &mut io::sink())?;
            }
            println!("{}: OK ({} files)", path.display(), z.len());
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            let mut n = 0;
            for e in ar.entries()? {
                let mut e = e?;
                io::copy(&mut e, &mut io::sink())?;
                n += 1;
            }
            println!("{}: OK ({n} files)", path.display());
        }
        Format::Rar => {
            let mut archive = rar_open(path)?;
            let mut n = 0;
            while let Some(header) = archive.read_header().map_err(io::Error::other)? {
                archive = header.test().map_err(io::Error::other)?;
                n += 1;
            }
            println!("{}: OK ({n} files)", path.display());
        }
        _ => {
            let dest = env::temp_dir().join("rustrar-test");
            extract(path, dest, true)?;
            println!("{}: OK", path.display());
        }
    }
    let _ = io::stdout().flush();
    Ok(())
}

pub fn list_entries(path: &Path) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    match detect(path)? {
        Format::Zip => {
            let mut z = zip::ZipArchive::new(File::open(path)?).map_err(io::Error::other)?;
            for i in 0..z.len() {
                let e = z.by_index(i).map_err(io::Error::other)?;
                out.push(format!("{:>12} {:>12}  {}", e.size(), e.compressed_size(), e.name()));
            }
        }
        Format::SevenZ => {
            let mut reader = sevenz_rust::SevenZReader::open(path, sevenz_rust::Password::empty())
                .map_err(io::Error::other)?;
            reader
                .for_each_entries(|entry, _| {
                    out.push(format!("{:>12}  {}", entry.size(), entry.name()));
                    Ok(true)
                })
                .map_err(io::Error::other)?;
        }
        f if is_tar(f) => {
            let mut ar = tar::Archive::new(tar_reader(path, f)?);
            for e in ar.entries()? {
                let e = e?;
                out.push(format!("{:>12}  {}", e.size(), e.path()?.display()));
            }
        }
        Format::Rar => out.extend(rar_entries(path)?),
        _ => out.push(format!("{} (single compressed stream)", path.display())),
    }
    Ok(out)
}


fn zip_entry<'a>(z: &'a mut zip::ZipArchive<File>, i: usize) -> io::Result<zip::read::ZipFile<'a, File>> {
    match password() {
        Some(pw) => z.by_index_decrypt(i, pw.as_bytes()).map_err(io::Error::other),
        None => z.by_index(i).map_err(io::Error::other),
    }
}

fn rar_open(path: &Path) -> io::Result<unrar::OpenArchive<unrar::Process, unrar::CursorBeforeHeader>> {
    match password() {
        Some(pw) => unrar::Archive::with_password(path, pw.as_bytes()).open_for_processing(),
        None => unrar::Archive::new(path).open_for_processing(),
    }
    .map_err(io::Error::other)
}

pub fn rar_entries(path: &Path) -> io::Result<Vec<String>> {
    let pw = password();
    let archive = match &pw {
        Some(pw) => unrar::Archive::with_password(path, pw.as_bytes()).open_for_listing(),
        None => unrar::Archive::new(path).open_for_listing(),
    }
    .map_err(io::Error::other)?;
    let mut out = Vec::new();
    for e in archive {
        let e = e.map_err(io::Error::other)?;
        out.push(format!("{:>12} {:>12}  {}", e.unpacked_size, e.unpacked_size, e.filename.to_string_lossy()));
    }
    Ok(out)
}

fn rar_extract(path: &Path, dest: &Path, keep_paths: bool) -> io::Result<()> {
    let mut archive = rar_open(path)?;
    while let Some(header) = archive.read_header().map_err(io::Error::other)? {
        let entry = header.entry();
        if entry.is_file() {
            let name = entry.filename.to_string_lossy().into_owned();
            let target = if keep_paths {
                safe_join(dest, &name)?
            } else {
                dest.join(Path::new(&name).file_name().unwrap_or_default())
            };
            if let Some(parent) = target.parent() { fs::create_dir_all(parent)?; }
            println!("{}", target.display());
            archive = header.extract_to(&target).map_err(io::Error::other)?;
        } else {
            archive = header.skip().map_err(io::Error::other)?;
        }
    }
    Ok(())
}

fn info(path: &Path) -> io::Result<()> {
    let meta = fs::metadata(path)?;
    println!("File: {}", path.display());
    println!("Size: {} bytes", meta.len());
    println!("Format: {:?}", detect(path)?);
    let entries = list_entries(path)?;
    println!("Entries: {}", entries.len());
    Ok(())
}

fn bench() -> io::Result<()> {
    let data: Vec<u8> = (0..32 * 1024 * 1024u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
    let start = std::time::Instant::now();
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(&data)?;
    let compressed = enc.finish()?;
    let secs = start.elapsed().as_secs_f64();
    println!("Benchmark: 32 MiB deflate-9 -> {} bytes in {:.2}s ({:.1} MiB/s)",
        compressed.len(), secs, 32.0 / secs);
    Ok(())
}

/// Create a self-extracting archive: copy of this executable + appended ZIP.
/// Our own exe detects the appended ZIP at startup via the sfx-run command;
/// the produced file is named <name>.sfx.exe and needs `sfx-run` on Windows
/// association, or simply rename the payload extraction with `rustrar x`.
fn sfx(out: &Path, inputs: &[String]) -> io::Result<()> {
    if inputs.is_empty() { return Err(bad("sfx needs files to pack")); }
    let tmp = env::temp_dir().join("rustrar-sfx-payload.zip");
    create_zip(&tmp, inputs)?;
    let exe = env::current_exe()?;
    let mut f = File::create(out)?;
    io::copy(&mut File::open(&exe)?, &mut f)?;
    io::copy(&mut File::open(&tmp)?, &mut f)?;
    println!("created SFX {}", out.display());
    Ok(())
}

fn split(path: &Path, size: u64) -> io::Result<()> {
    if size == 0 { return Err(bad("split size must be > 0")); }
    let mut input = File::open(path)?;
    let mut part = 1u32;
    loop {
        let mut buf = vec![0u8; size as usize];
        let mut filled = 0;
        while filled < buf.len() {
            let n = input.read(&mut buf[filled..])?;
            if n == 0 { break; }
            filled += n;
        }
        if filled == 0 { break; }
        let name = format!("{}.part{:03}", path.display(), part);
        fs::write(&name, &buf[..filled])?;
        println!("{name} ({filled} bytes)");
        part += 1;
        if filled < buf.len() { break; }
    }
    Ok(())
}

fn join(first: &Path) -> io::Result<()> {
    let name = first.to_string_lossy().into_owned();
    let base = name.split(".part").next().unwrap_or(&name).to_string();
    let mut out = File::create(&base)?;
    let mut part = 1u32;
    loop {
        let p = format!("{base}.part{part:03}");
        match File::open(&p) {
            Ok(mut f) => { io::copy(&mut f, &mut out)?; println!("{p}"); part += 1; }
            Err(_) => break,
        }
    }
    if part == 1 { return Err(bad("no parts found")); }
    println!("joined into {base}");
    Ok(())
}


pub fn create_archive(archive: &Path, inputs: &[String]) -> io::Result<()> {
    let name = archive.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    if name.ends_with(".7z") {
        return create_7z(archive, inputs);
    }
    if name.contains(".tar") {
        return create_tar(archive, inputs, &name);
    }
    create_zip(archive, inputs)
}

fn collect_files(inputs: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for input in inputs {
        let p = Path::new(input);
        if p.is_dir() {
            for e in walkdir::WalkDir::new(p).into_iter().filter_map(|e| e.ok()) {
                if e.file_type().is_file() { out.push(e.path().to_path_buf()); }
            }
        } else {
            out.push(p.to_path_buf());
        }
    }
    out
}

fn create_7z(archive: &Path, inputs: &[String]) -> io::Result<()> {
    let mut writer = sevenz_rust::SevenZWriter::create(archive).map_err(io::Error::other)?;
    for f in collect_files(inputs) {
        let entry = sevenz_rust::SevenZArchiveEntry::from_path(&f, f.to_string_lossy().trim_start_matches("./").to_string());
        writer.push_archive_entry(entry, Some(File::open(&f)?)).map_err(io::Error::other)?;
    }
    writer.finish().map_err(io::Error::other)?;
    println!("created {}", archive.display());
    Ok(())
}

fn create_tar(archive: &Path, inputs: &[String], name: &str) -> io::Result<()> {
    let file = File::create(archive)?;
    let writer: Box<dyn Write> = if name.ends_with(".gz") {
        Box::new(flate2::write::GzEncoder::new(file, flate2::Compression::best()))
    } else if name.ends_with(".bz2") {
        Box::new(bzip2::write::BzEncoder::new(file, bzip2::Compression::best()))
    } else if name.ends_with(".xz") {
        Box::new(xz2::write::XzEncoder::new(file, 9))
    } else if name.ends_with(".zst") {
        Box::new(zstd::Encoder::new(file, 19)?.auto_finish())
    } else {
        Box::new(file)
    };
    let mut builder = tar::Builder::new(writer);
    for f in collect_files(inputs) {
        builder.append_path_with_name(&f, f.to_string_lossy().trim_start_matches("./"))?;
    }
    builder.finish()?;
    println!("created {}", archive.display());
    Ok(())
}

// ---- v0.3: repair, convert, comment ----

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for i in 0..256u32 {
        let mut c = i;
        for _ in 0..8 { c = if c & 1 != 0 { 0xEDB88320 ^ (c >> 1) } else { c >> 1 }; }
        table[i as usize] = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data { crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8); }
    crc ^ 0xFFFF_FFFF
}

fn u16le(d: &[u8], o: usize) -> u16 { u16::from_le_bytes([d[o], d[o + 1]]) }
fn u32le(d: &[u8], o: usize) -> u32 { u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) }

fn inflate_raw(data: &[u8]) -> io::Result<(Vec<u8>, usize)> {
    let mut decomp = flate2::Decompress::new(false);
    let mut out = Vec::with_capacity(data.len() * 3 + 1024);
    loop {
        let before_in = decomp.total_in();
        let before_out = decomp.total_out();
        out.resize(out.len() + 65536, 0);
        let status = decomp
            .decompress(&data[before_in as usize..], &mut out[before_out as usize..], flate2::FlushDecompress::Finish)
            .map_err(io::Error::other)?;
        out.truncate(decomp.total_out() as usize);
        match status {
            flate2::Status::StreamEnd => return Ok((out, decomp.total_in() as usize)),
            flate2::Status::Ok | flate2::Status::BufError => {
                if decomp.total_in() as usize >= data.len() {
                    return Err(bad("truncated deflate stream"));
                }
            }
        }
    }
}

pub fn repair(path: &Path, out: Option<&Path>) -> io::Result<()> {
    let data = fs::read(path)?;
    let out_path: PathBuf = match out {
        Some(p) => p.to_path_buf(),
        None => {
            let stem = path.file_stem().unwrap_or_default().to_string_lossy();
            path.with_file_name(format!("{stem}-repaired.zip"))
        }
    };
    let mut zip = zip::ZipWriter::new(File::create(&out_path)?);
    let level = compression_level();
    let options = if level == 0 {
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)
    } else {
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(level))
    };
    let mut recovered = 0usize;
    let mut skipped = 0usize;
    let mut pos = 0usize;
    while pos + 30 <= data.len() {
        // scan for local file header signature
        let found = data[pos..].windows(4).position(|w| w == b"PK\x03\x04");
        let Some(rel) = found else { break };
        let hdr = pos + rel;
        if hdr + 30 > data.len() { break; }
        let flags = u16le(&data, hdr + 6);
        let method = u16le(&data, hdr + 8);
        let crc = u32le(&data, hdr + 14);
        let mut comp_size = u32le(&data, hdr + 18) as u64;
        let mut uncomp_size = u32le(&data, hdr + 22) as u64;
        let name_len = u16le(&data, hdr + 26) as usize;
        let extra_len = u16le(&data, hdr + 28) as usize;
        let name_start = hdr + 30;
        let data_start = name_start + name_len + extra_len;
        if data_start > data.len() { break; }
        let name = String::from_utf8_lossy(&data[name_start..name_start + name_len]).into_owned();
        // ZIP64 extra field
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF {
            let extra = &data[name_start + name_len..data_start];
            let mut e = 0;
            while e + 4 <= extra.len() {
                let tag = u16le(extra, e);
                let sz = u16le(extra, e + 2) as usize;
                if tag == 0x0001 {
                    let mut p = e + 4;
                    if uncomp_size == 0xFFFF_FFFF && p + 8 <= extra.len() {
                        uncomp_size = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap()); p += 8;
                    }
                    if comp_size == 0xFFFF_FFFF && p + 8 <= extra.len() {
                        comp_size = u64::from_le_bytes(extra[p..p + 8].try_into().unwrap());
                    }
                }
                e += 4 + sz;
            }
        }
        let has_descriptor = flags & 0x08 != 0;
        let sizes_known = !(has_descriptor && comp_size == 0 && uncomp_size == 0);
        // determine compressed slice
        let (content, consumed): (Option<Vec<u8>>, usize) = if flags & 0x01 != 0 || method == 99 {
            println!("skipping encrypted entry {name}");
            (None, if sizes_known { comp_size as usize } else { 0 })
        } else if name.ends_with('/') {
            (Some(Vec::new()), comp_size as usize)
        } else {
            match method {
                0 => {
                    let n = if sizes_known {
                        comp_size as usize
                    } else {
                        // stored with descriptor: data runs to descriptor/next header
                        let tail = &data[data_start..];
                        let dd = tail.windows(4).position(|w| w == b"PK\x07\x08");
                        let nh = tail.windows(4).position(|w| w == b"PK\x03\x04");
                        [dd, nh].into_iter().flatten().min().unwrap_or(tail.len())
                    };
                    let end = (data_start + n).min(data.len());
                    (Some(data[data_start..end].to_vec()), end - data_start)
                }
                8 => {
                    if sizes_known {
                        let end = (data_start + comp_size as usize).min(data.len());
                        match inflate_raw(&data[data_start..end]) {
                            Ok((v, _)) => (Some(v), end - data_start),
                            Err(e) => { println!("skipping {name}: {e}"); (None, end - data_start) }
                        }
                    } else {
                        match inflate_raw(&data[data_start..]) {
                            Ok((v, used)) => (Some(v), used),
                            Err(e) => { println!("skipping {name}: {e}"); (None, 0) }
                        }
                    }
                }
                12 | 14 | 93 | 95 if sizes_known => {
                    let end = (data_start + comp_size as usize).min(data.len());
                    let slice = &data[data_start..end];
                    let mut v = Vec::new();
                    let r: io::Result<u64> = match method {
                        12 => io::copy(&mut bzip2::read::BzDecoder::new(slice), &mut v),
                        93 => match zstd::Decoder::new(slice) { Ok(mut d) => io::copy(&mut d, &mut v), Err(e) => Err(e) },
                        95 => io::copy(&mut xz2::read::XzDecoder::new(slice), &mut v),
                        _ => Err(bad("lzma zip entries not supported in repair")),
                    };
                    match r {
                        Ok(_) => (Some(v), end - data_start),
                        Err(e) => { println!("skipping {name}: {e}"); (None, end - data_start) }
                    }
                }
                _ => {
                    println!("skipping {name}: unsupported method {method}");
                    (None, if sizes_known { comp_size as usize } else { 0 })
                }
            }
        };
        match content {
            Some(bytes) => {
                if crc != 0 && !bytes.is_empty() && crc32(&bytes) != crc {
                    println!("warning: CRC mismatch for {name}, recovered anyway");
                }
                if name.ends_with('/') {
                    zip.add_directory(&name, options).map_err(io::Error::other)?;
                } else {
                    zip.start_file(&name, options).map_err(io::Error::other)?;
                    zip.write_all(&bytes)?;
                }
                println!("recovered {name} ({} bytes)", bytes.len());
                recovered += 1;
            }
            None => skipped += 1,
        }
        // advance past data (+ optional data descriptor)
        let mut next = data_start + consumed;
        if has_descriptor {
            if data[next..].starts_with(b"PK\x07\x08") { next += 16; }
            else if sizes_known { /* descriptor without signature: 12 bytes */ }
        }
        pos = if next > hdr { next } else { hdr + 4 };
    }
    zip.finish().map_err(io::Error::other)?;
    if recovered == 0 {
        return Err(bad("no entries could be recovered"));
    }
    println!("repaired {} -> {} ({recovered} recovered, {skipped} skipped)",
        path.display(), out_path.display());
    Ok(())
}

pub fn convert(input: &Path, output: &Path) -> io::Result<()> {
    let output_abs = if output.is_absolute() {
        output.to_path_buf()
    } else {
        env::current_dir()?.join(output)
    };
    if let Some(parent) = output_abs.parent() { fs::create_dir_all(parent)?; }
    let tmp = env::temp_dir().join(format!("rustrar-convert-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
    fs::create_dir_all(&tmp)?;
    let result = (|| -> io::Result<()> {
        extract(input, tmp.clone(), true)?;
        let mut names: Vec<String> = Vec::new();
        for e in fs::read_dir(&tmp)? {
            let e = e?;
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        if names.is_empty() { return Err(bad("nothing extracted to convert")); }
        names.sort();
        let prev = env::current_dir()?;
        env::set_current_dir(&tmp)?;
        let r = create_archive(&output_abs, &names);
        let _ = env::set_current_dir(prev);
        r
    })();
    let _ = fs::remove_dir_all(&tmp);
    result?;
    println!("converted {} -> {}", input.display(), output.display());
    Ok(())
}

pub fn comment(path: &Path, text: Option<&str>) -> io::Result<()> {
    match text {
        None => {
            let z = zip::ZipArchive::new(File::open(path)?).map_err(io::Error::other)?;
            println!("{}", String::from_utf8_lossy(z.comment()));
            Ok(())
        }
        Some(text) => {
            let mut src = zip::ZipArchive::new(File::open(path)?).map_err(io::Error::other)?;
            let tmp = path.with_extension("zip.tmp");
            {
                let mut zip = zip::ZipWriter::new(File::create(&tmp)?);
                for i in 0..src.len() {
                    let entry = zip_entry(&mut src, i)?;
                    zip.raw_copy_file(entry).map_err(io::Error::other)?;
                }
                zip.set_comment(text);
                zip.finish().map_err(io::Error::other)?;
            }
            fs::rename(&tmp, path)?;
            println!("comment set on {}", path.display());
            Ok(())
        }
    }
}
