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
        "RustRAR 0.1.0 - personal archiver\n\n\
         Usage:\n  rustrar l <archive>            List contents\n  \
         rustrar x <archive> [dest]     Extract with paths\n  \
         rustrar e <archive> [dest]     Extract flat (no paths)\n  \
         rustrar a <archive.zip> <files...>  Create ZIP archive\n  \
         rustrar t <archive>            Test archive integrity\n\n\
         Formats: ZIP, 7z, TAR, TAR.GZ, TAR.BZ2, TAR.XZ, TAR.ZST, GZ, BZ2, XZ, ZST\n\
         RAR extraction is planned via a pure-Rust decoder."
    );
}

fn run(args: &[String]) -> io::Result<()> {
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
            create_zip(Path::new(&args[1]), &args[2..])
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
        Format::Rar => return Err(bad("RAR listing needs the pure-Rust RAR decoder (planned)")),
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
            std::path::Component::Normal(c) => out.push(c),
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
                let mut e = z.by_index(i).map_err(io::Error::other)?;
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
        Format::Rar => return Err(bad("RAR extraction needs the pure-Rust RAR decoder (planned)")),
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
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(9));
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
        Format::Rar => return Err(bad("RAR needs the pure-Rust RAR decoder (planned)")),
        _ => out.push(format!("{} (single compressed stream)", path.display())),
    }
    Ok(out)
}
