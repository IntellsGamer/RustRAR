fn main() {
    println!("cargo:rerun-if-changed=assets/rustrar.ico");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // Embed icon + version resource. winres drives rc.exe (MSVC) or
    // windres (GNU) as available; failure is fatal on Windows so the
    // shipped exe never silently lacks its icon/version.
    //
    // Metadata identifies this binary as RustRAR, matching the in-app
    // name and artwork throughout.
    // Version comes from Cargo.toml (CARGO_PKG_VERSION), never hardcoded
    // here, so it cannot drift from the package/installer version.
    let version = std::env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION set by Cargo");
    let mut parts = version.split('.').map(|p| {
        p.parse::<u64>()
            .unwrap_or_else(|_| panic!("non-numeric version component in {version:?}"))
    });
    let (major, minor, patch) = (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    );
    let packed = (major << 48) | (minor << 32) | (patch << 16);
    let dotted = format!("{major}.{minor}.{patch}.0");

    let mut res = winres::WindowsResource::new();
    // GNU cross builds: winres looks for plain `windres`, but distro
    // mingw ships it prefixed. MSVC builds use rc.exe, unaffected.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
        res.set_windres_path("x86_64-w64-mingw32-windres");
    }
    res.set_icon("assets/rustrar.ico");
    res.set("ProductName", "RustRAR");
    res.set("FileDescription", "RustRAR archive manager");
    res.set("CompanyName", "RustRAR");
    res.set("LegalCopyright", "Copyright (c) 2026 RustRAR contributors");
    res.set("InternalName", "rustrar");
    res.set("OriginalFilename", "rustrar.exe");
    res.set("FileVersion", &dotted);
    res.set("ProductVersion", &dotted);
    res.set_version_info(winres::VersionInfo::FILEVERSION, packed);
    res.set_version_info(winres::VersionInfo::PRODUCTVERSION, packed);
    if let Err(e) = res.compile() {
        panic!("Windows resource compile failed: {e}");
    }
}
