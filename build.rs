fn main() {
    println!("cargo:rerun-if-changed=assets/rustrar.ico");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // Embed icon + version resource. winres drives rc.exe (MSVC) or
    // windres (GNU) as available; failure is fatal on Windows so the
    // shipped exe never silently lacks its icon/version.
    let mut res = winres::WindowsResource::new();
    res.set_icon("assets/rustrar.ico");
    res.set("ProductName", "WinRAR");
    res.set("FileDescription", "WinRAR archive manager");
    res.set("CompanyName", "RustRAR");
    res.set("LegalCopyright", "Copyright (c) 1993-2026 Alexander Roshal");
    res.set_version_info(winres::VersionInfo::FILEVERSION, 0x0001_0001_0000_0000);
    res.set_version_info(winres::VersionInfo::PRODUCTVERSION, 0x0001_0001_0000_0000);
    if let Err(e) = res.compile() {
        panic!("Windows resource compile failed: {e}");
    }
}
