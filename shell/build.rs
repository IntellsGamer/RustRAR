fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // Version resource for RustRARExt.dll, mirroring the main exe's
    // build.rs: metadata says RustRAR throughout and the
    // version comes from this crate's Cargo.toml, not a hardcoded copy.
    // Failure is fatal on Windows so the DLL never ships versionless.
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
    res.set("ProductName", "RustRAR");
    res.set("FileDescription", "RustRAR Explorer extension");
    res.set("CompanyName", "RustRAR");
    res.set("LegalCopyright", "Copyright (c) 2026 RustRAR contributors");
    res.set("InternalName", "RustRARExt");
    res.set("OriginalFilename", "RustRARExt.dll");
    res.set("FileVersion", &dotted);
    res.set("ProductVersion", &dotted);
    res.set_version_info(winres::VersionInfo::FILEVERSION, packed);
    res.set_version_info(winres::VersionInfo::PRODUCTVERSION, packed);
    // VFT_DLL (2), not winres's VFT_APP (1) default: the version
    // resource must not claim this DLL is an application. It also
    // decides the manifest resource ID below: winres writes the
    // manifest as "<FILETYPE> 24", and 2 is
    // ISOLATIONAWARE_MANIFEST_RESOURCE_ID, the correct ID for a DLL
    // (1 is CREATEPROCESS_*, exe-only and ignored/misapplied here).
    res.set_version_info(winres::VersionInfo::FILETYPE, 2);
    // Isolation-aware manifest: declare the Common-Controls v6
    // dependency for this module's own static imports/DllMain
    // activation context, so any control this DLL ever creates is
    // themed instead of classic-beveled, whatever the host process
    // declared. Deliberately NO dpiAwareness / longPathAware /
    // supportedOS / dark-mode entries: those are process-level
    // settings read from the host exe's manifest (Explorer, which
    // is PerMonitorV2 + dark aware), and copies in a DLL manifest
    // are ignored. This DLL creates no windows today; it spawns
    // rustrar.exe, which carries the full manifest.
    res.set_manifest(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="RustRARExt" version="1.0.0.0"/>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
</assembly>
"#,
    );
    if let Err(e) = res.compile() {
        panic!("Windows resource compile failed: {e}");
    }
}
