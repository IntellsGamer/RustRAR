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
    // Embedded manifest: without it Windows treats the exe as a
    // legacy unthemed app. The runtime activation context in
    // win32.rs only themed common controls on that thread; popup
    // menus stayed classic (no drop shadow, no menu animation/fade,
    // ignoring the user's visual-effects preferences) and dark-mode
    // menus never engaged properly. Common-Controls v6 +
    // supportedOS (Win10 GUID also covers Win11) + PerMonitorV2
    // makes user32/uxtheme apply the real Windows preferences:
    // SPI_GETDROPSHADOW / menu animation / immersive dark menus.
    res.set_manifest(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="RustRAR" version="1.0.0.0"/>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"/>
      <supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">
    <security>
      <requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/PM</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor, System</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
"#,
    );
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
