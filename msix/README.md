# Sparse MSIX (Windows 11 first-level context menu)

Unpackaged `IExplorerCommand` only appears under "Show more options".
This sparse package registers the same CLSID for the modern menu.

Build (Windows SDK, from repo root, after building exe+DLL):

```powershell
Copy-Item assets\rustrar-logo.png msix\Assets\logo.png
makeappx pack /d msix /p RustRAR.msix /nv
signtool sign /fd SHA256 /a /f cert.pfx /p <password> RustRAR.msix
Add-AppxPackage -Path RustRAR.msix -ExternalLocation "$env:ProgramFiles\RustRAR"
```

Publisher in AppxManifest.xml (`CN=RustRAR`) must match the signing
certificate subject. Without a trusted cert, sideloading needs
developer mode / trusted self-signed cert installed first; that is
why the NSIS installer does not silently install it yet.
Uninstall: `Get-AppxPackage RustRAR.Shell | Remove-AppxPackage`.
