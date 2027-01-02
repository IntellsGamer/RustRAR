# Sparse MSIX (Windows 11 first-level context menu)

Unpackaged `IExplorerCommand` only appears under "Show more options".
This sparse package registers the same CLSID for the modern menu.

Status: the manifest is maintained and the manually dispatched CI
build workflow packs the unsigned package (`RustRAR.msix` in the
build artifact) so manifest/packaging breakage is caught early.
Packing runs with validation skipped (the executable and DLL are
external content, so they are not in the package to validate), so
the workflow parses the manifest itself and checks the identity,
the device-family floor, and that the COM class and both verbs
name the CLSID the shell DLL registers.
It is **not**
installed by the NSIS installer, because installing a sparse
package requires a signature Windows trusts and no signing
certificate is configured. The signing options, with what each
one costs and asks of the user:

## Signing options

| Option | Cost | What the user sees | Notes |
| --- | --- | --- | --- |
| Self-signed certificate | Free | Must install/trust the cert (admin prompt) or enable Developer Mode before the package installs | Usable for local testing; other machines do not trust it by default. The installer must never silently install a root cert. |
| Azure Trusted Signing | ~USD 10/month, identity validation required (individual validation has region limits) | Nothing; package installs cleanly, SmartScreen reputation builds over time | Signs the MSIX (and can sign Setup/exe too). Certificate subject becomes the manifest Publisher. |
| OV code-signing certificate | ~USD 200-400/year, hardware token or cloud HSM | Nothing; SmartScreen warns until reputation builds | Publisher must match cert subject. |
| EV code-signing certificate | ~USD 300-500/year, hardware token | Nothing; immediate SmartScreen reputation | Publisher must match cert subject. |
| Microsoft Store (MSIX via Partner Center) | One-time developer account fee, Store certification | Installs from Store; sparse/external-location model changes (full package instead) | Store packaging, updates through Store, certification rules. |

With a signing certificate, the packaging steps are:

1. Set `Identity Publisher` in `AppxManifest.xml` to the exact
   certificate subject (currently the placeholder `CN=RustRAR`).
2. Keep `Identity Version` in step with the release version
   (CI checks this).
3. In CI, sign the packed package with the certificate
   imported into the runner's certificate store, selected
   by thumbprint (from a CI secret or variable), never by
   a password on the command line, where other processes
   could read it:
   `signtool sign /fd SHA256 /sha1 $env:SIGNING_CERT_THUMBPRINT RustRAR.msix`
   (or the Trusted Signing action). The certificate itself
   is held as a CI secret, never in the repo.
4. Ship `RustRAR.msix` beside the installer; the installer (or a
   first-run step) registers it against the install folder:
   `Add-AppxPackage -Path RustRAR.msix -ExternalLocation "$INSTDIR"`.
5. Uninstall removes it:
   `Get-AppxPackage RustRAR.ShellExtension | Remove-AppxPackage`.

## Build by hand (Windows SDK, from repo root)

```powershell
New-Item -ItemType Directory -Force msix\Assets | Out-Null
Copy-Item assets\rustrar-logo.png msix\Assets\logo.png
makeappx pack /d msix /p RustRAR.msix /nv /o
# Certificate imported into your certificate store first,
# selected by thumbprint; no password on the command line.
signtool sign /fd SHA256 /sha1 $env:SIGNING_CERT_THUMBPRINT RustRAR.msix
Add-AppxPackage -Path RustRAR.msix -ExternalLocation "$env:ProgramFiles\RustRAR"
```

Publisher in AppxManifest.xml must match the signing certificate
subject. Without a trusted cert, sideloading needs developer
mode / a trusted self-signed cert installed first; the NSIS
installer does not silently install it.
Uninstall: `Get-AppxPackage RustRAR.ShellExtension | Remove-AppxPackage`.
