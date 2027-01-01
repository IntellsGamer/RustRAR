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
installed by the NSIS installer yet, because installing a sparse
package requires a signature Windows trusts, and that choice has
not been made. The options, with what each one costs and asks of
the user:

## Signing options (decision needed)

| Option | Cost | What the user sees | Notes |
| --- | --- | --- | --- |
| Self-signed certificate | Free | Must install/trust the cert (admin, scary prompt) or enable Developer Mode before the package installs | Fine for testing on your own machine; not shippable to strangers. The installer must never silently install a root cert. |
| Azure Trusted Signing | ~USD 10/month, identity validation required (individual validation has region limits) | Nothing; package installs cleanly, SmartScreen reputation builds over time | Cheapest clean path if eligible. Signs the MSIX (and could sign Setup/exe too). Certificate subject becomes the manifest Publisher. |
| OV code-signing certificate | ~USD 200-400/year, hardware token or cloud HSM | Nothing; SmartScreen warns until reputation builds | Traditional route. Publisher must match cert subject. |
| EV code-signing certificate | ~USD 300-500/year, hardware token | Nothing; immediate SmartScreen reputation | Most expensive, fastest trust. |
| Microsoft Store (MSIX via Partner Center) | One-time developer account fee, Store certification | Installs from Store; sparse/external-location model changes (full package instead) | Biggest change: Store packaging, updates through Store, certification rules. |

Recommendation: Azure Trusted Signing if identity validation is
available; otherwise an OV certificate. Self-signed stays a
local-test-only path.

Once a certificate exists, shipping is mechanical:

1. Set `Identity Publisher` in `AppxManifest.xml` to the exact
   certificate subject (currently the placeholder `CN=RustRAR`).
2. Keep `Identity Version` in step with the release version
   (CI checks this).
3. In CI, sign the packed package:
   `signtool sign /fd SHA256 /a /f cert.pfx /p <password> RustRAR.msix`
   (or the Trusted Signing action), with the certificate held as
   a CI secret, never in the repo.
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
signtool sign /fd SHA256 /a /f cert.pfx /p <password> RustRAR.msix
Add-AppxPackage -Path RustRAR.msix -ExternalLocation "$env:ProgramFiles\RustRAR"
```

Publisher in AppxManifest.xml must match the signing certificate
subject. Without a trusted cert, sideloading needs developer
mode / a trusted self-signed cert installed first; that is why
the NSIS installer does not silently install it yet.
Uninstall: `Get-AppxPackage RustRAR.ShellExtension | Remove-AppxPackage`.
