; RustRAR installer: Program Files install, Explorer context menu,
; file associations, Start Menu/desktop shortcuts, Add/Remove Programs
; entry, uninstaller.
;
; Identity: everything this installer writes (version resource,
; Publisher, ProgId, shortcuts, context menu) says RustRAR, matching
; the app's in-window name and artwork.
;
; Version: CI passes /DVERSION=<version from Cargo.toml>; the fallback
; below is only for building the installer by hand. Keep it in sync
; with Cargo.toml, shell/Cargo.toml and README.md.
Unicode True
!ifndef VERSION
  !define VERSION "10.8.21"
!endif
Name "RustRAR"
OutFile "RustRAR-Setup.exe"
InstallDir "$PROGRAMFILES64\RustRAR"
InstallDirRegKey HKLM "Software\RustRAR" "InstallDir"
RequestExecutionLevel admin
; Embedded manifest (applies to Setup.exe AND the generated
; Uninstall.exe, which NSIS builds from the same stub/manifest):
; without these the installer was DPI-virtualized (blurry text at
; >100% scaling), MAX_PATH-capped, and missing supportedOS, so
; Windows applied legacy compatibility shims. XPStyle on is what
; makes NSIS declare the Common-Controls v6 dependency (themed
; controls); it is the default, stated explicitly so it cannot
; silently regress. ManifestDPIAware true = system-DPI aware;
; NSIS does not handle WM_DPICHANGED, so PerMonitor would clip.
; LongPathAware: NSIS core file ops honor it; CreateShortcut does
; not, but shortcut targets here are short Program Files paths.
; Dark mode: NSIS has no dark UI support and no manifest entry
; enables it; the installer stays light like other NSIS setups.
XPStyle on
ManifestDPIAware true
ManifestLongPathAware true
ManifestSupportedOS Win7 Win8 Win8.1 Win10
SetCompressor /SOLID lzma
Icon "assets\rustrar.ico"
UninstallIcon "assets\rustrar.ico"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "RustRAR"
VIAddVersionKey "FileVersion" "${VERSION}.0"
VIAddVersionKey "ProductVersion" "${VERSION}.0"
VIAddVersionKey "CompanyName" "RustRAR"
VIAddVersionKey "FileDescription" "RustRAR Setup"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 RustRAR contributors"
VIAddVersionKey "OriginalFilename" "RustRAR-Setup.exe"

LicenseData "LICENSE"
Page license
Page components
Page directory
Page instfiles
UninstPage instfiles

Var MoveFailed
Var PrevDefault

; MoveAside <path>: get an existing exe/DLL out of the way so File (or
; uninstall) cannot half-fail on a locked file. A running exe and an
; Explorer-loaded DLL cannot be deleted or overwritten, but they can
; be renamed; the renamed copy is scheduled for deletion at reboot.
; Sets $MoveFailed=1 if the file is still at <path> afterwards, in
; which case the caller must Abort before changing anything else.
!macro MoveAside PATH TAG
  StrCpy $MoveFailed 0
  IfFileExists "${PATH}" 0 moveaside_done_${TAG}
  Delete "${PATH}"
  IfFileExists "${PATH}" 0 moveaside_done_${TAG}
  ; Locked. Clear stale asides first (unlocked ones go now; a pending
  ; reboot-delete keeps its name, so fall through to the .old2 name).
  Delete "${PATH}.old"
  Delete "${PATH}.old2"
  Rename "${PATH}" "${PATH}.old"
  IfFileExists "${PATH}" 0 moveaside_reap_${TAG}
  Rename "${PATH}" "${PATH}.old2"
  IfFileExists "${PATH}" 0 moveaside_reap_${TAG}
  StrCpy $MoveFailed 1
  Goto moveaside_done_${TAG}
  moveaside_reap_${TAG}:
  Delete /REBOOTOK "${PATH}.old"
  Delete /REBOOTOK "${PATH}.old2"
  moveaside_done_${TAG}:
  ClearErrors
!macroend

; One archive extension, registered the same way everywhere it
; appears: flat verbs (fallback if the DLL cannot load), the cascading
; ExplorerCommandHandler verb, OpenWithProgids, Default Apps
; Capabilities and Applications SupportedTypes. This extension set
; must match shell/src/lib.rs (VERB_KEYS and is_archive).
;
; Double-click: the File associations component is the user's
; consent, so the HKCR default ProgId is claimed outright (like
; the original). Only claiming empty defaults left .rar/.zip with
; Windows' built-in ArchiveFolder/CompressedFolder and a picker
; on double-click. A per-user UserChoice is never overridden
; (Windows protects it anyway); Capabilities registration lets
; the user re-pick in Settings > Default apps / Open with.
!macro RegisterExt EXT
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Open" "" "Open with RustRAR"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractHere" "" "Extract Here"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractHere\command" "" '"$INSTDIR\rustrar.exe" gui-extract-here "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractTo" "" "Extract to folder"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractTo\command" "" '"$INSTDIR\rustrar.exe" gui-extract-to "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractFiles" "" "Extract files..."
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractFiles\command" "" '"$INSTDIR\rustrar.exe" gui-extract "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Test" "" "Test archive"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Test\command" "" '"$INSTDIR\rustrar.exe" gui-test "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Convert" "" "Convert archive..."
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Convert\command" "" '"$INSTDIR\rustrar.exe" gui-convert "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Open" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractHere" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractTo" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractFiles" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Test" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Convert" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Open" "MultiSelectModel" "Single"
  ; Cascaded menus are the default (like the original): hide the
  ; flat verbs per-user so only the RustRAR submenu shows. Settings
  ; "Cascaded context menus" off removes these hide values.
  WriteRegStr HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Open" "ProgrammaticAccessOnly" ""
  WriteRegStr HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractHere" "ProgrammaticAccessOnly" ""
  WriteRegStr HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractTo" "ProgrammaticAccessOnly" ""
  WriteRegStr HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractFiles" "ProgrammaticAccessOnly" ""
  WriteRegStr HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Test" "ProgrammaticAccessOnly" ""
  WriteRegStr HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Convert" "ProgrammaticAccessOnly" ""
  WriteRegStr HKCR ".${EXT}" "PerceivedType" "compressed"
  WriteRegStr HKCR "RustRAR.${EXT}" "" "${EXT} archive"
  WriteRegStr HKCR "RustRAR.${EXT}" "FriendlyTypeName" "${EXT} archive"
  WriteRegStr HKCR "RustRAR.${EXT}\DefaultIcon" "" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "RustRAR.${EXT}\shell\open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR" "MUIVerb" "RustRAR"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR" "ExplorerCommandHandler" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR ".${EXT}\OpenWithProgids" "RustRAR.Archive" ""
  WriteRegStr HKLM "Software\RustRAR\Capabilities\FileAssociations" ".${EXT}" "RustRAR.Archive"
  WriteRegStr HKCR "Applications\rustrar.exe\SupportedTypes" ".${EXT}" ""
  ; Legacy IContextMenu (gated by LegacyContextMenus setting,
  ; default off) + drop-onto-archive handler.
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  WriteRegStr HKCR "RustRAR.${EXT}\shellex\DropHandler" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shellex\DropHandler" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shellex\PropertySheetHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  WriteRegStr HKCR ".${EXT}" "" "RustRAR.Archive"
  ClearErrors
!macroend

; Exact inverse of RegisterExt, plus clearing the extension default
; if (and only if) it still points at our ProgId. Without this,
; uninstall deleted RustRAR.Archive but left .zip/.rar/.7z defaults
; dangling at it, breaking double-click after uninstall.
!macro UnregisterExt EXT
  ; Delete HKLM explicitly: DeleteRegKey HKCR removes the HKCU copy
  ; first when the per-user hide key exists, leaving HKLM behind.
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Open"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractHere"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractTo"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractFiles"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Test"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Convert"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Open"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractHere"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractTo"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractFiles"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Test"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Convert"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR"
  DeleteRegKey HKCR "RustRAR.${EXT}"
  ; Settings-created per-user ProgId/default (HKCU classes), plus
  ; per-user flat-verb hide/full keys (cascaded-menus toggle).
  DeleteRegKey HKCU "Software\Classes\RustRAR.${EXT}"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Open"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractHere"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractTo"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractFiles"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Test"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Convert"
  ReadRegStr $PrevDefault HKCU "Software\Classes\.${EXT}" ""
  StrCmp $PrevDefault "RustRAR.${EXT}" 0 +2
  DeleteRegValue HKCU "Software\Classes\.${EXT}" ""
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shellex\DropHandler"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shellex\DropHandler"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shellex\PropertySheetHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shellex\PropertySheetHandlers\RustRAR"
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "RustRAR.Archive"
  ReadRegStr $PrevDefault HKCR ".${EXT}" ""
  StrCmp $PrevDefault "RustRAR.Archive" 0 +2
  DeleteRegValue HKCR ".${EXT}" ""
  ClearErrors
!macroend

Section "Desktop shortcut" SecDesktop
SectionEnd
Section "Start Menu shortcuts" SecStartMenu
SectionEnd
Section "File associations" SecAssoc
SectionEnd
Section "Explorer context menu" SecShell
SectionEnd
Section "Send to shortcut" SecSendTo
SectionEnd

Section "RustRAR" SecMain
  SectionIn RO
  SetShellVarContext all
  SetRegView 64
  SetOutPath "$INSTDIR"
  SetOverwrite on

  ; Locked-file preflight, DLL first (Explorer holds it): rename any
  ; existing copies aside before writing files or registry, and abort
  ; untouched if one cannot be moved, instead of half-installing.
  !insertmacro MoveAside "$INSTDIR\RustRARExt.dll" inst_dll
  StrCmp $MoveFailed 0 +3
  MessageBox MB_OK|MB_ICONSTOP "RustRAR could not replace RustRARExt.dll in $INSTDIR. Close Explorer windows and any RustRAR windows, then run Setup again. Nothing was installed."
  Abort
  !insertmacro MoveAside "$INSTDIR\rustrar.exe" inst_exe
  StrCmp $MoveFailed 0 +3
  MessageBox MB_OK|MB_ICONSTOP "RustRAR could not replace rustrar.exe in $INSTDIR. Close any RustRAR windows, then run Setup again."
  Abort

  ClearErrors
  File "target\release\rustrar.exe"
  IfErrors install_file_failed
  File "target\release\rustrar-sfx.exe"
  IfErrors install_file_failed
  File "target\release\RustRARExt.dll"
  IfErrors install_file_failed
  File "target\release\RustRARExt32.dll"
  IfErrors install_file_failed
  Delete "$INSTDIR\opengl32.dll"
  Delete "$INSTDIR\libgallium_wgl.dll"
  Delete "$INSTDIR\libglapi.dll"
  Delete "$INSTDIR\mesa\opengl32.dll"
  Delete "$INSTDIR\mesa\libgallium_wgl.dll"
  Delete "$INSTDIR\mesa\libglapi.dll"
  RMDir "$INSTDIR\mesa"
  File "README.md"
  IfErrors install_file_failed
  File "LICENSE"
  IfErrors install_file_failed
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  IfErrors install_file_failed
  Goto install_files_done
  install_file_failed:
  MessageBox MB_OK|MB_ICONSTOP "RustRAR could not write its files to $INSTDIR. Setup has stopped; no shortcuts or file associations were changed."
  Abort
  install_files_done:

  WriteRegStr HKLM "Software\RustRAR" "InstallDir" "$INSTDIR"

  ; Add/Remove Programs (UninstallString quoted: $INSTDIR may
  ; contain spaces).
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "DisplayName" "RustRAR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "DisplayIcon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "Publisher" "RustRAR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "DisplayVersion" "${VERSION}"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "NoRepair" 1
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "InstallLocation" "$INSTDIR"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "EstimatedSize" 8192

  ; Start Menu + desktop shortcuts (all users; SetOutPath above makes
  ; $INSTDIR their working directory). Uninstall deletes exactly these.
  SectionGetFlags ${SecStartMenu} $0
  IntOp $0 $0 & 1
  StrCmp $0 0 skip_startmenu
  CreateDirectory "$SMPROGRAMS\RustRAR"
  CreateShortcut "$SMPROGRAMS\RustRAR\RustRAR.lnk" "$INSTDIR\rustrar.exe" "" "$INSTDIR\rustrar.exe" 0 SW_SHOWNORMAL "" "RustRAR archive manager"
  CreateShortcut "$SMPROGRAMS\RustRAR\Uninstall RustRAR.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\Uninstall.exe" 0 SW_SHOWNORMAL "" "Uninstall RustRAR"
  skip_startmenu:
  SectionGetFlags ${SecDesktop} $0
  IntOp $0 $0 & 1
  StrCmp $0 0 skip_desktop
  CreateShortcut "$DESKTOP\RustRAR.lnk" "$INSTDIR\rustrar.exe" "" "$INSTDIR\rustrar.exe" 0 SW_SHOWNORMAL "" "RustRAR archive manager"
  skip_desktop:
  SectionGetFlags ${SecSendTo} $0
  IntOp $0 $0 & 1
  StrCmp $0 0 skip_sendto
  CreateShortcut "$APPDATA\Microsoft\Windows\SendTo\RustRAR.lnk" "$INSTDIR\rustrar.exe" "" "$INSTDIR\rustrar.exe" 0 SW_SHOWNORMAL "" "Add to archive with RustRAR"
  skip_sendto:

  ; Cascading Explorer menu (IExplorerCommand in RustRARExt.dll).
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}" "" "RustRAR Explorer Command"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}\InprocServer32" "" "$INSTDIR\RustRARExt.dll"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}\InprocServer32" "ThreadingModel" "Apartment"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}" "" "RustRAR Legacy Context Menu"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}\InprocServer32" "" "$INSTDIR\RustRARExt.dll"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}\InprocServer32" "ThreadingModel" "Apartment"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}" "" "RustRAR Drop Handler"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}\InprocServer32" "" "$INSTDIR\RustRARExt.dll"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}\InprocServer32" "ThreadingModel" "Apartment"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}" "RustRAR Explorer Command"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}" "RustRAR Legacy Context Menu"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}" "RustRAR Drop Handler"
  WriteRegStr HKCR "RustRAR.Archive\shellex\DropHandler" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}" "" "RustRAR Property Pages"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}\InprocServer32" "" "$INSTDIR\RustRARExt.dll"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}\InprocServer32" "ThreadingModel" "Apartment"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}" "RustRAR Property Pages"
  WriteRegStr HKCR "RustRAR.Archive\shellex\PropertySheetHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"

  ; ProgId + Open with / Default apps registration.
  WriteRegStr HKCR "RustRAR.Archive" "" "Archive"
  WriteRegStr HKCR "RustRAR.Archive" "FriendlyTypeName" "Archive"
  WriteRegStr HKCR "RustRAR.Archive\DefaultIcon" "" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "RustRAR.Archive\shell\open" "" "Open with RustRAR"
  WriteRegStr HKCR "RustRAR.Archive\shell\open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR "Applications\rustrar.exe" "FriendlyAppName" "RustRAR"
  WriteRegStr HKCR "Applications\rustrar.exe\DefaultIcon" "" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "Applications\rustrar.exe\shell\open" "" "Open with RustRAR"
  WriteRegStr HKCR "Applications\rustrar.exe\shell\open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKLM "Software\RustRAR\Capabilities" "ApplicationName" "RustRAR"
  WriteRegStr HKLM "Software\RustRAR\Capabilities" "ApplicationDescription" "RustRAR archive manager"
  WriteRegStr HKLM "Software\RustRAR\Capabilities" "ApplicationIcon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKLM "Software\RegisteredApplications" "RustRAR" "Software\RustRAR\Capabilities"

  SectionGetFlags ${SecAssoc} $0
  IntOp $0 $0 & 1
  StrCmp $0 0 skip_assoc
  ; Archive extensions: flat verbs + cascade + OpenWith + Capabilities
  ; + default-if-none, all from the one macro.
  !insertmacro RegisterExt "zip"
  !insertmacro RegisterExt "7z"
  !insertmacro RegisterExt "rar"
  !insertmacro RegisterExt "tar"
  !insertmacro RegisterExt "tgz"
  !insertmacro RegisterExt "gz"
  !insertmacro RegisterExt "bz2"
  !insertmacro RegisterExt "xz"
  !insertmacro RegisterExt "zst"
  !insertmacro RegisterExt "iso"
  !insertmacro RegisterExt "cab"
  !insertmacro RegisterExt "arj"
  !insertmacro RegisterExt "lzh"
  !insertmacro RegisterExt "jar"
  !insertmacro RegisterExt "zipx"
  !insertmacro RegisterExt "z"
  !insertmacro RegisterExt "uue"
  !insertmacro RegisterExt "lz"
  !insertmacro RegisterExt "001"
  !insertmacro RegisterExt "tbz2"
  !insertmacro RegisterExt "txz"
  !insertmacro RegisterExt "tzst"
  skip_assoc:
  SectionGetFlags ${SecShell} $0
  IntOp $0 $0 & 1
  StrCmp $0 0 skip_shell
  ; Any file / folder -> Add to archive (flat verbs + cascade).
  WriteRegStr HKCR "*\shell\RustRAR.AddToZip" "" "Add to ZIP archive"
  WriteRegStr HKCR "*\shell\RustRAR.AddToZip\command" "" '"$INSTDIR\rustrar.exe" add-to-zip "%1"'
  WriteRegStr HKCR "*\shell\RustRAR" "MUIVerb" "RustRAR"
  WriteRegStr HKCR "*\shell\RustRAR" "ExplorerCommandHandler" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "*\shell\RustRAR" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "Directory\shell\RustRAR.AddToZip" "" "Add to ZIP archive"
  WriteRegStr HKCR "Directory\shell\RustRAR.AddToZip\command" "" '"$INSTDIR\rustrar.exe" add-to-zip "%1"'
  WriteRegStr HKCR "Directory\shell\RustRAR" "MUIVerb" "RustRAR"
  WriteRegStr HKCR "Directory\shell\RustRAR" "ExplorerCommandHandler" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "Directory\shell\RustRAR" "Icon" "$INSTDIR\rustrar.exe,0"
  ; Legacy shellex handlers from <=1.1.1 (see RegisterExt).
  WriteRegStr HKCR "*\shell\RustRAR.AddDialog" "" "Add to archive..."
  WriteRegStr HKCR "*\shell\RustRAR.AddDialog\command" "" '"$INSTDIR\rustrar.exe" gui-add "%1"'
  WriteRegStr HKCR "*\shell\RustRAR.AddDialog" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCU "Software\Classes\*\shell\RustRAR.AddToZip" "ProgrammaticAccessOnly" ""
  WriteRegStr HKCU "Software\Classes\*\shell\RustRAR.AddDialog" "ProgrammaticAccessOnly" ""
  WriteRegStr HKCU "Software\Classes\Directory\shell\RustRAR.AddToZip" "ProgrammaticAccessOnly" ""
  WriteRegStr HKCU "Software\Classes\Directory\shell\RustRAR.AddDialog" "ProgrammaticAccessOnly" ""
  WriteRegStr HKCR "Directory\Background\shell\RustRAR" "MUIVerb" "RustRAR"
  WriteRegStr HKCR "Directory\Background\shell\RustRAR" "ExplorerCommandHandler" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "Directory\Background\shell\RustRAR" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "Drive\shell\RustRAR" "MUIVerb" "RustRAR"
  WriteRegStr HKCR "Drive\shell\RustRAR" "ExplorerCommandHandler" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "Drive\shell\RustRAR" "Icon" "$INSTDIR\rustrar.exe,0"
  ; ShellNew: New > RustRAR archive / ZIP archive (empty file)
  WriteRegStr HKCR ".rar\ShellNew" "NullFile" ""
  WriteRegStr HKCR ".zip\ShellNew" "NullFile" ""
  WriteRegStr HKCR "*\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  WriteRegStr HKCR "Directory\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  WriteRegStr HKCR "Folder\shellex\DragDropHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  WriteRegStr HKCR "Drive\shellex\DragDropHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  skip_shell:
  ; 32-bit shell extension for 32-bit hosts (WOW64 registry view).
  SetRegView 32
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}" "" "RustRAR Legacy Context Menu"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}\InprocServer32" "" "$INSTDIR\RustRARExt32.dll"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}\InprocServer32" "ThreadingModel" "Apartment"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}" "" "RustRAR Drop Handler"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}\InprocServer32" "" "$INSTDIR\RustRARExt32.dll"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}\InprocServer32" "ThreadingModel" "Apartment"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}" "" "RustRAR Property Pages"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}\InprocServer32" "" "$INSTDIR\RustRARExt32.dll"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}\InprocServer32" "ThreadingModel" "Apartment"
  WriteRegStr HKCR "*\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  WriteRegStr HKCR "Directory\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  WriteRegStr HKCR "Folder\shellex\DragDropHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  WriteRegStr HKCR "Drive\shellex\DragDropHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  SetRegView 64
  ; App Paths: Win+R rustrar
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\App Paths\rustrar.exe" "" "$INSTDIR\rustrar.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\App Paths\rustrar.exe" "Path" "$INSTDIR"

  ; Tell Explorer associations changed (SHCNE_ASSOCCHANGED).
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  SetRegView 64

  ; Files first, with the same locked-file handling as install: if
  ; the exe/DLL cannot be deleted or renamed aside, abort before
  ; touching registry or shortcuts so uninstall can simply be
  ; retried, instead of leaving a registered-but-deleted (or
  ; deleted-but-registered) half state.
  !insertmacro MoveAside "$INSTDIR\RustRARExt32.dll" un_dll32
  !insertmacro MoveAside "$INSTDIR\RustRARExt.dll" un_dll
  StrCmp $MoveFailed 0 +3
  MessageBox MB_OK|MB_ICONSTOP "RustRAR could not remove RustRARExt.dll from $INSTDIR. Close Explorer windows and any RustRAR windows, then run Uninstall again. Nothing was uninstalled."
  Abort
  !insertmacro MoveAside "$INSTDIR\rustrar.exe" un_exe
  StrCmp $MoveFailed 0 +3
  MessageBox MB_OK|MB_ICONSTOP "RustRAR could not remove rustrar.exe from $INSTDIR. Close any RustRAR windows, then run Uninstall again."
  Abort
  Delete "$INSTDIR\mesa\opengl32.dll"
  Delete "$INSTDIR\mesa\libgallium_wgl.dll"
  Delete "$INSTDIR\mesa\libglapi.dll"
  RMDir "$INSTDIR\mesa"
  Delete "$INSTDIR\rustrar-sfx.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR" ; left behind only if user files / pending .old remain

  Delete "$SMPROGRAMS\RustRAR\RustRAR.lnk"
  Delete "$SMPROGRAMS\RustRAR\Uninstall RustRAR.lnk"
  RMDir "$SMPROGRAMS\RustRAR"
  Delete "$DESKTOP\RustRAR.lnk"
  Delete "$APPDATA\Microsoft\Windows\SendTo\RustRAR.lnk"

  ; Archive extensions: exact inverse of install, including clearing
  ; a default ProgId that points at RustRAR.Archive and removing the
  ; OpenWithProgids entries. Per-user UserChoice/OpenWithList entries
  ; under HKCU belong to each user and are not touched here; Windows
  ; falls back cleanly once the ProgId is gone.
  !insertmacro UnregisterExt "zip"
  !insertmacro UnregisterExt "7z"
  !insertmacro UnregisterExt "rar"
  !insertmacro UnregisterExt "tar"
  !insertmacro UnregisterExt "tgz"
  !insertmacro UnregisterExt "gz"
  !insertmacro UnregisterExt "bz2"
  !insertmacro UnregisterExt "xz"
  !insertmacro UnregisterExt "zst"
  !insertmacro UnregisterExt "iso"
  !insertmacro UnregisterExt "cab"
  !insertmacro UnregisterExt "arj"
  !insertmacro UnregisterExt "lzh"
  !insertmacro UnregisterExt "jar"
  !insertmacro UnregisterExt "zipx"
  !insertmacro UnregisterExt "z"
  !insertmacro UnregisterExt "uue"
  !insertmacro UnregisterExt "lz"
  !insertmacro UnregisterExt "001"
  !insertmacro UnregisterExt "tbz2"
  !insertmacro UnregisterExt "txz"
  !insertmacro UnregisterExt "tzst"

  DeleteRegKey HKLM "Software\Classes\*\shell\RustRAR.AddToZip"
  DeleteRegKey HKLM "Software\Classes\*\shell\RustRAR.AddDialog"
  DeleteRegKey HKLM "Software\Classes\*\shell\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Directory\shell\RustRAR.AddToZip"
  DeleteRegKey HKLM "Software\Classes\Directory\shell\RustRAR"
  DeleteRegKey HKCR "*\shell\RustRAR.AddToZip"
  DeleteRegKey HKCR "*\shell\RustRAR.AddDialog"
  DeleteRegKey HKCR "*\shell\RustRAR"
  DeleteRegKey HKCR "*\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "Directory\shell\RustRAR.AddToZip"
  DeleteRegKey HKCU "Software\Classes\*\shell\RustRAR.AddToZip"
  DeleteRegKey HKCU "Software\Classes\*\shell\RustRAR.AddDialog"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\RustRAR.AddToZip"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\RustRAR.AddDialog"
  DeleteRegKey HKCR "Directory\shell\RustRAR"
  DeleteRegKey HKCR "Directory\Background\shell\RustRAR"
  DeleteRegKey HKCR "Drive\shell\RustRAR"
  DeleteRegKey HKCR "Directory\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR ".rar\ShellNew"
  DeleteRegKey HKCR ".zip\ShellNew"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\App Paths\rustrar.exe"
  DeleteRegKey HKCU "Software\RustRAR\Shell"
  DeleteRegKey HKCR "Folder\shellex\DragDropHandlers\RustRAR"
  DeleteRegKey HKCR "Drive\shellex\DragDropHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Folder\shellex\DragDropHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Drive\shellex\DragDropHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\*\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Directory\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  SetRegView 32
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  DeleteRegKey HKCR "*\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "Directory\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "Folder\shellex\DragDropHandlers\RustRAR"
  DeleteRegKey HKCR "Drive\shellex\DragDropHandlers\RustRAR"
  SetRegView 64
  DeleteRegKey HKCR "RustRAR.Archive"
  DeleteRegKey HKCR "Applications\rustrar.exe"
  DeleteRegValue HKLM "Software\RegisteredApplications" "RustRAR"
  DeleteRegKey HKLM "Software\RustRAR"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR"

  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
SectionEnd
