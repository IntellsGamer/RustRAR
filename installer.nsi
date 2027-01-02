; RustRAR installer: Program Files install, Explorer context menu,
; file associations, Start Menu/desktop shortcuts, Add/Remove Programs
; entry, uninstaller.
;
; Identity: everything this installer writes (version resource,
; Publisher, ProgId, shortcuts, context menu) says RustRAR, matching
; the app's in-window name and artwork.
;
; Shell registration is the exact original shape: ONE CLSID
; {B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D} ("RustRAR") serving the
; context menu, drag-drop and property pages through handler keys
; whose default value is that CLSID. No registry shell verbs are
; registered anywhere; the only shell\open entries are the ProgId
; (and Applications) open commands. Old installs wrote flat/cascaded
; verbs, per-extension shellex keys, per-user hide keys and three
; extra CLSIDs; install and uninstall both delete those stale keys
; so an upgrade or a removal leaves nothing of them behind.
;
; Version: CI passes /DVERSION=<version from Cargo.toml>; the fallback
; below is only for building the installer by hand. Keep it in sync
; with Cargo.toml, shell/Cargo.toml and README.md.
Unicode True
!ifndef VERSION
  !define VERSION "10.8.50"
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

; Stale per-extension keys from old installs: flat/cascaded verbs and
; shellex handlers under SystemFileAssociations, plus the per-user
; hide keys (the HKCU copies of those verb keys). HKCR is the union
; of HKLM\Software\Classes and HKCU\Software\Classes, so deleting
; both hives explicitly is what actually clears a key that exists
; in both (DeleteRegKey HKCR alone removes only one copy).
!macro DeleteStaleExtKeys EXT
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Open"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractHere"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractTo"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractFiles"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Test"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Convert"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Open"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractHere"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractTo"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractFiles"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Test"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR.Convert"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shell\RustRAR"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shellex\DropHandler"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shellex\DropHandler"
  DeleteRegKey HKLM "Software\Classes\SystemFileAssociations\.${EXT}\shellex\PropertySheetHandlers\RustRAR"
  DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.${EXT}\shellex\PropertySheetHandlers\RustRAR"
  ; Old per-extension ProgId RustRAR.<ext>. Skipped for zip/rev:
  ; registry names are case-insensitive, so RustRAR.zip/RustRAR.rev
  ; ARE the current RustRAR.ZIP/RustRAR.REV ProgIds.
  !if "${EXT}" != "zip"
  !if "${EXT}" != "rev"
  DeleteRegKey HKLM "Software\Classes\RustRAR.${EXT}"
  DeleteRegKey HKCU "Software\Classes\RustRAR.${EXT}"
  !endif
  !endif
  ClearErrors
!macroend

; One archive extension, registered the same way everywhere it
; appears: PerceivedType, OpenWithProgids, Default Apps Capabilities
; and Applications SupportedTypes, all pointing at PROGID (one of
; RustRAR / RustRAR.ZIP / RustRAR.REV; see the call sites). No verbs
; and no per-extension shellex keys: Explorer reaches the context
; menu, drop handler and property pages through the handler keys on
; *, Folder, lnkfile and the ProgIds. This extension set is the
; shell/src/lib.rs is_archive_ext set plus .rev (recovery volumes
; are registered here but are not archive-menu targets there).
;
; Double-click: the File associations component is the user's
; consent, so the HKCR default ProgId is claimed outright (like
; the original). Only claiming empty defaults left .rar/.zip with
; Windows' built-in ArchiveFolder/CompressedFolder and a picker
; on double-click. A per-user UserChoice is never overridden
; (Windows protects it anyway); Capabilities registration lets
; the user re-pick in Settings > Default apps / Open with.
!macro RegisterExt EXT PROGID
  !insertmacro DeleteStaleExtKeys "${EXT}"
  ; Stale OpenWithProgids entries (old installs pointed every
  ; extension at RustRAR.Archive); the current PROGID is written
  ; back below, so deleting all of ours first is safe.
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "RustRAR"
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "RustRAR.ZIP"
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "RustRAR.REV"
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "RustRAR.Archive"
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "RustRAR.${EXT}"
  DeleteRegValue HKCU "Software\Classes\.${EXT}\OpenWithProgids" "RustRAR"
  DeleteRegValue HKCU "Software\Classes\.${EXT}\OpenWithProgids" "RustRAR.ZIP"
  DeleteRegValue HKCU "Software\Classes\.${EXT}\OpenWithProgids" "RustRAR.REV"
  DeleteRegValue HKCU "Software\Classes\.${EXT}\OpenWithProgids" "RustRAR.Archive"
  DeleteRegValue HKCU "Software\Classes\.${EXT}\OpenWithProgids" "RustRAR.${EXT}"
  WriteRegStr HKCR ".${EXT}" "PerceivedType" "compressed"
  WriteRegStr HKCR ".${EXT}\OpenWithProgids" "${PROGID}" ""
  WriteRegStr HKLM "Software\RustRAR\Capabilities\FileAssociations" ".${EXT}" "${PROGID}"
  WriteRegStr HKCR "Applications\rustrar.exe\SupportedTypes" ".${EXT}" ""
  WriteRegStr HKCR ".${EXT}" "" "${PROGID}"
  ClearErrors
!macroend

; Exact inverse of RegisterExt, plus the stale-key cleanup and
; clearing the extension default if (and only if) it still points
; at one of our ProgIds. Without the default clearing, uninstall
; deleted the ProgIds but left .zip/.rar/.7z defaults dangling at
; them, breaking double-click after uninstall.
!macro UnregisterExt EXT PROGID
  !insertmacro DeleteStaleExtKeys "${EXT}"
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "${PROGID}"
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "RustRAR"
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "RustRAR.ZIP"
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "RustRAR.REV"
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "RustRAR.Archive"
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "RustRAR.${EXT}"
  DeleteRegValue HKCU "Software\Classes\.${EXT}\OpenWithProgids" "${PROGID}"
  DeleteRegValue HKCU "Software\Classes\.${EXT}\OpenWithProgids" "RustRAR"
  DeleteRegValue HKCU "Software\Classes\.${EXT}\OpenWithProgids" "RustRAR.ZIP"
  DeleteRegValue HKCU "Software\Classes\.${EXT}\OpenWithProgids" "RustRAR.REV"
  DeleteRegValue HKCU "Software\Classes\.${EXT}\OpenWithProgids" "RustRAR.Archive"
  DeleteRegValue HKCU "Software\Classes\.${EXT}\OpenWithProgids" "RustRAR.${EXT}"
  DeleteRegValue HKLM "Software\RustRAR\Capabilities\FileAssociations" ".${EXT}"
  DeleteRegValue HKCR "Applications\rustrar.exe\SupportedTypes" ".${EXT}"
  ReadRegStr $PrevDefault HKCR ".${EXT}" "PerceivedType"
  StrCmp $PrevDefault "compressed" 0 +2
  DeleteRegValue HKCR ".${EXT}" "PerceivedType"
  ; Per-user default first, then the machine default HKCR falls
  ; back to once the per-user one is gone.
  ReadRegStr $PrevDefault HKCU "Software\Classes\.${EXT}" ""
  StrCmp $PrevDefault "RustRAR" clear_hkcu_default_${EXT}
  StrCmp $PrevDefault "RustRAR.ZIP" clear_hkcu_default_${EXT}
  StrCmp $PrevDefault "RustRAR.REV" clear_hkcu_default_${EXT}
  StrCmp $PrevDefault "RustRAR.Archive" clear_hkcu_default_${EXT}
  StrCmp $PrevDefault "RustRAR.${EXT}" clear_hkcu_default_${EXT}
  Goto keep_hkcu_default_${EXT}
  clear_hkcu_default_${EXT}:
  DeleteRegValue HKCU "Software\Classes\.${EXT}" ""
  keep_hkcu_default_${EXT}:
  ReadRegStr $PrevDefault HKCR ".${EXT}" ""
  StrCmp $PrevDefault "RustRAR" clear_hkcr_default_${EXT}
  StrCmp $PrevDefault "RustRAR.ZIP" clear_hkcr_default_${EXT}
  StrCmp $PrevDefault "RustRAR.REV" clear_hkcr_default_${EXT}
  StrCmp $PrevDefault "RustRAR.Archive" clear_hkcr_default_${EXT}
  StrCmp $PrevDefault "RustRAR.${EXT}" clear_hkcr_default_${EXT}
  Goto keep_hkcr_default_${EXT}
  clear_hkcr_default_${EXT}:
  DeleteRegValue HKCR ".${EXT}" ""
  keep_hkcr_default_${EXT}:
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
  File "assets\rarnew.dat"
  IfErrors install_file_failed
  File "assets\zipnew.dat"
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

  ; Stale shell registration from old installs: the three extra
  ; CLSIDs and their Approved entries, the flat/cascaded verbs on
  ; * / Directory / Directory\Background / Drive, the per-user hide
  ; keys for those verbs, and the Directory context-menu handler
  ; (superseded by Folder below). Deleted unconditionally so an
  ; upgrade cannot leave the old verbs next to the handler keys.
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  DeleteRegKey HKLM "Software\Classes\*\shell\RustRAR.AddToZip"
  DeleteRegKey HKLM "Software\Classes\*\shell\RustRAR.AddDialog"
  DeleteRegKey HKLM "Software\Classes\*\shell\RustRAR"
  DeleteRegKey HKCU "Software\Classes\*\shell\RustRAR.AddToZip"
  DeleteRegKey HKCU "Software\Classes\*\shell\RustRAR.AddDialog"
  DeleteRegKey HKCU "Software\Classes\*\shell\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Directory\shell\RustRAR.AddToZip"
  DeleteRegKey HKLM "Software\Classes\Directory\shell\RustRAR.AddDialog"
  DeleteRegKey HKLM "Software\Classes\Directory\shell\RustRAR"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\RustRAR.AddToZip"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\RustRAR.AddDialog"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Directory\Background\shell\RustRAR"
  DeleteRegKey HKCU "Software\Classes\Directory\Background\shell\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Drive\shell\RustRAR"
  DeleteRegKey HKCU "Software\Classes\Drive\shell\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Directory\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCU "Software\Classes\Directory\shellex\ContextMenuHandlers\RustRAR"
  ClearErrors

  ; The one shell-extension CLSID: context menu, drag-drop and
  ; property pages are all served by this single class.
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}" "" "RustRAR"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}\InprocServer32" "" "$INSTDIR\RustRARExt.dll"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}\InprocServer32" "ThreadingModel" "Apartment"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}" "RustRAR"

  ; ProgIds: FriendlyTypeName, DefaultIcon, the open command, and
  ; the three handler keys (default value = the one CLSID). The
  ; shell\open default value is deleted so no stale verb label
  ; from an old install survives next to the command.
  WriteRegStr HKCR "RustRAR" "" "Archive"
  WriteRegStr HKCR "RustRAR" "FriendlyTypeName" "Archive"
  WriteRegStr HKCR "RustRAR\DefaultIcon" "" "$INSTDIR\rustrar.exe,0"
  DeleteRegValue HKCR "RustRAR\shell\open" ""
  WriteRegStr HKCR "RustRAR\shell\open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR "RustRAR\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "RustRAR\shellex\DropHandler" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "RustRAR\shellex\PropertySheetHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "RustRAR.ZIP" "" "ZIP archive"
  WriteRegStr HKCR "RustRAR.ZIP" "FriendlyTypeName" "ZIP archive"
  WriteRegStr HKCR "RustRAR.ZIP\DefaultIcon" "" "$INSTDIR\rustrar.exe,0"
  DeleteRegValue HKCR "RustRAR.ZIP\shell\open" ""
  WriteRegStr HKCR "RustRAR.ZIP\shell\open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR "RustRAR.ZIP\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "RustRAR.ZIP\shellex\DropHandler" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "RustRAR.ZIP\shellex\PropertySheetHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "RustRAR.REV" "" "Recovery volume"
  WriteRegStr HKCR "RustRAR.REV" "FriendlyTypeName" "Recovery volume"
  WriteRegStr HKCR "RustRAR.REV\DefaultIcon" "" "$INSTDIR\rustrar.exe,0"
  DeleteRegValue HKCR "RustRAR.REV\shell\open" ""
  WriteRegStr HKCR "RustRAR.REV\shell\open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR "RustRAR.REV\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "RustRAR.REV\shellex\DropHandler" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "RustRAR.REV\shellex\PropertySheetHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "RustRAR.Archive" "" "Archive"
  WriteRegStr HKCR "RustRAR.Archive" "FriendlyTypeName" "Archive"
  WriteRegStr HKCR "RustRAR.Archive\DefaultIcon" "" "$INSTDIR\rustrar.exe,0"
  DeleteRegValue HKCR "RustRAR.Archive\shell\open" ""
  WriteRegStr HKCR "RustRAR.Archive\shell\open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR "RustRAR.Archive\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "RustRAR.Archive\shellex\DropHandler" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "RustRAR.Archive\shellex\PropertySheetHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  ClearErrors

  ; Open with / Default apps registration.
  WriteRegStr HKCR "Applications\rustrar.exe" "FriendlyAppName" "RustRAR"
  WriteRegStr HKCR "Applications\rustrar.exe\DefaultIcon" "" "$INSTDIR\rustrar.exe,0"
  DeleteRegValue HKCR "Applications\rustrar.exe\shell\open" ""
  WriteRegStr HKCR "Applications\rustrar.exe\shell\open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKLM "Software\RustRAR\Capabilities" "ApplicationName" "RustRAR"
  WriteRegStr HKLM "Software\RustRAR\Capabilities" "ApplicationDescription" "RustRAR archive manager"
  WriteRegStr HKLM "Software\RustRAR\Capabilities" "ApplicationIcon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKLM "Software\RegisteredApplications" "RustRAR" "Software\RustRAR\Capabilities"
  ClearErrors

  SectionGetFlags ${SecAssoc} $0
  IntOp $0 $0 & 1
  StrCmp $0 0 skip_assoc
  ; Archive extensions: PerceivedType + OpenWithProgids +
  ; Capabilities + SupportedTypes + default ProgId, all from the
  ; one macro. zip/jar/zipx are ZIP-format (RustRAR.ZIP), rev is
  ; the recovery volume (RustRAR.REV), everything else RustRAR.
  !insertmacro RegisterExt "zip" "RustRAR.ZIP"
  !insertmacro RegisterExt "7z" "RustRAR"
  !insertmacro RegisterExt "rar" "RustRAR"
  !insertmacro RegisterExt "rev" "RustRAR.REV"
  !insertmacro RegisterExt "tar" "RustRAR"
  !insertmacro RegisterExt "tgz" "RustRAR"
  !insertmacro RegisterExt "gz" "RustRAR"
  !insertmacro RegisterExt "bz2" "RustRAR"
  !insertmacro RegisterExt "xz" "RustRAR"
  !insertmacro RegisterExt "zst" "RustRAR"
  !insertmacro RegisterExt "iso" "RustRAR"
  !insertmacro RegisterExt "cab" "RustRAR"
  !insertmacro RegisterExt "arj" "RustRAR"
  !insertmacro RegisterExt "lzh" "RustRAR"
  !insertmacro RegisterExt "jar" "RustRAR.ZIP"
  !insertmacro RegisterExt "zipx" "RustRAR.ZIP"
  !insertmacro RegisterExt "z" "RustRAR"
  !insertmacro RegisterExt "uue" "RustRAR"
  !insertmacro RegisterExt "lz" "RustRAR"
  !insertmacro RegisterExt "001" "RustRAR"
  !insertmacro RegisterExt "tbz2" "RustRAR"
  !insertmacro RegisterExt "txz" "RustRAR"
  !insertmacro RegisterExt "tzst" "RustRAR"
  !insertmacro RegisterExt "udf" "RustRAR"
  !insertmacro RegisterExt "tbz" "RustRAR"
  !insertmacro RegisterExt "uu" "RustRAR"
  !insertmacro RegisterExt "lha" "RustRAR"
  skip_assoc:
  SectionGetFlags ${SecShell} $0
  IntOp $0 $0 & 1
  StrCmp $0 0 skip_shell
  ; Handler keys, default value = the one CLSID: context menu on
  ; any file / folder / shortcut, drag-drop onto folder / drive,
  ; property pages on executables.
  WriteRegStr HKCR "*\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "Folder\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "lnkfile\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "Folder\shellex\DragDropHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "Drive\shellex\DragDropHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "exefile\shellex\PropertySheetHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  ; ShellNew: New > RAR archive / ZIP archive, created from the
  ; template files shipped next to the exe (not an empty NullFile).
  DeleteRegValue HKCR ".rar\ShellNew" "NullFile"
  DeleteRegValue HKCU "Software\Classes\.rar\ShellNew" "NullFile"
  WriteRegStr HKCR ".rar\ShellNew" "FileName" "$INSTDIR\rarnew.dat"
  DeleteRegValue HKCR ".zip\ShellNew" "NullFile"
  DeleteRegValue HKCU "Software\Classes\.zip\ShellNew" "NullFile"
  WriteRegStr HKCR ".zip\ShellNew" "FileName" "$INSTDIR\zipnew.dat"
  ClearErrors
  skip_shell:
  ; 32-bit shell extension for 32-bit hosts (WOW64 registry view):
  ; the same single CLSID, pointing at RustRARExt32.dll, with the
  ; context-menu and drag-drop handler keys.
  SetRegView 32
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  DeleteRegKey HKLM "Software\Classes\Directory\shellex\ContextMenuHandlers\RustRAR"
  ClearErrors
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}" "" "RustRAR"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}\InprocServer32" "" "$INSTDIR\RustRARExt32.dll"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}\InprocServer32" "ThreadingModel" "Apartment"
  SectionGetFlags ${SecShell} $0
  IntOp $0 $0 & 1
  StrCmp $0 0 skip_shell32
  WriteRegStr HKCR "*\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "Folder\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "lnkfile\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "Folder\shellex\DragDropHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "Drive\shellex\DragDropHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  skip_shell32:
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
  Delete "$INSTDIR\rarnew.dat"
  Delete "$INSTDIR\zipnew.dat"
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
  ; a default ProgId that points at one of ours and removing the
  ; OpenWithProgids entries. Per-user UserChoice/OpenWithList entries
  ; under HKCU belong to each user and are not touched here; Windows
  ; falls back cleanly once the ProgId is gone.
  !insertmacro UnregisterExt "zip" "RustRAR.ZIP"
  !insertmacro UnregisterExt "7z" "RustRAR"
  !insertmacro UnregisterExt "rar" "RustRAR"
  !insertmacro UnregisterExt "rev" "RustRAR.REV"
  !insertmacro UnregisterExt "tar" "RustRAR"
  !insertmacro UnregisterExt "tgz" "RustRAR"
  !insertmacro UnregisterExt "gz" "RustRAR"
  !insertmacro UnregisterExt "bz2" "RustRAR"
  !insertmacro UnregisterExt "xz" "RustRAR"
  !insertmacro UnregisterExt "zst" "RustRAR"
  !insertmacro UnregisterExt "iso" "RustRAR"
  !insertmacro UnregisterExt "cab" "RustRAR"
  !insertmacro UnregisterExt "arj" "RustRAR"
  !insertmacro UnregisterExt "lzh" "RustRAR"
  !insertmacro UnregisterExt "jar" "RustRAR.ZIP"
  !insertmacro UnregisterExt "zipx" "RustRAR.ZIP"
  !insertmacro UnregisterExt "z" "RustRAR"
  !insertmacro UnregisterExt "uue" "RustRAR"
  !insertmacro UnregisterExt "lz" "RustRAR"
  !insertmacro UnregisterExt "001" "RustRAR"
  !insertmacro UnregisterExt "tbz2" "RustRAR"
  !insertmacro UnregisterExt "txz" "RustRAR"
  !insertmacro UnregisterExt "tzst" "RustRAR"
  !insertmacro UnregisterExt "udf" "RustRAR"
  !insertmacro UnregisterExt "tbz" "RustRAR"
  !insertmacro UnregisterExt "uu" "RustRAR"
  !insertmacro UnregisterExt "lha" "RustRAR"

  ; Handler keys (exact inverse), plus stale old verb keys, per-user
  ; hide keys and the superseded Directory handler.
  DeleteRegKey HKLM "Software\Classes\*\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCU "Software\Classes\*\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Folder\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCU "Software\Classes\Folder\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\lnkfile\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCU "Software\Classes\lnkfile\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Folder\shellex\DragDropHandlers\RustRAR"
  DeleteRegKey HKCU "Software\Classes\Folder\shellex\DragDropHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Drive\shellex\DragDropHandlers\RustRAR"
  DeleteRegKey HKCU "Software\Classes\Drive\shellex\DragDropHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\exefile\shellex\PropertySheetHandlers\RustRAR"
  DeleteRegKey HKCU "Software\Classes\exefile\shellex\PropertySheetHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Directory\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCU "Software\Classes\Directory\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKLM "Software\Classes\*\shell\RustRAR.AddToZip"
  DeleteRegKey HKLM "Software\Classes\*\shell\RustRAR.AddDialog"
  DeleteRegKey HKLM "Software\Classes\*\shell\RustRAR"
  DeleteRegKey HKCU "Software\Classes\*\shell\RustRAR.AddToZip"
  DeleteRegKey HKCU "Software\Classes\*\shell\RustRAR.AddDialog"
  DeleteRegKey HKCU "Software\Classes\*\shell\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Directory\shell\RustRAR.AddToZip"
  DeleteRegKey HKLM "Software\Classes\Directory\shell\RustRAR.AddDialog"
  DeleteRegKey HKLM "Software\Classes\Directory\shell\RustRAR"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\RustRAR.AddToZip"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\RustRAR.AddDialog"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Directory\Background\shell\RustRAR"
  DeleteRegKey HKCU "Software\Classes\Directory\Background\shell\RustRAR"
  DeleteRegKey HKLM "Software\Classes\Drive\shell\RustRAR"
  DeleteRegKey HKCU "Software\Classes\Drive\shell\RustRAR"
  DeleteRegKey HKLM "Software\Classes\.rar\ShellNew"
  DeleteRegKey HKCU "Software\Classes\.rar\ShellNew"
  DeleteRegKey HKLM "Software\Classes\.zip\ShellNew"
  DeleteRegKey HKCU "Software\Classes\.zip\ShellNew"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\App Paths\rustrar.exe"
  DeleteRegKey HKCU "Software\RustRAR\Shell"
  ; The one CLSID and the three stale old CLSIDs, with their
  ; Approved entries.
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  ; 32-bit view: same CLSIDs and handler keys.
  SetRegView 32
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}"
  DeleteRegKey HKLM "Software\Classes\CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}"
  DeleteRegKey HKCR "*\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "Folder\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "lnkfile\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "Folder\shellex\DragDropHandlers\RustRAR"
  DeleteRegKey HKCR "Drive\shellex\DragDropHandlers\RustRAR"
  DeleteRegKey HKCR "Directory\shellex\ContextMenuHandlers\RustRAR"
  SetRegView 64
  ; ProgIds (machine and any settings-created per-user copies),
  ; Applications, Capabilities/RegisteredApplications, ARP entry.
  DeleteRegKey HKLM "Software\Classes\RustRAR"
  DeleteRegKey HKCU "Software\Classes\RustRAR"
  DeleteRegKey HKLM "Software\Classes\RustRAR.ZIP"
  DeleteRegKey HKCU "Software\Classes\RustRAR.ZIP"
  DeleteRegKey HKLM "Software\Classes\RustRAR.REV"
  DeleteRegKey HKCU "Software\Classes\RustRAR.REV"
  DeleteRegKey HKLM "Software\Classes\RustRAR.Archive"
  DeleteRegKey HKCU "Software\Classes\RustRAR.Archive"
  DeleteRegKey HKCR "Applications\rustrar.exe"
  DeleteRegValue HKLM "Software\RegisteredApplications" "RustRAR"
  DeleteRegKey HKLM "Software\RustRAR"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR"
  ClearErrors

  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
SectionEnd
