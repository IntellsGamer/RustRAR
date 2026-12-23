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
  !define VERSION "9.9.0"
!endif
Name "RustRAR"
OutFile "RustRAR-Setup.exe"
InstallDir "$PROGRAMFILES64\RustRAR"
InstallDirRegKey HKLM "Software\RustRAR" "InstallDir"
RequestExecutionLevel admin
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
; Double-click: the HKCR default ProgId is only claimed where the
; extension has none. An existing default / per-user UserChoice is
; never overridden (Windows protects UserChoice anyway); the
; Capabilities + RegisteredApplications registration below is what
; lets the user pick RustRAR in Settings > Default apps / Open with.
!macro RegisterExt EXT
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Open" "" "Open with RustRAR"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractHere" "" "Extract Here"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractHere\command" "" '"$INSTDIR\rustrar.exe" extract-here "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractTo" "" "Extract to folder"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractTo\command" "" '"$INSTDIR\rustrar.exe" extract-to "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR" "MUIVerb" "RustRAR"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR" "ExplorerCommandHandler" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR ".${EXT}\OpenWithProgids" "RustRAR.Archive" ""
  WriteRegStr HKLM "Software\RustRAR\Capabilities\FileAssociations" ".${EXT}" "RustRAR.Archive"
  WriteRegStr HKCR "Applications\rustrar.exe\SupportedTypes" ".${EXT}" ""
  ; Legacy shellex handler from <=1.1.1: the DLL has no IContextMenu,
  ; so that key could never load. Remove it on upgrade.
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shellex\ContextMenuHandlers\RustRAR"
  ReadRegStr $PrevDefault HKCR ".${EXT}" ""
  StrCmp $PrevDefault "" 0 +2
  WriteRegStr HKCR ".${EXT}" "" "RustRAR.Archive"
  ClearErrors
!macroend

; Exact inverse of RegisterExt, plus clearing the extension default
; if (and only if) it still points at our ProgId. Without this,
; uninstall deleted RustRAR.Archive but left .zip/.rar/.7z defaults
; dangling at it, breaking double-click after uninstall.
!macro UnregisterExt EXT
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.Open"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractHere"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR.ExtractTo"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shell\RustRAR"
  DeleteRegKey HKCR "SystemFileAssociations\.${EXT}\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegValue HKCR ".${EXT}\OpenWithProgids" "RustRAR.Archive"
  ReadRegStr $PrevDefault HKCR ".${EXT}" ""
  StrCmp $PrevDefault "RustRAR.Archive" 0 +2
  DeleteRegValue HKCR ".${EXT}" ""
  ClearErrors
!macroend

Section "RustRAR" SecMain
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
  File "target\release\RustRARExt.dll"
  IfErrors install_file_failed
  SetOutPath "$INSTDIR\mesa"
  File "target\release\opengl32.dll"
  IfErrors install_file_failed
  File "target\release\libgallium_wgl.dll"
  IfErrors install_file_failed
  File "target\release\libglapi.dll"
  IfErrors install_file_failed
  SetOutPath "$INSTDIR"
  Delete "$INSTDIR\opengl32.dll"
  Delete "$INSTDIR\libgallium_wgl.dll"
  Delete "$INSTDIR\libglapi.dll"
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

  ; Start Menu + desktop shortcuts (all users; SetOutPath above makes
  ; $INSTDIR their working directory). Uninstall deletes exactly these.
  CreateDirectory "$SMPROGRAMS\RustRAR"
  CreateShortcut "$SMPROGRAMS\RustRAR\RustRAR.lnk" "$INSTDIR\rustrar.exe" "" "$INSTDIR\rustrar.exe" 0 SW_SHOWNORMAL "" "RustRAR archive manager"
  CreateShortcut "$SMPROGRAMS\RustRAR\Uninstall RustRAR.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\Uninstall.exe" 0 SW_SHOWNORMAL "" "Uninstall RustRAR"
  CreateShortcut "$DESKTOP\RustRAR.lnk" "$INSTDIR\rustrar.exe" "" "$INSTDIR\rustrar.exe" 0 SW_SHOWNORMAL "" "RustRAR archive manager"

  ; Cascading Explorer menu (IExplorerCommand in RustRARExt.dll).
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}" "" "RustRAR Explorer Command"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}\InprocServer32" "" "$INSTDIR\RustRARExt.dll"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}\InprocServer32" "ThreadingModel" "Apartment"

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

  ; Any file / folder -> Add to ZIP (flat verb + cascade).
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
  DeleteRegKey HKCR "*\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "Directory\shellex\ContextMenuHandlers\RustRAR"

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
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR" ; left behind only if user files / pending .old remain

  Delete "$SMPROGRAMS\RustRAR\RustRAR.lnk"
  Delete "$SMPROGRAMS\RustRAR\Uninstall RustRAR.lnk"
  RMDir "$SMPROGRAMS\RustRAR"
  Delete "$DESKTOP\RustRAR.lnk"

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

  DeleteRegKey HKCR "*\shell\RustRAR.AddToZip"
  DeleteRegKey HKCR "*\shell\RustRAR"
  DeleteRegKey HKCR "*\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "Directory\shell\RustRAR.AddToZip"
  DeleteRegKey HKCR "Directory\shell\RustRAR"
  DeleteRegKey HKCR "Directory\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  DeleteRegKey HKCR "RustRAR.Archive"
  DeleteRegKey HKCR "Applications\rustrar.exe"
  DeleteRegValue HKLM "Software\RegisteredApplications" "RustRAR"
  DeleteRegKey HKLM "Software\RustRAR"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR"

  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
SectionEnd
