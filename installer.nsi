; RustRAR installer - mirrors the WinRAR eval installer's footprint:
; Program Files install, Explorer context menu, file associations,
; Start Menu shortcuts, Add/Remove Programs entry, uninstaller.
Unicode True
Name "RustRAR"
OutFile "RustRAR-Setup.exe"
InstallDir "$PROGRAMFILES64\RustRAR"
InstallDirRegKey HKLM "Software\RustRAR" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
Icon "assets\rustrar.ico"
UninstallIcon "assets\rustrar.ico"
VIProductVersion "1.1.1.0"
VIAddVersionKey "ProductName" "WinRAR"
VIAddVersionKey "FileVersion" "1.1.1.0"
VIAddVersionKey "CompanyName" "RustRAR"

Page directory
Page instfiles
UninstPage instfiles

Section "RustRAR" SecMain
  SetShellVarContext all
  SetOutPath "$INSTDIR"
  File "target\release\rustrar.exe"
  File "target\release\RustRARExt.dll"
  File "README.md"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\RustRAR" "InstallDir" "$INSTDIR"

  ; Add/Remove Programs
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "DisplayName" "RustRAR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "UninstallString" "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "DisplayIcon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "Publisher" "RustRAR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR" "DisplayVersion" "1.1.1"

  ; Start Menu
  CreateDirectory "$SMPROGRAMS\RustRAR"
  CreateShortcut "$SMPROGRAMS\RustRAR\RustRAR.lnk" "$INSTDIR\rustrar.exe"
  CreateShortcut "$SMPROGRAMS\RustRAR\Uninstall RustRAR.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortcut "$DESKTOP\RustRAR.lnk" "$INSTDIR\rustrar.exe"

  ; Explorer context menu: archives
  WriteRegStr HKCR "SystemFileAssociations\.zip\shell\RustRAR.Open" "" "Open with RustRAR"
  WriteRegStr HKCR "SystemFileAssociations\.zip\shell\RustRAR.Open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.zip\shell\RustRAR.ExtractHere" "" "Extract Here"
  WriteRegStr HKCR "SystemFileAssociations\.zip\shell\RustRAR.ExtractHere\command" "" '"$INSTDIR\rustrar.exe" extract-here "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.zip\shell\RustRAR.ExtractTo" "" "Extract to folder"
  WriteRegStr HKCR "SystemFileAssociations\.zip\shell\RustRAR.ExtractTo\command" "" '"$INSTDIR\rustrar.exe" extract-to "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.7z\shell\RustRAR.Open" "" "Open with RustRAR"
  WriteRegStr HKCR "SystemFileAssociations\.7z\shell\RustRAR.Open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.7z\shell\RustRAR.ExtractHere" "" "Extract Here"
  WriteRegStr HKCR "SystemFileAssociations\.7z\shell\RustRAR.ExtractHere\command" "" '"$INSTDIR\rustrar.exe" extract-here "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.7z\shell\RustRAR.ExtractTo" "" "Extract to folder"
  WriteRegStr HKCR "SystemFileAssociations\.7z\shell\RustRAR.ExtractTo\command" "" '"$INSTDIR\rustrar.exe" extract-to "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.rar\shell\RustRAR.Open" "" "Open with RustRAR"
  WriteRegStr HKCR "SystemFileAssociations\.rar\shell\RustRAR.Open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.rar\shell\RustRAR.ExtractHere" "" "Extract Here"
  WriteRegStr HKCR "SystemFileAssociations\.rar\shell\RustRAR.ExtractHere\command" "" '"$INSTDIR\rustrar.exe" extract-here "%1"'

  ; Explorer context menu: any file / folder -> Add to ZIP
  WriteRegStr HKCR "*\shell\RustRAR.AddToZip" "" "Add to ZIP archive"
  WriteRegStr HKCR "*\shell\RustRAR.AddToZip\command" "" '"$INSTDIR\rustrar.exe" add-to-zip "%1"'
  WriteRegStr HKCR "Directory\shell\RustRAR.AddToZip" "" "Add to ZIP archive"
  WriteRegStr HKCR "Directory\shell\RustRAR.AddToZip\command" "" '"$INSTDIR\rustrar.exe" add-to-zip "%1"'

  ; Cascading Explorer menu (IExplorerCommand in RustRARExt.dll).
  ; ExplorerCommandHandler verb = Win11-compatible cascade; the
  ; shellex ContextMenuHandlers keys are the classic fallback.
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}" "" "RustRAR Explorer Command"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}\InprocServer32" "" "$INSTDIR\RustRARExt.dll"
  WriteRegStr HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}\InprocServer32" "ThreadingModel" "Apartment"
  WriteRegStr HKCR "SystemFileAssociations\.zip\shell\RustRAR" "MUIVerb" "RustRAR"
  WriteRegStr HKCR "SystemFileAssociations\.zip\shell\RustRAR" "ExplorerCommandHandler" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "SystemFileAssociations\.zip\shell\RustRAR" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "SystemFileAssociations\.7z\shell\RustRAR" "MUIVerb" "RustRAR"
  WriteRegStr HKCR "SystemFileAssociations\.7z\shell\RustRAR" "ExplorerCommandHandler" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "SystemFileAssociations\.7z\shell\RustRAR" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "SystemFileAssociations\.rar\shell\RustRAR" "MUIVerb" "RustRAR"
  WriteRegStr HKCR "SystemFileAssociations\.rar\shell\RustRAR" "ExplorerCommandHandler" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "SystemFileAssociations\.rar\shell\RustRAR" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "SystemFileAssociations\.tar\shell\RustRAR" "MUIVerb" "RustRAR"
  WriteRegStr HKCR "SystemFileAssociations\.tar\shell\RustRAR" "ExplorerCommandHandler" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "SystemFileAssociations\.tar\shell\RustRAR" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "*\shell\RustRAR" "MUIVerb" "RustRAR"
  WriteRegStr HKCR "*\shell\RustRAR" "ExplorerCommandHandler" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "*\shell\RustRAR" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "Directory\shell\RustRAR" "MUIVerb" "RustRAR"
  WriteRegStr HKCR "Directory\shell\RustRAR" "ExplorerCommandHandler" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "Directory\shell\RustRAR" "Icon" "$INSTDIR\rustrar.exe,0"
  WriteRegStr HKCR "SystemFileAssociations\.zip\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "SystemFileAssociations\.7z\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "SystemFileAssociations\.rar\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  WriteRegStr HKCR "*\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"

  ; File associations (open with RustRAR)
  WriteRegStr HKCR "RustRAR.Archive" "" "Archive"
  WriteRegStr HKCR "RustRAR.Archive\shell\open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR ".zip\OpenWithProgids" "RustRAR.Archive" ""
  WriteRegStr HKCR ".7z\OpenWithProgids" "RustRAR.Archive" ""
  WriteRegStr HKCR ".rar\OpenWithProgids" "RustRAR.Archive" ""
  WriteRegStr HKCR ".tar\OpenWithProgids" "RustRAR.Archive" ""
  WriteRegStr HKCR ".gz\OpenWithProgids" "RustRAR.Archive" ""
  WriteRegStr HKCR ".tgz\OpenWithProgids" "RustRAR.Archive" ""
  WriteRegStr HKCR "RustRAR.Archive\DefaultIcon" "" "$INSTDIR\rustrar.exe,0"
  ; Default handler only where no user choice exists (UserChoice wins anyway)
  ReadRegStr $0 HKCR ".zip" ""
  StrCmp $0 "" 0 +2
  WriteRegStr HKCR ".zip" "" "RustRAR.Archive"
  ReadRegStr $0 HKCR ".rar" ""
  StrCmp $0 "" 0 +2
  WriteRegStr HKCR ".rar" "" "RustRAR.Archive"
  ReadRegStr $0 HKCR ".7z" ""
  StrCmp $0 "" 0 +2
  WriteRegStr HKCR ".7z" "" "RustRAR.Archive"
  ; verb symmetry: ExtractTo for rar/tar, Open/ExtractHere/ExtractTo tar
  WriteRegStr HKCR "SystemFileAssociations\.rar\shell\RustRAR.ExtractTo" "" "Extract to folder"
  WriteRegStr HKCR "SystemFileAssociations\.rar\shell\RustRAR.ExtractTo\command" "" '"$INSTDIR\rustrar.exe" extract-to "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.tar\shell\RustRAR.Open" "" "Open with RustRAR"
  WriteRegStr HKCR "SystemFileAssociations\.tar\shell\RustRAR.Open\command" "" '"$INSTDIR\rustrar.exe" "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.tar\shell\RustRAR.ExtractHere" "" "Extract Here"
  WriteRegStr HKCR "SystemFileAssociations\.tar\shell\RustRAR.ExtractHere\command" "" '"$INSTDIR\rustrar.exe" extract-here "%1"'
  WriteRegStr HKCR "SystemFileAssociations\.tar\shell\RustRAR.ExtractTo" "" "Extract to folder"
  WriteRegStr HKCR "SystemFileAssociations\.tar\shell\RustRAR.ExtractTo\command" "" '"$INSTDIR\rustrar.exe" extract-to "%1"'
  WriteRegStr HKCR "Directory\shellex\ContextMenuHandlers\RustRAR" "" "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  DeleteRegKey HKCR "CLSID\{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}"
  DeleteRegKey HKCR "SystemFileAssociations\.zip\shell\RustRAR"
  DeleteRegKey HKCR "SystemFileAssociations\.7z\shell\RustRAR"
  DeleteRegKey HKCR "SystemFileAssociations\.rar\shell\RustRAR"
  DeleteRegKey HKCR "SystemFileAssociations\.tar\shell\RustRAR"
  DeleteRegKey HKCR "*\shell\RustRAR"
  DeleteRegKey HKCR "Directory\shell\RustRAR"
  DeleteRegKey HKCR "SystemFileAssociations\.zip\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "SystemFileAssociations\.7z\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "SystemFileAssociations\.rar\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegKey HKCR "*\shellex\ContextMenuHandlers\RustRAR"
  Delete "$INSTDIR\rustrar.exe"
  Delete "$INSTDIR\RustRARExt.dll"
  IfFileExists "$INSTDIR\RustRARExt.dll" 0 +3
  Rename /REBOOTOK "$INSTDIR\RustRARExt.dll" "$INSTDIR\RustRARExt.dll.old"
  Delete /REBOOTOK "$INSTDIR\RustRARExt.dll.old"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\RustRAR\RustRAR.lnk"
  Delete "$SMPROGRAMS\RustRAR\Uninstall RustRAR.lnk"
  RMDir "$SMPROGRAMS\RustRAR"
  Delete "$DESKTOP\RustRAR.lnk"
  DeleteRegKey HKLM "Software\RustRAR"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\RustRAR"
  DeleteRegKey HKCR "SystemFileAssociations\.zip\shell\RustRAR.Open"
  DeleteRegKey HKCR "SystemFileAssociations\.zip\shell\RustRAR.ExtractHere"
  DeleteRegKey HKCR "SystemFileAssociations\.zip\shell\RustRAR.ExtractTo"
  DeleteRegKey HKCR "SystemFileAssociations\.7z\shell\RustRAR.Open"
  DeleteRegKey HKCR "SystemFileAssociations\.7z\shell\RustRAR.ExtractHere"
  DeleteRegKey HKCR "SystemFileAssociations\.7z\shell\RustRAR.ExtractTo"
  DeleteRegKey HKCR "SystemFileAssociations\.rar\shell\RustRAR.Open"
  DeleteRegKey HKCR "SystemFileAssociations\.rar\shell\RustRAR.ExtractHere"
  DeleteRegKey HKCR "*\shell\RustRAR.AddToZip"
  DeleteRegKey HKCR "Directory\shell\RustRAR.AddToZip"
  DeleteRegKey HKCR "SystemFileAssociations\.rar\shell\RustRAR.ExtractTo"
  DeleteRegKey HKCR "SystemFileAssociations\.tar\shell\RustRAR.Open"
  DeleteRegKey HKCR "SystemFileAssociations\.tar\shell\RustRAR.ExtractHere"
  DeleteRegKey HKCR "SystemFileAssociations\.tar\shell\RustRAR.ExtractTo"
  DeleteRegKey HKCR "Directory\shellex\ContextMenuHandlers\RustRAR"
  DeleteRegValue HKCR ".zip\OpenWithProgids" "RustRAR.Archive"
  DeleteRegValue HKCR ".7z\OpenWithProgids" "RustRAR.Archive"
  DeleteRegValue HKCR ".rar\OpenWithProgids" "RustRAR.Archive"
  DeleteRegValue HKCR ".tar\OpenWithProgids" "RustRAR.Archive"
  DeleteRegValue HKCR ".gz\OpenWithProgids" "RustRAR.Archive"
  DeleteRegValue HKCR ".tgz\OpenWithProgids" "RustRAR.Archive"
  DeleteRegKey HKCR "RustRAR.Archive"
SectionEnd
