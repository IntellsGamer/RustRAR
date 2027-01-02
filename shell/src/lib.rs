//! RustRARExt: Explorer shell extension for RustRAR.
//!
//! One registered CLSID answers every shell role, matching
//! the original installer's registration shape: no registry
//! shell verbs anywhere.
//! - IExplorerCommand cascade, reached only through the
//!   sparse MSIX first-level verb (* + Directory).
//! - IShellExtInit + IContextMenu for the classic menu
//!   (ContextMenuHandlers on *, Folder, lnkfile, archive
//!   ProgIds) and right-drag DragDropHandlers (Folder/Drive).
//!   CascadedMenus picks submenu vs flat items.
//! - IDropTarget + IPersistFile drop handler on the ProgIds:
//!   files dropped on an archive icon are added to it.
//! - IShellPropSheetExt property pages (Archive / Comment)
//!   on the ProgIds and exefile (SFX).
//! Registration is done by the NSIS installer or
//! DllRegisterServer; both must write/delete the same keys.
//!
//! On non-Windows targets this crate is an empty stub so the workspace
//! builds everywhere; the real implementation is cfg(windows).
#![allow(non_snake_case)] // DLL file name is RustRARExt.dll by design

#[cfg(not(windows))]
pub const STUB: &str = "RustRARExt is Windows-only";

#[cfg(windows)]
mod imp {
    use std::cell::{Cell, RefCell};
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use windows::core::*;
    use windows::Win32::Foundation::*;
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows::Win32::System::Com::*;
    use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
    use windows::Win32::System::Ole::{
        IDropTarget, IDropTarget_Impl, ReleaseStgMedium, CF_HDROP, DROPEFFECT, DROPEFFECT_COPY,
        DROPEFFECT_NONE,
    };
    use windows::Win32::System::Registry::*;
    use windows::Win32::System::SystemServices::MODIFIERKEYS_FLAGS;
    use windows::Win32::UI::Controls::{
        CreatePropertySheetPageW, DestroyPropertySheetPage, LPFNSVADDPROPSHEETPAGE, PROPSHEETPAGEW,
        PROPSHEETPAGEW_0, PSPCB_MESSAGE, PSPCB_RELEASE, PSP_DLGINDIRECT, PSP_USECALLBACK,
        PSP_USETITLE,
    };
    use windows::Win32::UI::Shell::Common::ITEMIDLIST;
    use windows::Win32::UI::Shell::*;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreatePopupMenu, CreateWindowExW, DestroyMenu, GetClientRect, GetDlgItem,
        GetWindowLongPtrW, InsertMenuW, MoveWindow, SendMessageW, SetWindowLongPtrW, DLGTEMPLATE,
        GWLP_USERDATA, HMENU, MF_BYPOSITION, MF_POPUP, MF_SEPARATOR, MF_STRING, WINDOW_EX_STYLE,
        WINDOW_STYLE,
    };

    /// CLSID of the root RustRAR explorer command.
    pub const CLSID_RUSTRAR: GUID = GUID::from_u128(0xb7e1c4a2_5d3f_4a9b_8e6c_1f2d3a4b5c6d);
    pub const CLSID_STR: &str = "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}";
    /// CLSID of the legacy IContextMenu handler (also right-drag).
    pub const CLSID_LEGACY: GUID = GUID::from_u128(0xb7e1c4a2_5d3f_4a9b_8e6c_1f2d3a4b5c6e);
    pub const LEGACY_CLSID_STR: &str = "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6E}";
    /// CLSID of the drop-onto-archive handler.
    pub const CLSID_DROP: GUID = GUID::from_u128(0xb7e1c4a2_5d3f_4a9b_8e6c_1f2d3a4b5c6f);
    pub const DROP_CLSID_STR: &str = "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6F}";
    /// CLSID of the Archive/Comment property-sheet extension.
    pub const CLSID_PROPS: GUID = GUID::from_u128(0xb7e1c4a2_5d3f_4a9b_8e6c_1f2d3a4b5c6a);
    pub const PROPS_CLSID_STR: &str = "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6A}";

    static MODULE: AtomicUsize = AtomicUsize::new(0);
    /// Live COM objects + LockServer count. DllCanUnloadNow must not
    /// return S_OK while Explorer still holds our objects, or it
    /// unloads the DLL under them and Explorer crashes.
    static OBJECTS: AtomicUsize = AtomicUsize::new(0);

    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Root,
        Open,
        ExtractFiles,
        ExtractHere,
        ExtractTo,
        ExtractEach,
        AddDialog,
        AddToRar,
        AddToZip,
        CompressRarEmail,
        CompressEmail,
        Test,
        Convert,
    }

    impl Kind {
        fn title(self) -> &'static str {
            match self {
                Kind::Root => "RustRAR",
                Kind::Open => "Open with RustRAR",
                Kind::ExtractFiles => "Extract files...",
                Kind::ExtractHere => "Extract here",
                Kind::ExtractTo => "Extract to folder",
                Kind::ExtractEach => "Extract each archive to separate folder",
                Kind::AddDialog => "Add to archive...",
                Kind::AddToRar => "Add to RAR archive",
                Kind::AddToZip => "Add to ZIP archive",
                Kind::CompressRarEmail => "Compress to RAR and email",
                Kind::CompressEmail => "Compress and email...",
                Kind::Test => "Test archive",
                Kind::Convert => "Convert archive...",
            }
        }
        fn setting_name(self) -> &'static str {
            match self {
                Kind::Root => "CascadedMenus",
                Kind::Open => "ItemOpen",
                Kind::ExtractFiles => "ItemExtractFiles",
                Kind::ExtractHere => "ItemExtractHere",
                Kind::ExtractTo => "ItemExtractTo",
                Kind::ExtractEach => "ItemExtractEach",
                Kind::AddDialog => "ItemAddDialog",
                Kind::AddToRar => "ItemAddToRar",
                Kind::AddToZip => "ItemAddToZip",
                Kind::CompressRarEmail => "ItemCompressRarEmail",
                Kind::CompressEmail => "ItemCompressEmail",
                Kind::Test => "ItemTest",
                Kind::Convert => "ItemConvert",
            }
        }
        fn canonical(self) -> GUID {
            let base: u128 = 0xb7e1c4a2_5d3f_4a9b_8e6c_1f2d3a4b5c70;
            GUID::from_u128(base + self as u128)
        }
        fn archive_only(self) -> bool {
            matches!(
                self,
                Kind::Open
                    | Kind::ExtractFiles
                    | Kind::ExtractHere
                    | Kind::ExtractTo
                    | Kind::ExtractEach
                    | Kind::Test
                    | Kind::Convert
            )
        }
        /// Canonical verb for IContextMenu InvokeCommand /
        /// GetCommandString (GCS_VERB).
        fn verb(self) -> &'static str {
            match self {
                Kind::Root => "RustRAR",
                Kind::Open => "RustRAR.Open",
                Kind::ExtractFiles => "RustRAR.ExtractFiles",
                Kind::ExtractHere => "RustRAR.ExtractHere",
                Kind::ExtractTo => "RustRAR.ExtractTo",
                Kind::ExtractEach => "RustRAR.ExtractEach",
                Kind::AddDialog => "RustRAR.AddOptions",
                Kind::AddToRar => "RustRAR.AddArchive",
                Kind::AddToZip => "RustRAR.AddArchiveZip",
                Kind::CompressRarEmail => "RustRAR.EmailArchive",
                Kind::CompressEmail => "RustRAR.EmailOptions",
                Kind::Test => "RustRAR.Test",
                Kind::Convert => "RustRAR.Convert",
            }
        }
        fn help(self) -> &'static str {
            match self {
                Kind::Root => "RustRAR commands",
                Kind::Open => "Open the archive with RustRAR",
                Kind::ExtractFiles => "Extract files. Additional options are allowed",
                Kind::ExtractHere => "Extract files to the current folder",
                Kind::ExtractTo => "Extract files to a folder named after the archive",
                Kind::ExtractEach => "Extract each archive to a separate folder",
                Kind::AddDialog => "Add files to an archive. Additional options are allowed",
                Kind::AddToRar => "Add files to the archive",
                Kind::AddToZip => "Add files to a ZIP archive",
                Kind::CompressRarEmail => "Compress files and send the archive by email",
                Kind::CompressEmail => "Compress and email. Additional options are allowed",
                Kind::Test => "Check the archive for errors",
                Kind::Convert => "Convert the archive to another format or options",
            }
        }
        /// Menu group for cascade separators (original order):
        /// open | archiving | extraction | test/convert.
        fn group(self) -> u32 {
            match self {
                Kind::Root | Kind::Open => 0,
                Kind::AddDialog
                | Kind::AddToRar
                | Kind::AddToZip
                | Kind::CompressEmail
                | Kind::CompressRarEmail => 1,
                Kind::ExtractFiles | Kind::ExtractHere | Kind::ExtractEach | Kind::ExtractTo => 2,
                Kind::Test | Kind::Convert => 3,
            }
        }
        fn item_on(self) -> bool {
            // Original defaults (7.30): Test and Convert
            // default OFF; Add to ZIP is our opt-in extra (the
            // original shows one "Add to <name>" item).
            if matches!(self, Kind::AddToZip | Kind::Test | Kind::Convert) {
                shell_setting_default(self.setting_name(), false)
            } else {
                shell_setting(self.setting_name())
            }
        }
    }

    // Original menu order (7.30): open group, archiving
    // group, extraction group, test/convert group.
    const SUBCOMMANDS: [Kind; 12] = [
        Kind::Open,
        Kind::AddDialog,
        Kind::AddToRar,
        Kind::AddToZip,
        Kind::CompressEmail,
        Kind::CompressRarEmail,
        Kind::ExtractFiles,
        Kind::ExtractHere,
        Kind::ExtractEach,
        Kind::ExtractTo,
        Kind::Test,
        Kind::Convert,
    ];

    /// Path from wide units, losslessly: NTFS names may hold
    /// unpaired surrogates, which String conversion would
    /// replace (a different file) or reject (an empty path).
    fn path_from_wide(wide: &[u16]) -> PathBuf {
        let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
        PathBuf::from(OsString::from_wide(&wide[..end]))
    }

    /// Path from a NUL-terminated wide string, losslessly.
    ///
    /// # Safety
    /// `p` must be null or point to a NUL-terminated wide string.
    unsafe fn path_from_pwstr(p: PCWSTR) -> Option<PathBuf> {
        if p.0.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *p.0.add(len) != 0 {
            len += 1;
        }
        Some(path_from_wide(std::slice::from_raw_parts(p.0, len)))
    }

    /// This DLL's path. GetModuleFileNameW truncates silently
    /// at the buffer size (returning the size, not an error the
    /// caller can see from the length alone), so grow until the
    /// result fits with room to spare; a long install path must
    /// not resolve to a truncated directory.
    fn module_path() -> Option<PathBuf> {
        let module = MODULE.load(Ordering::SeqCst);
        if module == 0 {
            // A null module handle would return the host
            // process (Explorer) path, not this DLL's.
            return None;
        }
        let mut buf = vec![0u16; 1024];
        loop {
            let len = unsafe { GetModuleFileNameW(HMODULE(module as *mut _), &mut buf) };
            if len == 0 {
                return None;
            }
            if (len as usize) < buf.len() {
                return Some(path_from_wide(&buf[..len as usize]));
            }
            if buf.len() >= 32768 {
                return None;
            }
            buf.resize(buf.len() * 2, 0);
        }
    }

    fn wide_ends_with_ascii(wide: &[u16], suffix: &str) -> bool {
        wide.len() >= suffix.len()
            && wide[wide.len() - suffix.len()..]
                .iter()
                .zip(suffix.bytes())
                .all(|(&c, b)| c < 128 && (c as u8).eq_ignore_ascii_case(&b))
    }

    fn archive_stem(path: &std::path::Path) -> OsString {
        // Work on wide units throughout: suffixes are ASCII, and
        // a stem with unpaired surrogates must survive into the
        // menu title instead of being lossily rewritten.
        let name: Vec<u16> = path
            .file_name()
            .unwrap_or_default()
            .encode_wide()
            .collect();
        for suf in [
            ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz", ".tzst",
        ] {
            if name.len() > suf.len() && wide_ends_with_ascii(&name, suf) {
                return OsString::from_wide(&name[..name.len() - suf.len()]);
            }
        }
        for ext in [".rar", ".rev"] {
            if name.len() > ext.len() && wide_ends_with_ascii(&name, ext) {
                let base = &name[..name.len() - ext.len()];
                // Only a trailing .part<digits> is a volume
                // marker: "my.partial.rar" and "a.part1x.rar"
                // keep their full stem.
                if let Some(i) = (0..base.len().saturating_sub(5)).rev().find(|&i| {
                    wide_ends_with_ascii(&base[..i + 5], ".part")
                        && i > 0
                        && base[i + 5..]
                            .iter()
                            .all(|&c| (b'0' as u16..=b'9' as u16).contains(&c))
                        && !base[i + 5..].is_empty()
                }) {
                    return OsString::from_wide(&base[..i]);
                }
                return OsString::from_wide(base);
            }
        }
        // Plain stem: strip the last extension, if any.
        match name.iter().rposition(|&c| c == b'.' as u16) {
            Some(i) if i > 0 => OsString::from_wide(&name[..i]),
            _ => OsString::from_wide(&name),
        }
    }

    fn shell_setting(name: &str) -> bool {
        let default = !matches!(name, "LegacyContextMenus" | "ItemAddToZip" | "ItemTest" | "ItemConvert" | "SfxCheckCloud");
        shell_setting_default(name, default)
    }

    /// Master gate: when shell integration is off, every entry
    /// point refuses, not only menu visibility. A cached menu,
    /// a direct COM invoke, enumeration, drag-drop, or a
    /// property page must not keep working after the user
    /// turned integration off.
    fn shell_enabled() -> bool {
        shell_setting("ShellIntegration")
    }

    fn shell_setting_default(name: &str, default: bool) -> bool {
        // HKCU\Software\RustRAR\Shell DWORDs written by Settings.
        unsafe {
            let mut key = HKEY::default();
            let sub: Vec<u16> = "Software\\RustRAR\\Shell\0".encode_utf16().collect();
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(sub.as_ptr()),
                0,
                KEY_READ,
                &mut key,
            )
            .is_err()
            {
                return default;
            }
            let val: Vec<u16> = name.encode_utf16().chain([0]).collect();
            let mut data = 1u32;
            let mut len = 4u32;
            let mut ty = REG_VALUE_TYPE::default();
            let ok = RegQueryValueExW(
                key,
                PCWSTR(val.as_ptr()),
                None,
                Some(&mut ty),
                Some(&mut data as *mut u32 as *mut u8),
                Some(&mut len),
            )
            .is_ok();
            let _ = RegCloseKey(key);
            if ok && ty == REG_DWORD && len == 4 {
                data != 0
            } else {
                default
            }
        }
    }

    /// Wide registry string value, growing the buffer on
    /// ERROR_MORE_DATA instead of truncating a long path/mask.
    fn reg_value_wide(root: HKEY, subkey: &str, name: Option<&str>) -> Option<Vec<u16>> {
        unsafe {
            let mut key = HKEY::default();
            let sub: Vec<u16> = subkey.encode_utf16().chain([0]).collect();
            if RegOpenKeyExW(root, PCWSTR(sub.as_ptr()), 0, KEY_READ, &mut key).is_err() {
                return None;
            }
            let val: Vec<u16> = name
                .unwrap_or_default()
                .encode_utf16()
                .chain([0])
                .collect();
            let mut buf = vec![0u16; 512];
            let result = loop {
                let mut len = (buf.len() * 2) as u32;
                let mut ty = REG_VALUE_TYPE::default();
                let ok = RegQueryValueExW(
                    key,
                    PCWSTR(val.as_ptr()),
                    None,
                    Some(&mut ty),
                    Some(buf.as_mut_ptr() as *mut u8),
                    Some(&mut len),
                )
                .is_ok();
                if ok {
                    let n = (len as usize / 2).min(buf.len());
                    buf.truncate(n);
                    while buf.last() == Some(&0) {
                        buf.pop();
                    }
                    break Some(buf);
                }
                // len now holds the required byte count.
                if (len as usize) > buf.len() * 2 && buf.len() < 32768 {
                    buf.resize((len as usize / 2 + 1).min(32768), 0);
                    continue;
                }
                break None;
            };
            let _ = RegCloseKey(key);
            result
        }
    }

    fn shell_setting_string(name: &str) -> String {
        reg_value_wide(HKEY_CURRENT_USER, "Software\\RustRAR\\Shell", Some(name))
            .map(|wide| String::from_utf16_lossy(&wide))
            .unwrap_or_default()
    }

    /// "Always display archiving items for" masks: space-separated
    /// wildcards ("*", "*.rar", "backup*") matched against the
    /// file name, case-insensitive, like the original.
    fn always_archiving_for(path: &std::path::Path) -> bool {
        // Original default masks: "*.iso" (7.30). An
        // explicitly empty setting means no override; absent
        // setting falls back to the original default. The
        // settings writer always writes the value, seeding
        // "*.iso" when unset, so empty here is explicit.
        let masks = match reg_value_wide(HKEY_CURRENT_USER, "Software\\RustRAR\\Shell", Some("AlwaysArchivingFor")) {
            Some(wide) => String::from_utf16_lossy(&wide),
            None => "*.iso".to_string(),
        };
        if masks.trim().is_empty() {
            return false;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        masks.split_whitespace().any(|mask| {
            let mask = mask.to_lowercase();
            if mask == "*" {
                return true;
            }
            // Simple wildcard match: split on '*', anchor ends.
            let parts: Vec<&str> = mask.split('*').collect();
            if parts.len() == 1 {
                return name == mask || name.ends_with(&format!(".{mask}"));
            }
            let mut pos = 0usize;
            for (i, part) in parts.iter().enumerate() {
                if part.is_empty() {
                    continue;
                }
                if i == 0 {
                    if !name[pos..].starts_with(part) {
                        return false;
                    }
                    pos += part.len();
                } else if i == parts.len() - 1 {
                    return name[pos..].ends_with(part);
                } else {
                    match name[pos..].find(part) {
                        Some(at) => pos += at + part.len(),
                        None => return false,
                    }
                }
            }
            true
        })
    }

    fn alloc_pwstr(s: &str) -> Result<PWSTR> {
        alloc_pwstr_os(OsStr::new(s))
    }

    fn alloc_pwstr_os(s: &OsStr) -> Result<PWSTR> {
        let wide: Vec<u16> = s.encode_wide().chain([0]).collect();
        unsafe {
            let mem = CoTaskMemAlloc(wide.len() * 2) as *mut u16;
            if mem.is_null() {
                return Err(Error::from_hresult(E_OUTOFMEMORY));
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), mem, wide.len());
            Ok(PWSTR(mem))
        }
    }

    /// Registry path value as OsString (unpaired surrogates in an
    /// install path survive), trimmed of spaces and quotes.
    fn reg_path(root: HKEY, subkey: &str, name: Option<&str>) -> Option<OsString> {
        let wide = reg_value_wide(root, subkey, name)?;
        let is_trim = |&c: &u16| c == b' ' as u16 || c == b'"' as u16 || c == b'\t' as u16;
        let start = wide.iter().position(|c| !is_trim(c))?;
        let end = wide.iter().rposition(|c| !is_trim(c))? + 1;
        (end > start).then(|| OsString::from_wide(&wide[start..end]))
    }

    /// Registry candidates for rustrar.exe, in trust order:
    /// installer InstallDir, App Paths default value,
    /// Capabilities ApplicationIcon ("path,0").
    fn registry_exe_candidates() -> Vec<PathBuf> {
        let mut out = Vec::new();
        for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            if let Some(dir) = reg_path(root, "Software\\RustRAR", Some("InstallDir")) {
                out.push(PathBuf::from(dir).join("rustrar.exe"));
            }
            if let Some(exe) = reg_path(
                root,
                "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\rustrar.exe",
                None,
            ) {
                out.push(PathBuf::from(exe));
            }
            if let Some(icon) =
                reg_path(root, "Software\\RustRAR\\Capabilities", Some("ApplicationIcon"))
            {
                let wide: Vec<u16> = icon.encode_wide().collect();
                let path = match wide.iter().rposition(|&c| c == b',' as u16) {
                    Some(i) => OsString::from_wide(&wide[..i]),
                    None => icon,
                };
                out.push(PathBuf::from(path));
            }
        }
        out
    }

    fn exe_path() -> PathBuf {
        if let Some(dll) = module_path() {
            if let Some(dir) = dll.parent() {
                let exe = dir.join("rustrar.exe");
                if exe.is_file() {
                    return exe;
                }
            }
        }
        // DLL copied/registered away from the install dir (or
        // MODULE never set): installer registry is the truth.
        // Bare "rustrar.exe" depends on Explorer's PATH/cwd and
        // silently does nothing when it misses.
        for cand in registry_exe_candidates() {
            if cand.is_absolute() && cand.file_name().is_some_and(|n| n.eq_ignore_ascii_case("rustrar.exe")) && cand.is_file() {
                return cand;
            }
        }
        PathBuf::new()
    }

    fn selection_paths(array: Option<&IShellItemArray>) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let Some(array) = array else { return out };
        unsafe {
            let count = array.GetCount().unwrap_or(0);
            for i in 0..count {
                if let Ok(item) = array.GetItemAt(i) {
                    if let Ok(pw) = item.GetDisplayName(SIGDN_FILESYSPATH) {
                        if let Some(path) = path_from_pwstr(PCWSTR(pw.0)) {
                            out.push(path);
                        }
                        CoTaskMemFree(Some(pw.0 as *const _));
                    }
                }
            }
        }
        out
    }

    fn is_archive_ext(path: &std::path::Path) -> bool {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase();
        // Keep in sync with the installer's extension set
        // (OpenWithProgids, Capabilities, SupportedTypes and the
        // default ProgId): this set is the installer's minus .rev,
        // since recovery volumes are not archive-menu targets.
        [
            ".zip", ".7z", ".rar", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".zst", ".iso", ".cab",
            ".arj", ".lzh", ".lha", ".jar", ".zipx", ".z", ".uue", ".uu", ".lz", ".001", ".tbz2", ".tbz", ".txz", ".tzst", ".udf",
        ]
        .iter()
        .any(|ext| name.ends_with(ext))
    }

    fn is_archive(path: &std::path::Path) -> bool {
        is_archive_ext(path)
            || (path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_lowercase()
                .ends_with(".exe")
                && is_sfx(path))
    }

    /// Where to check for SFX archives (original defaults:
    /// local/network/other on, cloud off).
    fn sfx_check_allowed(path: &std::path::Path) -> bool {
        let text = path.to_string_lossy().to_lowercase();
        for var in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
            if let Ok(root) = std::env::var(var) {
                if !root.is_empty() && text.starts_with(&root.to_lowercase()) {
                    return shell_setting_default("SfxCheckCloud", false);
                }
            }
        }
        if text.starts_with("\\\\") {
            return shell_setting("SfxCheckNetwork");
        }
        let root: Vec<u16> = text
            .chars()
            .take(3)
            .collect::<String>()
            .encode_utf16()
            .chain([0])
            .collect();
        match unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } {
            3 => shell_setting("SfxCheckLocal"),   // DRIVE_FIXED
            4 => shell_setting("SfxCheckNetwork"), // DRIVE_REMOTE
            _ => shell_setting("SfxCheckOther"),
        }
    }

    /// SFX exe: PE image carrying a structurally valid ZIP
    /// end-of-central-directory or RAR signature plus header.
    fn is_sfx(path: &std::path::Path) -> bool {
        if !sfx_check_allowed(path) {
            return false;
        }
        use std::io::{Read, Seek, SeekFrom};
        let Ok(mut f) = std::fs::File::open(path) else { return false };
        let Ok(len) = f.seek(SeekFrom::End(0)) else { return false };
        if len < 64 {
            return false;
        }
        let mut head = vec![0u8; (len.min(16 << 20)) as usize];
        if f.seek(SeekFrom::Start(0)).is_err() || f.read_exact(&mut head).is_err() || &head[..2] != b"MZ" {
            return false;
        }
        let tail_len = len.min(1 << 20) as usize;
        let mut tail = vec![0u8; tail_len];
        if f.seek(SeekFrom::End(-(tail_len as i64))).is_err() || f.read_exact(&mut tail).is_err() {
            return false;
        }
        let tail_at = len - tail_len as u64;
        for (at, _) in tail.windows(4).enumerate().filter(|(_, w)| *w == b"PK\x05\x06") {
            if at + 22 > tail.len() {
                continue;
            }
            let eocd = &tail[at..at + 22];
            let comment = u16::from_le_bytes([eocd[20], eocd[21]]) as usize;
            if at + 22 + comment != tail.len() {
                continue;
            }
            let cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
            let cd_off = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;
            let entries = u16::from_le_bytes([eocd[10], eocd[11]]);
            if entries > 0 && cd_size > 0 && cd_off + cd_size <= tail_at + at as u64 {
                return true;
            }
        }
        let rar_at = |buf: &[u8]| -> bool {
            for (at, _) in buf.windows(4).enumerate().filter(|(_, w)| *w == b"Rar!") {
                let rest = &buf[at..];
                if rest.starts_with(b"Rar!\x1a\x07\x01\x00") && rest.len() > 16 {
                    return true;
                }
                if rest.starts_with(b"Rar!\x1a\x07\x00") && rest.len() >= 14 && rest[9] == 0x73
                    && u16::from_le_bytes([rest[12], rest[13]]) >= 13 {
                    return true;
                }
            }
            false
        };
        rar_at(&head) || rar_at(&tail)
    }

    fn kind_title(kind: Kind, paths: &[PathBuf]) -> OsString {
        // OsString so a stem with unpaired surrogates reaches
        // the menu/title verbatim instead of lossily rewritten.
        let titled = |prefix: &str, p: &PathBuf, suffix: &str| {
            let mut title = OsString::from(prefix);
            title.push(archive_stem(p));
            title.push(suffix);
            title
        };
        // Archiving a directory names the archive after the
        // directory's full name ("my.dir" -> my.dir.rar,
        // "set.part1" -> set.part1.zip): the stem rules are
        // for files/archives, and a title built from them
        // would promise a different archive name than the
        // one actually created.
        let titled_add = |prefix: &str, p: &PathBuf, suffix: &str| {
            if p.is_dir() {
                let mut title = OsString::from(prefix);
                title.push(p.file_name().unwrap_or_default());
                title.push(suffix);
                title
            } else {
                titled(prefix, p, suffix)
            }
        };
        match (kind, paths.first()) {
            (Kind::ExtractTo, Some(p)) => titled("Extract to ", p, "\\"),
            (Kind::AddToRar, Some(p)) => titled_add("Add to ", p, ".rar"),
            (Kind::AddToZip, Some(p)) => titled_add("Add to ", p, ".zip"),
            (Kind::CompressRarEmail, Some(p)) => {
                titled_add("Compress to ", p, ".rar and email")
            }
            _ => OsString::from(kind.title()),
        }
    }

    /// Context-sensitive visibility shared by IExplorerCommand
    /// GetState and legacy QueryContextMenu. `slow` false means
    /// extension check only, never the 1 MiB SFX content scan.
    fn kind_visible(kind: Kind, paths: &[PathBuf], slow: bool) -> bool {
        if kind == Kind::Root {
            return true;
        }
        if !kind.item_on() {
            return false;
        }
        // Archive selections get open/extract/test/convert,
        // common files/folders get add/email, mixed selections
        // get both. Extract-each only for a group of archives.
        let archive_count = paths
            .iter()
            .filter(|p| {
                if slow {
                    is_archive(p)
                } else {
                    is_archive_ext(p)
                }
            })
            .count();
        if kind.archive_only()
            && (archive_count == 0 || (kind == Kind::ExtractEach && archive_count < 2))
        {
            return false;
        }
        // Original rule (5.60 changelog/help): a single
        // right-clicked archive shows only extraction commands;
        // archiving items return for groups and mixed
        // selections, or AlwaysArchivingFor masks.
        if !kind.archive_only()
            && paths.len() == 1
            && archive_count == 1
            && !always_archiving_for(&paths[0])
        {
            return false;
        }
        true
    }

    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    /// Spawn flag ladder. Breakaway first (child must outlive
    /// Explorer's job), but a job without
    /// JOB_OBJECT_LIMIT_BREAKAWAY_OK makes CreateProcess fail
    /// outright with ERROR_ACCESS_DENIED (5) — that was the
    /// dead context menu: every click spawned nothing, error
    /// swallowed. Drop breakaway, then all flags, on denial.
    fn spawn_flag_ladder() -> [u32; 3] {
        [
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            0,
        ]
    }

    fn spawn_detached(args: &[OsString]) {
        // Fully detached: no inherited Explorer handles/console,
        // own process group. Inheriting Explorer's handles and
        // job/console state can take Explorer down with us.
        use std::os::windows::process::CommandExt;
        let exe = exe_path();
        if exe.as_os_str().is_empty() {
            return;
        }
        for flags in spawn_flag_ladder() {
            match std::process::Command::new(&exe)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(flags)
                .spawn()
            {
                Ok(_) => return,
                // Only access-denied (job breakaway refusal)
                // earns the next rung; other errors (missing
                // exe) would fail identically every rung.
                Err(e) if e.raw_os_error() == Some(5) => continue,
                Err(_) => return,
            }
        }
    }

    /// One process per action (batch), archives filtered for
    /// archive-only items in mixed selections.
    fn invoke_kind(kind: Kind, paths: &[PathBuf]) {
        if paths.is_empty() || kind == Kind::Root {
            return;
        }
        // OsString args: display() would lossily rewrite a path
        // with unpaired surrogates to a different file.
        let archives: Vec<OsString> = paths
            .iter()
            .filter(|p| is_archive(p))
            .map(|p| p.as_os_str().to_os_string())
            .collect();
        let all: Vec<OsString> =
            paths.iter().map(|p| p.as_os_str().to_os_string()).collect();
        let batch = |cmd: &str, items: &[OsString]| {
            if items.is_empty() {
                return;
            }
            let mut args = vec![OsString::from(cmd)];
            args.extend(items.iter().cloned());
            spawn_detached(&args);
        };
        match kind {
            Kind::Open => {
                if let Some(p) = archives.first() {
                    spawn_detached(std::slice::from_ref(p));
                }
            }
            Kind::ExtractFiles => batch("gui-extract", &archives),
            Kind::ExtractHere => batch("gui-extract-here", &archives),
            Kind::ExtractTo => batch("gui-extract-to", &archives),
            Kind::ExtractEach => batch("gui-extract-each", &archives),
            Kind::AddDialog => batch("gui-add", &all),
            Kind::AddToRar => batch("gui-add-to-rar", &all),
            Kind::AddToZip => batch("gui-add-to-zip", &all),
            Kind::CompressRarEmail => batch("gui-compress-rar-email", &all),
            Kind::CompressEmail => batch("gui-compress-email", &all),
            Kind::Test => batch("gui-test", &archives),
            Kind::Convert => batch("gui-convert", &archives),
            Kind::Root => {}
        }
    }

    /// CF_HDROP paths from a shell data object. Empty on any
    /// failure; never panics across the COM boundary.
    fn hdrop_paths(data: &IDataObject) -> Vec<PathBuf> {
        let format = FORMATETC {
            cfFormat: CF_HDROP.0,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT.0,
            lindex: -1,
            tymed: TYMED_HGLOBAL.0 as u32,
        };
        let mut out = Vec::new();
        unsafe {
            let Ok(mut medium) = data.GetData(&format) else {
                return out;
            };
            if medium.tymed == TYMED_HGLOBAL.0 as u32 {
                let hdrop = HDROP(medium.u.hGlobal.0);
                let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, None);
                for i in 0..count {
                    let len = DragQueryFileW(hdrop, i, None);
                    if len == 0 {
                        continue;
                    }
                    let mut buf = vec![0u16; len as usize + 1];
                    let got = DragQueryFileW(hdrop, i, Some(&mut buf));
                    if got > 0 {
                        out.push(path_from_wide(&buf[..got as usize]));
                    }
                }
            }
            ReleaseStgMedium(&mut medium);
        }
        out
    }

    fn data_has_hdrop(data: &IDataObject) -> bool {
        let format = FORMATETC {
            cfFormat: CF_HDROP.0,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT.0,
            lindex: -1,
            tymed: TYMED_HGLOBAL.0 as u32,
        };
        unsafe { data.QueryGetData(&format) == S_OK }
    }

    fn guard<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
        // No panic may cross a COM boundary into Explorer.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
            Ok(r) => r,
            Err(_) => Err(Error::from_hresult(HRESULT(0x8000_4005u32 as i32))), // E_FAIL
        }
    }

    #[implement(IExplorerCommand)]
    struct Command {
        kind: Kind,
    }

    impl Command {
        fn new(kind: Kind) -> Self {
            OBJECTS.fetch_add(1, Ordering::SeqCst);
            Self { kind }
        }
    }
    impl Drop for Command {
        fn drop(&mut self) {
            OBJECTS.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl IExplorerCommand_Impl for Command_Impl {
        fn GetTitle(&self, array: Option<&IShellItemArray>) -> Result<PWSTR> {
            alloc_pwstr_os(&kind_title(self.kind, &selection_paths(array)))
        }
        fn GetIcon(&self, _array: Option<&IShellItemArray>) -> Result<PWSTR> {
            if shell_setting("MenuIcons") {
                let mut icon = exe_path().into_os_string();
                icon.push(",0");
                alloc_pwstr_os(&icon)
            } else {
                Err(Error::from_hresult(HRESULT(0x80004001u32 as i32))) // E_NOTIMPL
            }
        }
        fn GetToolTip(&self, _array: Option<&IShellItemArray>) -> Result<PWSTR> {
            alloc_pwstr(self.kind.title())
        }
        fn GetCanonicalName(&self) -> Result<GUID> {
            Ok(self.kind.canonical())
        }
        fn GetState(&self, array: Option<&IShellItemArray>, slow: BOOL) -> Result<u32> {
            if !shell_setting("ShellIntegration") {
                return Ok(ECS_HIDDEN.0 as u32);
            }
            if self.kind == Kind::Root && !shell_setting("CascadedMenus") {
                return Ok(ECS_HIDDEN.0 as u32);
            }
            if self.kind != Kind::Root
                && !kind_visible(self.kind, &selection_paths(array), slow.as_bool())
            {
                return Ok(ECS_HIDDEN.0 as u32);
            }
            Ok(ECS_ENABLED.0 as u32)
        }
        fn Invoke(&self, array: Option<&IShellItemArray>, _pbc: Option<&IBindCtx>) -> Result<()> {
            if !shell_enabled() {
                return Err(Error::from_hresult(E_NOTIMPL));
            }
            // Guarded like legacy InvokeCommand: a panic here
            // (selection_paths, is_sfx scan, spawn) must never
            // unwind across the COM boundary into Explorer.
            guard(|| {
                invoke_kind(self.kind, &selection_paths(array));
                Ok(())
            })
        }
        fn GetFlags(&self) -> Result<u32> {
            if self.kind == Kind::Root {
                Ok(ECF_HASSUBCOMMANDS.0 as u32)
            } else {
                Ok(0) // ECF_DEFAULT
            }
        }
        fn EnumSubCommands(&self) -> Result<IEnumExplorerCommand> {
            if self.kind != Kind::Root || !shell_enabled() {
                return Err(Error::from_hresult(E_NOTIMPL));
            }
            let enumerator: IEnumExplorerCommand = Enumerator::new(0).into();
            Ok(enumerator)
        }
    }

    #[implement(IEnumExplorerCommand)]
    struct Enumerator {
        index: Cell<usize>,
    }

    impl Enumerator {
        fn new(index: usize) -> Self {
            OBJECTS.fetch_add(1, Ordering::SeqCst);
            Self {
                index: Cell::new(index),
            }
        }
    }
    impl Drop for Enumerator {
        fn drop(&mut self) {
            OBJECTS.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl IEnumExplorerCommand_Impl for Enumerator_Impl {
        fn Next(
            &self,
            celt: u32,
            pelt: *mut Option<IExplorerCommand>,
            pceltfetched: *mut u32,
        ) -> HRESULT {
            if pelt.is_null() {
                return E_POINTER;
            }
            if !shell_enabled() {
                for j in 0..celt {
                    unsafe {
                        std::ptr::write(pelt.add(j as usize), None);
                    }
                }
                if !pceltfetched.is_null() {
                    unsafe {
                        *pceltfetched = 0;
                    }
                }
                return S_FALSE;
            }
            let mut fetched = 0u32;
            while fetched < celt {
                let i = self.index.get();
                if i >= SUBCOMMANDS.len() {
                    break;
                }
                self.index.set(i + 1);
                let cmd: IExplorerCommand = Command::new(SUBCOMMANDS[i]).into();
                unsafe {
                    // ptr::write, never assignment: the caller's
                    // array slots are uninitialized, and assigning
                    // would drop (Release) whatever garbage Option
                    // was there. That crashed Explorer in SHELL32
                    // on menu teardown (expand cascade, Esc, Esc
                    // -> 0xc0000005).
                    std::ptr::write(pelt.add(fetched as usize), Some(cmd));
                }
                fetched += 1;
            }
            // Null the unfilled slots; caller may Release the whole
            // array without checking pceltfetched first.
            for j in fetched..celt {
                unsafe {
                    std::ptr::write(pelt.add(j as usize), None);
                }
            }
            if !pceltfetched.is_null() {
                unsafe {
                    *pceltfetched = fetched;
                }
            }
            if fetched == celt {
                S_OK
            } else {
                S_FALSE
            }
        }
        fn Skip(&self, celt: u32) -> Result<()> {
            let next = (self.index.get() + celt as usize).min(SUBCOMMANDS.len());
            self.index.set(next);
            Ok(())
        }
        fn Reset(&self) -> Result<()> {
            self.index.set(0);
            Ok(())
        }
        fn Clone(&self) -> Result<IEnumExplorerCommand> {
            let e: IEnumExplorerCommand = Enumerator::new(self.index.get()).into();
            Ok(e)
        }
    }

    // ---- legacy IContextMenu (ContextMenuHandlers + right-drag) ----

    // One class for every shell role, like the original: the
    // same object answers IContextMenu (classic menu + right
    // drag) and IShellPropSheetExt (Properties pages), so a
    // host that creates IShellExtInit and then QIs either
    // interface works.
    #[implement(IShellExtInit, IContextMenu, IShellPropSheetExt, IExplorerCommand)]
    struct LegacyMenu {
        paths: RefCell<Vec<PathBuf>>,
        /// Kinds inserted by the last QueryContextMenu, in ID
        /// order; InvokeCommand/GetCommandString offsets index it.
        shown: RefCell<Vec<Kind>>,
        /// Right-drag onto a folder/drive: Initialize receives a
        /// non-null pidlFolder (the drop target); plain context
        /// menu Initialize receives NULL.
        drag: Cell<bool>,
    }

    impl LegacyMenu {
        fn new() -> Self {
            OBJECTS.fetch_add(1, Ordering::SeqCst);
            Self {
                paths: RefCell::new(Vec::new()),
                shown: RefCell::new(Vec::new()),
                drag: Cell::new(false),
            }
        }
    }
    impl Drop for LegacyMenu {
        fn drop(&mut self) {
            OBJECTS.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl IShellExtInit_Impl for LegacyMenu_Impl {
        fn Initialize(
            &self,
            pidlfolder: *const ITEMIDLIST,
            pdtobj: Option<&IDataObject>,
            _hkeyprogid: HKEY,
        ) -> Result<()> {
            guard(|| {
                self.drag.set(!pidlfolder.is_null());
                *self.paths.borrow_mut() = pdtobj.map(hdrop_paths).unwrap_or_default();
                self.shown.borrow_mut().clear();
                Ok(())
            })
        }
    }

    impl IContextMenu_Impl for LegacyMenu_Impl {
        fn QueryContextMenu(
            &self,
            hmenu: HMENU,
            indexmenu: u32,
            idcmdfirst: u32,
            idcmdlast: u32,
            uflags: u32,
        ) -> Result<()> {
            // The shell expects MAKE_HRESULT(SEVERITY_SUCCESS, 0,
            // count) here; the windows crate trait returns
            // Result<()>, so a nonzero count travels as an Err
            // carrying that success-severity HRESULT (preserved
            // verbatim by windows-result).
            let count =
                guard(|| self.query_context_menu(hmenu, indexmenu, idcmdfirst, idcmdlast, uflags))?;
            if count == 0 {
                Ok(())
            } else {
                Err(Error::from_hresult(HRESULT(count as i32)))
            }
        }
        fn InvokeCommand(&self, pici: *const CMINVOKECOMMANDINFO) -> Result<()> {
            if !shell_enabled() {
                return Err(Error::from_hresult(E_NOTIMPL));
            }
            guard(|| self.invoke_command(pici))
        }
        fn GetCommandString(
            &self,
            idcmd: usize,
            utype: u32,
            _preserved: *const u32,
            pszname: PSTR,
            cchmax: u32,
        ) -> Result<()> {
            guard(|| self.command_string(idcmd, utype, pszname, cchmax))
        }
    }

    impl LegacyMenu_Impl {
        fn query_context_menu(
            &self,
            hmenu: HMENU,
            indexmenu: u32,
            idcmdfirst: u32,
            idcmdlast: u32,
            uflags: u32,
        ) -> Result<u32> {
            self.shown.borrow_mut().clear();
            if uflags & (CMF_DEFAULTONLY | CMF_VERBSONLY) != 0
                || !shell_setting("ShellIntegration")
                || !shell_setting("LegacyContextMenus")
            {
                return Ok(0);
            }
            let drag = self.drag.get();
            // The classic menu handler is the only classic-menu
            // registration (no registry verbs), so it always
            // answers; CascadedMenus only picks submenu vs flat
            // items inserted directly, like the original.
            let paths = self.paths.borrow().clone();
            if paths.is_empty() || idcmdlast < idcmdfirst {
                return Ok(0);
            }
            let mut kinds: Vec<Kind> = SUBCOMMANDS
                .iter()
                .copied()
                .filter(|k| kind_visible(*k, &paths, true))
                .filter(|k| {
                    // Right-drag group gates (original DragAdd /
                    // DragExtr): archiving group vs the rest.
                    !drag
                        || if k.group() == 1 {
                            shell_setting("DragAdd")
                        } else {
                            shell_setting("DragExtract")
                        }
                })
                .collect();
            kinds.truncate((idcmdlast - idcmdfirst + 1) as usize);
            if kinds.is_empty() {
                return Ok(0);
            }
            let cascaded = drag || shell_setting("CascadedMenus");
            unsafe {
                // Cascaded: items go in a RustRAR submenu. Flat:
                // items insert straight into the shell menu at
                // indexmenu (original cascaded-off behavior).
                let popup = if cascaded {
                    CreatePopupMenu()?
                } else {
                    hmenu
                };
                let mut pos = if cascaded { 0u32 } else { indexmenu };
                let mut prev_group: Option<u32> = None;
                for (i, kind) in kinds.iter().enumerate() {
                    if prev_group.is_some_and(|g| g != kind.group()) {
                        let _ = InsertMenuW(
                            popup,
                            pos,
                            MF_BYPOSITION | MF_SEPARATOR,
                            0,
                            PCWSTR::null(),
                        );
                        pos += 1;
                    }
                    prev_group = Some(kind.group());
                    let title: Vec<u16> = kind_title(*kind, &paths)
                        .encode_wide()
                        .chain([0])
                        .collect();
                    if InsertMenuW(
                        popup,
                        pos,
                        MF_BYPOSITION | MF_STRING,
                        (idcmdfirst + i as u32) as usize,
                        PCWSTR(title.as_ptr()),
                    )
                    .is_err()
                    {
                        if cascaded {
                            let _ = DestroyMenu(popup);
                        }
                        return Err(Error::from_hresult(HRESULT(0x8000_4005u32 as i32)));
                    }
                    pos += 1;
                }
                if cascaded {
                    let root: Vec<u16> = "RustRAR".encode_utf16().chain([0]).collect();
                    // On success the shell owns the popup through
                    // the root item; on failure we still own it.
                    if InsertMenuW(
                        hmenu,
                        indexmenu,
                        MF_BYPOSITION | MF_POPUP | MF_STRING,
                        popup.0 as usize,
                        PCWSTR(root.as_ptr()),
                    )
                    .is_err()
                    {
                        let _ = DestroyMenu(popup);
                        return Err(Error::from_hresult(HRESULT(0x8000_4005u32 as i32)));
                    }
                }
            }
            let count = kinds.len() as u32;
            *self.shown.borrow_mut() = kinds;
            Ok(count)
        }

        fn invoke_command(&self, pici: *const CMINVOKECOMMANDINFO) -> Result<()> {
            if pici.is_null() {
                return Err(Error::from_hresult(E_POINTER));
            }
            let info = unsafe { &*pici };
            if (info.cbSize as usize) < std::mem::size_of::<CMINVOKECOMMANDINFO>() {
                return Err(Error::from_hresult(E_INVALIDARG));
            }
            // The verb field is either a string pointer or a
            // MAKEINTRESOURCE offset (high word zero). Which
            // field is authoritative depends on CMIC_MASK_UNICODE:
            // with it, lpVerbW decides (lpVerb may be null or an
            // offset while lpVerbW carries the string, and vice
            // versa); without it, only the ANSI lpVerb may be
            // read. Reading the wrong field misroutes the invoke.
            const CMIC_MASK_UNICODE: u32 = 0x0000_4000;
            let unicode = info.fMask & CMIC_MASK_UNICODE != 0
                && info.cbSize as usize >= std::mem::size_of::<CMINVOKECOMMANDINFOEX>();
            let (verb_ptr, verb) = if unicode {
                let lp_verb_w = unsafe { (*(pici as *const CMINVOKECOMMANDINFOEX)).lpVerbW };
                let ptr = lp_verb_w.0 as usize;
                let verb = if ptr >> 16 != 0 {
                    unsafe { lp_verb_w.to_string() }.unwrap_or_default()
                } else {
                    String::new()
                };
                (ptr, verb)
            } else {
                let ptr = info.lpVerb.0 as usize;
                let verb = if ptr >> 16 != 0 {
                    unsafe { info.lpVerb.to_string() }.unwrap_or_default()
                } else {
                    String::new()
                };
                (ptr, verb)
            };
            let kind = if verb_ptr >> 16 != 0 {
                SUBCOMMANDS
                    .iter()
                    .copied()
                    .find(|k| k.verb().eq_ignore_ascii_case(&verb) && k.item_on())
            } else {
                self.shown.borrow().get(verb_ptr & 0xFFFF).copied()
            };
            let Some(kind) = kind else {
                return Err(Error::from_hresult(E_INVALIDARG));
            };
            let paths = self.paths.borrow().clone();
            invoke_kind(kind, &paths);
            Ok(())
        }

        fn command_string(
            &self,
            idcmd: usize,
            utype: u32,
            pszname: PSTR,
            cchmax: u32,
        ) -> Result<()> {
            let kind = self
                .shown
                .borrow()
                .get(idcmd)
                .copied()
                .ok_or_else(|| Error::from_hresult(E_INVALIDARG))?;
            // GCS_VALIDATEA/W (2, plus GCS_UNICODE for W): the
            // caller only asks whether the command exists; the
            // buffer may be null and nothing is written. The
            // idcmd lookup above already answered it.
            const GCS_VALIDATE: u32 = 2;
            if utype & !GCS_UNICODE == GCS_VALIDATE {
                return Ok(());
            }
            if pszname.0.is_null() || cchmax == 0 {
                return Err(Error::from_hresult(E_POINTER));
            }
            let text = match utype & !GCS_UNICODE {
                // GCS_VERBA/W
                0 => kind.verb(),
                // GCS_HELPTEXTA/W
                1 => kind.help(),
                _ => return Err(Error::from_hresult(E_INVALIDARG)),
            };
            unsafe {
                if utype & GCS_UNICODE != 0 {
                    let wide: Vec<u16> = text.encode_utf16().collect();
                    let n = wide.len().min(cchmax as usize - 1);
                    std::ptr::copy_nonoverlapping(wide.as_ptr(), pszname.0 as *mut u16, n);
                    *(pszname.0 as *mut u16).add(n) = 0;
                } else {
                    let bytes = text.as_bytes();
                    let n = bytes.len().min(cchmax as usize - 1);
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), pszname.0, n);
                    *pszname.0.add(n) = 0;
                }
            }
            Ok(())
        }
    }

    // ---- drop onto archive (IDropTarget + IPersistFile) ----

    #[implement(IDropTarget, IPersistFile)]
    struct DropTarget {
        archive: RefCell<Option<PathBuf>>,
        accept: Cell<bool>,
    }

    impl DropTarget {
        fn new() -> Self {
            OBJECTS.fetch_add(1, Ordering::SeqCst);
            Self {
                archive: RefCell::new(None),
                accept: Cell::new(false),
            }
        }
        fn allowed(&self, data: Option<&IDataObject>) -> bool {
            shell_enabled()
                && shell_setting("DragAdd")
                && self.archive.borrow().is_some()
                && data.is_some_and(data_has_hdrop)
        }
        fn set_effect(&self, pdweffect: *mut DROPEFFECT, accept: bool) {
            if !pdweffect.is_null() {
                unsafe {
                    *pdweffect = if accept {
                        *pdweffect & DROPEFFECT_COPY
                    } else {
                        DROPEFFECT_NONE
                    };
                }
            }
        }
    }
    impl Drop for DropTarget {
        fn drop(&mut self) {
            OBJECTS.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl IDropTarget_Impl for DropTarget_Impl {
        fn DragEnter(
            &self,
            pdataobj: Option<&IDataObject>,
            _grfkeystate: MODIFIERKEYS_FLAGS,
            _pt: &POINTL,
            pdweffect: *mut DROPEFFECT,
        ) -> Result<()> {
            guard(|| {
                let accept = self.allowed(pdataobj);
                self.accept.set(accept);
                self.set_effect(pdweffect, accept);
                Ok(())
            })
        }
        fn DragOver(
            &self,
            _grfkeystate: MODIFIERKEYS_FLAGS,
            _pt: &POINTL,
            pdweffect: *mut DROPEFFECT,
        ) -> Result<()> {
            guard(|| {
                let accept =
                    self.accept.get() && shell_enabled() && shell_setting("DragAdd");
                self.set_effect(pdweffect, accept);
                Ok(())
            })
        }
        fn DragLeave(&self) -> Result<()> {
            self.accept.set(false);
            Ok(())
        }
        fn Drop(
            &self,
            pdataobj: Option<&IDataObject>,
            _grfkeystate: MODIFIERKEYS_FLAGS,
            _pt: &POINTL,
            pdweffect: *mut DROPEFFECT,
        ) -> Result<()> {
            guard(|| {
                self.accept.set(false);
                let archive = self.archive.borrow().clone();
                let files: Vec<OsString> = match (archive.as_ref(), pdataobj) {
                    (Some(archive), Some(data))
                        if shell_enabled() && shell_setting("DragAdd") =>
                    {
                        hdrop_paths(data)
                            .into_iter()
                            .filter(|p| p != archive)
                            .map(|p| p.into_os_string())
                            .collect()
                    }
                    _ => Vec::new(),
                };
                if let (Some(archive), false) = (archive, files.is_empty()) {
                    let mut args =
                        vec![OsString::from("add-to"), archive.into_os_string()];
                    args.extend(files);
                    spawn_detached(&args);
                    self.set_effect(pdweffect, true);
                } else {
                    self.set_effect(pdweffect, false);
                }
                Ok(())
            })
        }
    }

    /// Class identity reported by the drop handler. Only the
    /// root CLSID is registered; the per-role CLSIDs are
    /// deleted on registration, so reporting one of those
    /// would hand the shell a class that no longer resolves.
    fn drop_target_class_id() -> GUID {
        CLSID_RUSTRAR
    }

    impl IPersist_Impl for DropTarget_Impl {
        fn GetClassID(&self) -> Result<GUID> {
            Ok(drop_target_class_id())
        }
    }

    impl IPersistFile_Impl for DropTarget_Impl {
        fn IsDirty(&self) -> HRESULT {
            S_FALSE
        }
        fn Load(&self, pszfilename: &PCWSTR, _dwmode: STGM) -> Result<()> {
            guard(|| {
                let path = unsafe { path_from_pwstr(*pszfilename) }
                    .ok_or_else(|| Error::from_hresult(E_INVALIDARG))?;
                *self.archive.borrow_mut() = Some(path);
                Ok(())
            })
        }
        fn Save(&self, _pszfilename: &PCWSTR, _fremember: BOOL) -> Result<()> {
            Err(Error::from_hresult(E_NOTIMPL))
        }
        fn SaveCompleted(&self, _pszfilename: &PCWSTR) -> Result<()> {
            Err(Error::from_hresult(E_NOTIMPL))
        }
        fn GetCurFile(&self) -> Result<PWSTR> {
            match &*self.archive.borrow() {
                Some(path) => alloc_pwstr_os(path.as_os_str()),
                None => Err(Error::from_hresult(HRESULT(0x8000_4005u32 as i32))),
            }
        }
    }

    // ---- property pages (IShellExtInit + IShellPropSheetExt) ----
    //
    // Archive / Comment tabs in Explorer Properties, matching the
    // original's EXTARCINFODLG / EXTCMTARCINFODLG field set. The
    // header reader below is deliberately small and bounded: it
    // walks block headers only (never decompresses), caps entries
    // and bytes read, and every entry point is catch_unwind
    // guarded, because this code runs inside Explorer.

    #[derive(Clone)]
    struct ArchiveInfo {
        header: String,
        version: String,
        host_os: String,
        folders: Option<u64>,
        files: Option<u64>,
        total_size: Option<u64>,
        packed_size: Option<u64>,
        sfx_size: u64,
        comment: Option<String>,
        encryption: String,
        dictionary: Option<u64>,
        recovery: String,
        lock: String,
        original_name: String,
        original_time: String,
    }

    impl ArchiveInfo {
        fn unknown(path: &std::path::Path) -> Self {
            Self {
                header: path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                version: "Unknown".into(),
                host_os: "Unknown".into(),
                folders: None,
                files: None,
                total_size: None,
                packed_size: std::fs::metadata(path).ok().map(|m| m.len()),
                sfx_size: 0,
                comment: None,
                encryption: "Unknown".into(),
                dictionary: None,
                recovery: "Unknown".into(),
                lock: "Unknown".into(),
                original_name: "Unknown".into(),
                original_time: "Unknown".into(),
            }
        }
        fn ratio(&self) -> String {
            match (self.packed_size, self.total_size) {
                (Some(p), Some(t)) if t > 0 => {
                    format!("{}%", (p.saturating_mul(100) + t / 2) / t)
                }
                _ => "Unknown".into(),
            }
        }
        fn rows(&self) -> Vec<(String, String)> {
            let num = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or("Unknown".into());
            let size = |v: Option<u64>| v.map(fmt_size).unwrap_or("Unknown".into());
            vec![
                (String::new(), self.header.clone()),
                ("Version to extract".into(), self.version.clone()),
                ("Host OS".into(), self.host_os.clone()),
                ("Total folders".into(), num(self.folders)),
                ("Total files".into(), num(self.files)),
                ("Total size".into(), size(self.total_size)),
                ("Packed size".into(), size(self.packed_size)),
                ("Ratio".into(), self.ratio()),
                ("SFX module size".into(), fmt_size(self.sfx_size)),
                (
                    "Main comment".into(),
                    if self.comment.is_some() {
                        "Present".into()
                    } else {
                        "Absent".into()
                    },
                ),
                ("Encryption".into(), self.encryption.clone()),
                ("Dictionary size".into(), size(self.dictionary)),
                ("Recovery record".into(), self.recovery.clone()),
                ("Archive lock".into(), self.lock.clone()),
                ("Original name".into(), self.original_name.clone()),
                ("Original time".into(), self.original_time.clone()),
            ]
        }
    }

    fn fmt_size(n: u64) -> String {
        const UNITS: [&str; 6] = ["bytes", "KB", "MB", "GB", "TB", "PB"];
        if n < 1024 {
            return format!("{n} bytes");
        }
        let mut v = n as f64;
        let mut u = 0;
        while v >= 1024.0 && u < UNITS.len() - 1 {
            v /= 1024.0;
            u += 1;
        }
        if v >= 100.0 {
            format!("{v:.0} {}", UNITS[u])
        } else {
            format!("{v:.1} {}", UNITS[u])
        }
    }

    /// Bounded random-access reader over the archive file.
    struct Bounded {
        file: std::fs::File,
        len: u64,
    }

    impl Bounded {
        fn open(path: &std::path::Path) -> Option<Self> {
            let file = std::fs::File::open(path).ok()?;
            let len = file.metadata().ok()?.len();
            Some(Self { file, len })
        }
        fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Option<usize> {
            use std::io::{Read, Seek, SeekFrom};
            if off >= self.len {
                return Some(0);
            }
            self.file.seek(SeekFrom::Start(off)).ok()?;
            let want = buf.len().min((self.len - off) as usize);
            let mut got = 0;
            while got < want {
                match self.file.read(&mut buf[got..want]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(_) => return None,
                }
            }
            Some(got)
        }
        fn bytes(&mut self, off: u64, n: usize) -> Option<Vec<u8>> {
            let mut buf = vec![0u8; n.min(1 << 20)];
            let got = self.read_at(off, &mut buf)?;
            buf.truncate(got);
            Some(buf)
        }
        /// Offset of `magic` in the first `cap` bytes (SFX stub).
        fn find_magic(&mut self, magic: &[u8], cap: u64) -> Option<u64> {
            let data = self.bytes(0, cap.min(self.len) as usize)?;
            if data.len() < magic.len() {
                return None;
            }
            data.windows(magic.len())
                .position(|w| w == magic)
                .map(|p| p as u64)
        }
    }

    fn vint(data: &[u8], pos: &mut usize) -> Option<u64> {
        let mut value: u64 = 0;
        let mut shift = 0u32;
        loop {
            let byte = *data.get(*pos)?;
            *pos += 1;
            if shift >= 63 {
                return None;
            }
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
            shift += 7;
        }
    }

    fn le16(data: &[u8], off: usize) -> Option<u16> {
        Some(u16::from_le_bytes([*data.get(off)?, *data.get(off + 1)?]))
    }
    fn le32(data: &[u8], off: usize) -> Option<u32> {
        Some(u32::from_le_bytes([
            *data.get(off)?,
            *data.get(off + 1)?,
            *data.get(off + 2)?,
            *data.get(off + 3)?,
        ]))
    }

    fn comment_text(raw: &[u8]) -> String {
        // Comments are UTF-8 in RAR5 and in ZIP entries with
        // the UTF-8 flag; legacy RAR4/ZIP comments are in the
        // system ANSI code page. Decoding those as lossy UTF-8
        // turns every non-ASCII byte into a replacement
        // character, so fall back to the ANSI code page when
        // the bytes are not valid UTF-8. Cap the length.
        let text = match std::str::from_utf8(raw) {
            Ok(text) => text.to_string(),
            Err(_) => decode_ansi(raw),
        };
        text.chars().take(64 * 1024).collect()
    }

    /// Decode bytes in the system ANSI code page (CP_ACP),
    /// the encoding legacy archive comments were written in.
    fn decode_ansi(raw: &[u8]) -> String {
        #[link(name = "kernel32")]
        extern "system" {
            fn MultiByteToWideChar(
                code_page: u32,
                flags: u32,
                src: *const u8,
                src_len: i32,
                dst: *mut u16,
                dst_len: i32,
            ) -> i32;
        }
        if raw.is_empty() || raw.len() > i32::MAX as usize {
            return String::new();
        }
        // CP_ACP = 0. A null destination returns the wide
        // length needed; DBCS code pages can shrink, never
        // grow past the byte count, but ask anyway.
        let needed = unsafe {
            MultiByteToWideChar(0, 0, raw.as_ptr(), raw.len() as i32, std::ptr::null_mut(), 0)
        };
        if needed <= 0 {
            return String::from_utf8_lossy(raw).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = unsafe {
            MultiByteToWideChar(
                0,
                0,
                raw.as_ptr(),
                raw.len() as i32,
                wide.as_mut_ptr(),
                needed,
            )
        };
        if written <= 0 {
            return String::from_utf8_lossy(raw).into_owned();
        }
        wide.truncate(written as usize);
        String::from_utf16_lossy(&wide)
    }

    fn unix_time_text(secs: u64) -> String {
        // Civil-from-days conversion, UTC, no libc dependency.
        let days = (secs / 86_400) as i64;
        let tod = secs % 86_400;
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = if m <= 2 { y + 1 } else { y };
        format!(
            "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
            tod / 3600,
            (tod % 3600) / 60,
            tod % 60
        )
    }

    fn archive_info(path: &std::path::Path) -> ArchiveInfo {
        let mut info = ArchiveInfo::unknown(path);
        let Some(mut f) = Bounded::open(path) else {
            return info;
        };
        let head = f.bytes(0, 8).unwrap_or_default();
        if head.starts_with(b"Rar!\x1a\x07\x01\x00")
            || f.find_magic(b"Rar!\x1a\x07\x01\x00", 2 << 20).is_some()
        {
            parse_rar5(&mut f, &mut info);
        } else if head.starts_with(b"Rar!\x1a\x07\x00")
            || f.find_magic(b"Rar!\x1a\x07\x00", 2 << 20).is_some()
        {
            parse_rar4(&mut f, &mut info);
        } else if head.starts_with(b"7z\xbc\xaf\x27\x1c")
            || f.find_magic(b"7z\xbc\xaf\x27\x1c", 2 << 20).is_some()
        {
            if let Some(off) = f.find_magic(b"7z\xbc\xaf\x27\x1c", 2 << 20) {
                info.sfx_size = off;
                let sig = f.bytes(off, 8).unwrap_or_default();
                if sig.len() >= 8 {
                    info.version = format!("{}.{}", sig[6], sig[7]);
                }
                info.header = format!("{} (7z archive)", info.header);
            }
        } else {
            parse_zip(&mut f, &mut info);
        }
        info
    }

    fn parse_rar5(f: &mut Bounded, info: &mut ArchiveInfo) {
        let Some(base) = f.find_magic(b"Rar!\x1a\x07\x01\x00", 2 << 20) else {
            return;
        };
        info.sfx_size = base;
        info.version = "5.0".into();
        info.header = format!("{} (RAR archive)", info.header);
        info.encryption = "Absent".into();
        info.recovery = "Absent".into();
        info.lock = "Absent".into();
        let (mut folders, mut files, mut total, mut packed) = (0u64, 0u64, 0u64, 0u64);
        let mut pos = base + 8;
        for _ in 0..100_000 {
            if pos + 6 > f.len {
                break;
            }
            // Header: crc32(4), header size vint, then that many
            // bytes of header fields; data area follows.
            let Some(probe) = f.bytes(pos + 4, 10) else {
                break;
            };
            let mut p = 0usize;
            let Some(header_size) = vint(&probe, &mut p) else {
                break;
            };
            let fields_off = pos + 4 + p as u64;
            if header_size > (1 << 20) || fields_off + header_size > f.len {
                break;
            }
            let Some(hdr) = f.bytes(fields_off, header_size as usize) else {
                break;
            };
            let mut q = 0usize;
            let (Some(htype), Some(hflags)) = (vint(&hdr, &mut q), vint(&hdr, &mut q)) else {
                break;
            };
            let extra_size = if hflags & 0x0001 != 0 {
                vint(&hdr, &mut q).unwrap_or(0)
            } else {
                0
            };
            let data_size = if hflags & 0x0002 != 0 {
                vint(&hdr, &mut q).unwrap_or(0)
            } else {
                0
            };
            let data_off = fields_off + header_size;
            match htype {
                1 => {
                    // Main header: archive flags, [volume number],
                    // extra records (locator / metadata).
                    if let Some(aflags) = vint(&hdr, &mut q) {
                        if aflags & 0x0008 != 0 {
                            info.recovery = "Present".into();
                        }
                        if aflags & 0x0010 != 0 {
                            info.lock = "Present".into();
                        }
                        if aflags & 0x0002 != 0 {
                            let _ = vint(&hdr, &mut q);
                        }
                    }
                    parse_rar5_extra(&hdr, q, extra_size, info, None);
                }
                2 | 3 => {
                    // File / service header.
                    let file_flags = vint(&hdr, &mut q).unwrap_or(0);
                    let unpacked = vint(&hdr, &mut q).unwrap_or(0);
                    let _attrs = vint(&hdr, &mut q);
                    if file_flags & 0x0002 != 0 {
                        q = q.saturating_add(4); // mtime
                    }
                    if file_flags & 0x0004 != 0 {
                        q = q.saturating_add(4); // data crc
                    }
                    let comp_info = vint(&hdr, &mut q).unwrap_or(0);
                    let host = vint(&hdr, &mut q).unwrap_or(0);
                    let name_len = vint(&hdr, &mut q).unwrap_or(0) as usize;
                    let name = hdr
                        .get(q..q.saturating_add(name_len).min(hdr.len()))
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                        .unwrap_or_default();
                    q = q.saturating_add(name_len);
                    if htype == 2 {
                        if file_flags & 0x0001 != 0 {
                            folders += 1;
                        } else {
                            files += 1;
                            total = total.saturating_add(unpacked);
                            packed = packed.saturating_add(data_size);
                        }
                        let dict_code = (comp_info >> 10) & 0x3f;
                        let dict = (128u64 * 1024).checked_shl(dict_code.min(20) as u32);
                        if let Some(d) = dict {
                            info.dictionary = Some(info.dictionary.unwrap_or(0).max(d));
                        }
                        if info.host_os == "Unknown" {
                            info.host_os = match host {
                                0 => "Windows".into(),
                                1 => "Unix".into(),
                                _ => "Unknown".into(),
                            };
                        }
                        parse_rar5_extra(&hdr, q, extra_size, info, Some(&name));
                    } else {
                        match name.as_str() {
                            "CMT" => {
                                let raw = f
                                    .bytes(data_off, data_size.min(256 * 1024) as usize)
                                    .unwrap_or_default();
                                info.comment = Some(comment_text(&raw));
                            }
                            "RR" => info.recovery = "Present".into(),
                            _ => {}
                        }
                    }
                }
                4 => {
                    info.encryption = "Names and data".into();
                    break; // remaining headers are encrypted
                }
                5 => break, // end of archive
                _ => {}
            }
            let next = data_off.saturating_add(data_size);
            if next <= pos {
                break;
            }
            pos = next;
        }
        info.folders = Some(folders);
        info.files = Some(files);
        info.total_size = Some(total);
        if packed > 0 {
            info.packed_size = Some(packed);
        }
    }

    fn parse_rar5_extra(
        hdr: &[u8],
        mut q: usize,
        extra_size: u64,
        info: &mut ArchiveInfo,
        _file_name: Option<&str>,
    ) {
        // Extra records: size vint, type vint, payload. Bounded by
        // the header slice itself.
        let end = q.saturating_add(extra_size as usize).min(hdr.len());
        while q < end {
            let Some(rec_size) = vint(hdr, &mut q) else {
                break;
            };
            let rec_start = q;
            let Some(rec_type) = vint(hdr, &mut q) else {
                break;
            };
            let rec_end = rec_start.saturating_add(rec_size as usize).min(hdr.len());
            match rec_type {
                // File encryption record.
                0x01 if _file_name.is_some() => {
                    if info.encryption == "Absent" {
                        info.encryption = "Present".into();
                    }
                }
                // Main-header metadata record: flags, [name],
                // [original time as Unix seconds]. Best effort.
                0x02 if _file_name.is_none() => {
                    if let Some(mflags) = vint(hdr, &mut q) {
                        if mflags & 0x0001 != 0 {
                            if let Some(nlen) = vint(hdr, &mut q) {
                                let nlen = nlen as usize;
                                if let Some(raw) = hdr.get(q..q.saturating_add(nlen).min(rec_end)) {
                                    info.original_name = String::from_utf8_lossy(raw).into_owned();
                                }
                                q = q.saturating_add(nlen);
                            }
                        }
                        if mflags & 0x0002 != 0 {
                            if let Some(raw) = hdr.get(q..q.saturating_add(4).min(rec_end)) {
                                if raw.len() == 4 {
                                    let secs = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                                    if secs > 0 {
                                        info.original_time = unix_time_text(secs as u64);
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            if rec_end <= q {
                break;
            }
            q = rec_end;
        }
    }

    fn parse_rar4(f: &mut Bounded, info: &mut ArchiveInfo) {
        let Some(base) = f.find_magic(b"Rar!\x1a\x07\x00", 2 << 20) else {
            return;
        };
        info.sfx_size = base;
        info.header = format!("{} (RAR archive)", info.header);
        info.encryption = "Absent".into();
        info.recovery = "Absent".into();
        info.lock = "Absent".into();
        let (mut folders, mut files, mut total, mut packed) = (0u64, 0u64, 0u64, 0u64);
        let mut max_ver = 0u8;
        let mut pos = base + 7;
        for _ in 0..100_000 {
            let Some(hdr) = f.bytes(pos, 7) else { break };
            if hdr.len() < 7 {
                break;
            }
            let htype = hdr[2];
            let hflags = le16(&hdr, 3).unwrap_or(0);
            let hsize = le16(&hdr, 5).unwrap_or(0) as u64;
            if hsize < 7 || pos + hsize > f.len {
                break;
            }
            let add_size = if hflags & 0x8000 != 0 {
                f.bytes(pos + 7, 4).and_then(|b| le32(&b, 0)).unwrap_or(0) as u64
            } else {
                0
            };
            match htype {
                0x73 => {
                    // Main header flags live in the generic flags.
                    if hflags & 0x0004 != 0 {
                        info.lock = "Present".into();
                    }
                    if hflags & 0x0040 != 0 {
                        info.recovery = "Present".into();
                    }
                    if hflags & 0x0080 != 0 {
                        info.encryption = "Names and data".into();
                        break;
                    }
                }
                0x74 | 0x7a => {
                    // File / subblock header body.
                    let Some(body) = f.bytes(pos + 7, 25) else {
                        break;
                    };
                    if body.len() < 25 {
                        break;
                    }
                    let mut pack = le32(&body, 0).unwrap_or(0) as u64;
                    let mut unp = le32(&body, 4).unwrap_or(0) as u64;
                    let host = body[8];
                    let unp_ver = body[17];
                    let name_size = le16(&body, 19).unwrap_or(0) as usize;
                    let mut name_off = pos + 32;
                    if hflags & 0x0100 != 0 {
                        if let Some(hi) = f.bytes(pos + 32, 8) {
                            pack |= (le32(&hi, 0).unwrap_or(0) as u64) << 32;
                            unp |= (le32(&hi, 4).unwrap_or(0) as u64) << 32;
                        }
                        name_off += 8;
                    }
                    let name = f
                        .bytes(name_off, name_size.min(4096))
                        .map(|b| {
                            let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                            String::from_utf8_lossy(&b[..end]).into_owned()
                        })
                        .unwrap_or_default();
                    if htype == 0x74 {
                        max_ver = max_ver.max(unp_ver);
                        if hflags & 0xe000 == 0xe000 {
                            folders += 1;
                        } else {
                            files += 1;
                            total = total.saturating_add(unp);
                            packed = packed.saturating_add(pack);
                        }
                        if hflags & 0x0400 != 0 && info.encryption == "Absent" {
                            info.encryption = "Present".into();
                        }
                        let dict_bits = (hflags >> 5) & 0x7;
                        if dict_bits < 7 {
                            let dict = (64u64 * 1024) << dict_bits;
                            info.dictionary = Some(info.dictionary.unwrap_or(0).max(dict));
                        }
                        if info.host_os == "Unknown" {
                            info.host_os = match host {
                                0 => "MS-DOS".into(),
                                1 => "OS/2".into(),
                                2 => "Windows".into(),
                                3 => "Unix".into(),
                                4 => "Mac OS".into(),
                                5 => "BeOS".into(),
                                _ => "Unknown".into(),
                            };
                        }
                    } else {
                        match name.as_str() {
                            "CMT" => {
                                let raw = f
                                    .bytes(pos + hsize, add_size.min(256 * 1024) as usize)
                                    .unwrap_or_default();
                                info.comment = Some(comment_text(&raw));
                            }
                            "RR" => info.recovery = "Present".into(),
                            _ => {}
                        }
                    }
                }
                0x75 => {
                    // Old-style comment block.
                    let raw = f
                        .bytes(pos + hsize, add_size.min(256 * 1024) as usize)
                        .unwrap_or_default();
                    if !raw.is_empty() {
                        info.comment = Some(comment_text(&raw));
                    }
                }
                0x78 => info.recovery = "Present".into(),
                0x7b => break, // end of archive
                _ => {}
            }
            let next = pos.saturating_add(hsize).saturating_add(add_size);
            if next <= pos {
                break;
            }
            pos = next;
        }
        info.version = match max_ver {
            0 => "Unknown".into(),
            15 => "1.5".into(),
            20 => "2.0".into(),
            26 => "2.6".into(),
            29 => "2.9".into(),
            36 => "3.6".into(),
            v => format!("{}.{}", v / 10, v % 10),
        };
        info.folders = Some(folders);
        info.files = Some(files);
        info.total_size = Some(total);
        if packed > 0 {
            info.packed_size = Some(packed);
        }
    }

    fn parse_zip(f: &mut Bounded, info: &mut ArchiveInfo) {
        // End of central directory in the tail (comment <= 64 KiB).
        let tail_len = f.len.min(66_000);
        let Some(tail) = f.bytes(f.len - tail_len, tail_len as usize) else {
            return;
        };
        let mut eocd = None;
        if tail.len() >= 22 {
            for i in (0..=tail.len() - 22).rev() {
                if &tail[i..i + 4] == b"PK\x05\x06" {
                    let comment_len = le16(&tail, i + 20).unwrap_or(0) as usize;
                    if i + 22 + comment_len == tail.len() {
                        eocd = Some(i);
                        break;
                    }
                }
            }
        }
        let Some(i) = eocd else { return };
        let entries = le16(&tail, i + 10).unwrap_or(0) as u64;
        let cd_size = le32(&tail, i + 12).unwrap_or(0) as u64;
        let cd_off = le32(&tail, i + 16).unwrap_or(0) as u64;
        let comment_len = le16(&tail, i + 20).unwrap_or(0) as usize;
        if comment_len > 0 {
            if let Some(raw) = tail.get(i + 22..i + 22 + comment_len) {
                info.comment = Some(comment_text(raw));
            }
        }
        let eocd_abs = f.len - tail_len + i as u64;
        // Prepended stub (SFX) shifts every stored offset.
        let stub = eocd_abs.saturating_sub(cd_size).saturating_sub(cd_off);
        info.sfx_size = stub;
        info.header = format!("{} (ZIP archive)", info.header);
        info.encryption = "Absent".into();
        info.recovery = "Absent".into();
        info.lock = "Absent".into();
        let (mut folders, mut files, mut total, mut packed) = (0u64, 0u64, 0u64, 0u64);
        let mut max_ver = 0u16;
        let mut pos = cd_off.saturating_add(stub);
        for _ in 0..entries.min(100_000) {
            let Some(hdr) = f.bytes(pos, 46) else { break };
            if hdr.len() < 46 || &hdr[0..4] != b"PK\x01\x02" {
                break;
            }
            let host = hdr[5];
            max_ver = max_ver.max(le16(&hdr, 6).unwrap_or(0));
            let flags = le16(&hdr, 8).unwrap_or(0);
            let comp = le32(&hdr, 20).unwrap_or(0) as u64;
            let uncomp = le32(&hdr, 24).unwrap_or(0) as u64;
            let name_len = le16(&hdr, 28).unwrap_or(0) as u64;
            let extra_len = le16(&hdr, 30).unwrap_or(0) as u64;
            let entry_comment = le16(&hdr, 32).unwrap_or(0) as u64;
            let name = f
                .bytes(pos + 46, name_len.min(4096) as usize)
                .unwrap_or_default();
            if flags & 0x0001 != 0 && info.encryption == "Absent" {
                info.encryption = "Present".into();
            }
            if info.host_os == "Unknown" {
                info.host_os = match host {
                    0 => "MS-DOS".into(),
                    3 => "Unix".into(),
                    10 => "Windows NTFS".into(),
                    14 => "VFAT".into(),
                    19 => "OS X".into(),
                    _ => "Unknown".into(),
                };
            }
            if name.last() == Some(&b'/') || name.last() == Some(&b'\\') {
                folders += 1;
            } else {
                files += 1;
                total = total.saturating_add(uncomp);
                packed = packed.saturating_add(comp);
            }
            pos = pos
                .saturating_add(46)
                .saturating_add(name_len)
                .saturating_add(extra_len)
                .saturating_add(entry_comment);
        }
        if max_ver > 0 {
            info.version = format!("{}.{}", max_ver / 10, max_ver % 10);
        }
        if cd_off == 0xffff_ffff || entries == 0xffff {
            return; // ZIP64 locator not parsed; leave Unknown
        }
        info.folders = Some(folders);
        info.files = Some(files);
        info.total_size = Some(total);
        if packed > 0 {
            info.packed_size = Some(packed);
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum PageKind {
        Archive,
        Comment,
    }

    /// Heap state handed to a property page through
    /// PROPSHEETPAGEW.lParam. Freed by the PSPCB_RELEASE
    /// callback, which the sheet calls exactly once per created
    /// page (including DestroyPropertySheetPage on a page the
    /// shell refused). OBJECTS is held from AddPages until then,
    /// so the DLL cannot unload under a live page.
    struct PropPageData {
        kind: PageKind,
        info: ArchiveInfo,
        /// In-memory DLGTEMPLATE (PSP_DLGINDIRECT); must outlive
        /// the page, hence stored here. u32 backing = DWORD
        /// alignment the template format requires.
        template: Vec<u32>,
        title: Vec<u16>,
    }

    fn page_template(cx: i16, cy: i16) -> Vec<u32> {
        // DLGTEMPLATE + menu(0) + class(0) + title(0) +
        // DS_SETFONT pointsize/typeface. No template controls:
        // the dialog proc creates them in WM_INITDIALOG.
        const DS_SETFONT: u32 = 0x0000_0040;
        const WS_CHILD: u32 = 0x4000_0000;
        const WS_CLIPSIBLINGS: u32 = 0x0400_0000;
        let mut words: Vec<u16> = Vec::new();
        let style = WS_CHILD | WS_CLIPSIBLINGS | DS_SETFONT;
        words.push((style & 0xffff) as u16);
        words.push((style >> 16) as u16);
        words.extend([0, 0]); // dwExtendedStyle
        words.push(0); // cdit
        words.push(0); // x
        words.push(0); // y
        words.push(cx as u16);
        words.push(cy as u16);
        words.push(0); // menu
        words.push(0); // window class
        words.push(0); // title
        words.push(8); // point size
        words.extend("MS Shell Dlg".encode_utf16());
        words.push(0);
        if words.len() % 2 != 0 {
            words.push(0);
        }
        words
            .chunks_exact(2)
            .map(|c| (c[0] as u32) | ((c[1] as u32) << 16))
            .collect()
    }

    fn wide_z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn create_control(
        parent: HWND,
        class: &str,
        text: &str,
        style: u32,
        id: i32,
        font: isize,
    ) -> HWND {
        const WS_CHILD: u32 = 0x4000_0000;
        const WS_VISIBLE: u32 = 0x1000_0000;
        let class_w = wide_z(class);
        let text_w = wide_z(text);
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_w.as_ptr()),
                PCWSTR(text_w.as_ptr()),
                WINDOW_STYLE(WS_CHILD | WS_VISIBLE | style),
                0,
                0,
                0,
                0,
                parent,
                HMENU(id as isize as *mut core::ffi::c_void),
                HINSTANCE(MODULE.load(Ordering::SeqCst) as *mut core::ffi::c_void),
                None,
            )
        }
        .unwrap_or_default();
        if !hwnd.is_invalid() && font != 0 {
            unsafe {
                SendMessageW(hwnd, 0x0030, WPARAM(font as usize), LPARAM(1)); // WM_SETFONT
            }
        }
        hwnd
    }

    const IDC_FIRST: i32 = 1000;

    fn layout_page(hwnd: HWND, data: &PropPageData) {
        let mut rc = RECT::default();
        if unsafe { GetClientRect(hwnd, &mut rc) }.is_err() {
            return;
        }
        let w = (rc.right - rc.left).max(0);
        let h = (rc.bottom - rc.top).max(0);
        let margin = 8;
        match data.kind {
            PageKind::Comment => {
                if let Ok(edit) = unsafe { GetDlgItem(hwnd, IDC_FIRST) } {
                    let _ = unsafe {
                        MoveWindow(
                            edit,
                            margin,
                            margin,
                            (w - margin * 2).max(0),
                            (h - margin * 2).max(0),
                            TRUE,
                        )
                    };
                }
            }
            PageKind::Archive => {
                // Original rows: label x=51 w=93, value x=145
                // w=75 (of 225 DU); header row spans full width.
                // Proportions, not pixels, so DPI scaling holds.
                let rows = data.info.rows();
                let row_h = if rows.is_empty() {
                    16
                } else {
                    (h - margin * 2).max(0) / rows.len() as i32
                };
                let label_x = margin + w * 51 / 225;
                let label_w = (w * 93 / 225).max(0);
                let value_x = margin + w * 145 / 225;
                let value_w = (w - value_x - margin).max(0);
                for (i, (label, _)) in rows.iter().enumerate() {
                    let y = margin + row_h * i as i32;
                    if label.is_empty() {
                        if let Ok(c) = unsafe { GetDlgItem(hwnd, IDC_FIRST + 1) } {
                            let _ = unsafe {
                                MoveWindow(c, margin, y, (w - margin * 2).max(0), row_h, TRUE)
                            };
                        }
                        continue;
                    }
                    let id = IDC_FIRST + 2 + (i as i32 - 1) * 2;
                    if let Ok(c) = unsafe { GetDlgItem(hwnd, id) } {
                        let _ = unsafe { MoveWindow(c, label_x, y, label_w, row_h, TRUE) };
                    }
                    if let Ok(c) = unsafe { GetDlgItem(hwnd, id + 1) } {
                        let _ = unsafe { MoveWindow(c, value_x, y, value_w, row_h, TRUE) };
                    }
                }
            }
        }
    }

    unsafe extern "system" fn prop_page_proc(
        hwnd: HWND,
        msg: u32,
        _wparam: WPARAM,
        lparam: LPARAM,
    ) -> isize {
        // No panic may cross into Explorer's dialog manager.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            const WM_INITDIALOG: u32 = 0x0110;
            const WM_SIZE: u32 = 0x0005;
            match msg {
                WM_INITDIALOG => {
                    // lParam points at the PROPSHEETPAGEW copy.
                    let page = &*(lparam.0 as *const PROPSHEETPAGEW);
                    let data = &*(page.lParam.0 as *const PropPageData);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, page.lParam.0 as _);
                    let font = SendMessageW(hwnd, 0x0031, WPARAM(0), LPARAM(0)).0; // WM_GETFONT
                    match data.kind {
                        PageKind::Comment => {
                            const ES_MULTILINE: u32 = 0x0004;
                            const ES_READONLY: u32 = 0x0800;
                            const ES_AUTOVSCROLL: u32 = 0x0040;
                            const WS_VSCROLL: u32 = 0x0020_0000;
                            const WS_BORDER: u32 = 0x0080_0000;
                            const WS_TABSTOP: u32 = 0x0001_0000;
                            let text = data
                                .info
                                .comment
                                .clone()
                                .unwrap_or_default()
                                .replace('\n', "\r\n")
                                .replace("\r\r\n", "\r\n");
                            create_control(
                                hwnd,
                                "EDIT",
                                &text,
                                ES_MULTILINE
                                    | ES_READONLY
                                    | ES_AUTOVSCROLL
                                    | WS_VSCROLL
                                    | WS_BORDER
                                    | WS_TABSTOP,
                                IDC_FIRST,
                                font,
                            );
                        }
                        PageKind::Archive => {
                            const SS_LEFT: u32 = 0x0000;
                            const SS_CENTER: u32 = 0x0001;
                            const SS_ENDELLIPSIS: u32 = 0x4000;
                            for (i, (label, value)) in data.info.rows().iter().enumerate() {
                                if label.is_empty() {
                                    create_control(
                                        hwnd,
                                        "STATIC",
                                        value,
                                        SS_CENTER | SS_ENDELLIPSIS,
                                        IDC_FIRST + 1,
                                        font,
                                    );
                                    continue;
                                }
                                let id = IDC_FIRST + 2 + (i as i32 - 1) * 2;
                                create_control(hwnd, "STATIC", label, SS_LEFT, id, font);
                                create_control(
                                    hwnd,
                                    "STATIC",
                                    value,
                                    SS_LEFT | SS_ENDELLIPSIS,
                                    id + 1,
                                    font,
                                );
                            }
                        }
                    }
                    layout_page(hwnd, data);
                    1 // TRUE: let the sheet set focus
                }
                WM_SIZE => {
                    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
                    if ptr != 0 {
                        layout_page(hwnd, &*(ptr as *const PropPageData));
                    }
                    0
                }
                _ => 0,
            }
        }));
        result.unwrap_or(0)
    }

    unsafe extern "system" fn prop_page_callback(
        _hwnd: HWND,
        msg: PSPCB_MESSAGE,
        page: *mut PROPSHEETPAGEW,
    ) -> u32 {
        if msg == PSPCB_RELEASE && !page.is_null() {
            let ptr = (*page).lParam.0 as *mut PropPageData;
            if !ptr.is_null() {
                // Balance the OBJECTS hold taken in AddPages and
                // free the page state exactly once.
                drop(Box::from_raw(ptr));
                OBJECTS.fetch_sub(1, Ordering::SeqCst);
            }
        }
        1
    }

    #[implement(IShellExtInit, IShellPropSheetExt)]
    struct PropSheetExt {
        path: RefCell<Option<PathBuf>>,
    }

    impl PropSheetExt {
        fn new() -> Self {
            OBJECTS.fetch_add(1, Ordering::SeqCst);
            Self {
                path: RefCell::new(None),
            }
        }
    }
    impl Drop for PropSheetExt {
        fn drop(&mut self) {
            OBJECTS.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl IShellExtInit_Impl for PropSheetExt_Impl {
        fn Initialize(
            &self,
            _pidlfolder: *const ITEMIDLIST,
            pdtobj: Option<&IDataObject>,
            _hkeyprogid: HKEY,
        ) -> Result<()> {
            guard(|| {
                *self.path.borrow_mut() = pdtobj.and_then(|d| hdrop_paths(d).into_iter().next());
                Ok(())
            })
        }
    }

    fn add_prop_pages(
        path: Option<PathBuf>,
        pfnaddpage: LPFNSVADDPROPSHEETPAGE,
        lparam: LPARAM,
    ) -> Result<()> {
        guard(|| unsafe {
            {
                let Some(add_page) = pfnaddpage else {
                    return Err(Error::from_hresult(E_POINTER));
                };
                let Some(path) = path else {
                    return Ok(());
                };
                let info = archive_info(&path);
                for (kind, title, cy) in [
                    (PageKind::Archive, "Archive", 194i16),
                    (PageKind::Comment, "Comment", 220i16),
                ] {
                    let data = Box::new(PropPageData {
                        kind,
                        info: info.clone(),
                        template: page_template(225, cy),
                        title: wide_z(title),
                    });
                    let data_ptr = Box::into_raw(data);
                    // Held until PSPCB_RELEASE frees the box.
                    OBJECTS.fetch_add(1, Ordering::SeqCst);
                    let mut page = PROPSHEETPAGEW {
                        dwSize: std::mem::size_of::<PROPSHEETPAGEW>() as u32,
                        dwFlags: PSP_DLGINDIRECT | PSP_USETITLE | PSP_USECALLBACK,
                        hInstance: HINSTANCE(
                            MODULE.load(Ordering::SeqCst) as *mut core::ffi::c_void
                        ),
                        Anonymous1: PROPSHEETPAGEW_0 {
                            pResource: (*data_ptr).template.as_ptr() as *mut DLGTEMPLATE,
                        },
                        pszTitle: PCWSTR((*data_ptr).title.as_ptr()),
                        pfnDlgProc: Some(prop_page_proc),
                        lParam: LPARAM(data_ptr as isize),
                        pfnCallback: Some(prop_page_callback),
                        ..Default::default()
                    };
                    let handle = CreatePropertySheetPageW(&mut page);
                    if handle.is_invalid() {
                        // No page exists, so no release callback
                        // will fire: free here.
                        drop(Box::from_raw(data_ptr));
                        OBJECTS.fetch_sub(1, Ordering::SeqCst);
                        continue;
                    }
                    if !add_page(handle, lparam).as_bool() {
                        // Sheet refused the page; destroying it
                        // fires PSPCB_RELEASE, freeing the box.
                        let _ = DestroyPropertySheetPage(handle);
                    }
                }
                Ok(())
            }
        })
    }

    impl IShellPropSheetExt_Impl for PropSheetExt_Impl {
        fn AddPages(&self, pfnaddpage: LPFNSVADDPROPSHEETPAGE, lparam: LPARAM) -> Result<()> {
            if !shell_enabled() {
                return Err(Error::from_hresult(E_NOTIMPL));
            }
            add_prop_pages(self.path.borrow().clone(), pfnaddpage, lparam)
        }
        fn ReplacePage(
            &self,
            _upageid: u32,
            _pfnreplacewith: LPFNSVADDPROPSHEETPAGE,
            _lparam: LPARAM,
        ) -> Result<()> {
            Err(Error::from_hresult(E_NOTIMPL))
        }
    }

    // The sparse-package host may create IUnknown and then QI
    // IExplorerCommand, so the unified object answers it as
    // the root command (same behavior as Command::Root).
    impl IExplorerCommand_Impl for LegacyMenu_Impl {
        fn GetTitle(&self, array: Option<&IShellItemArray>) -> Result<PWSTR> {
            alloc_pwstr_os(&kind_title(Kind::Root, &selection_paths(array)))
        }
        fn GetIcon(&self, _array: Option<&IShellItemArray>) -> Result<PWSTR> {
            if shell_setting("MenuIcons") {
                let mut icon = exe_path().into_os_string();
                icon.push(",0");
                alloc_pwstr_os(&icon)
            } else {
                Err(Error::from_hresult(HRESULT(0x80004001u32 as i32)))
            }
        }
        fn GetToolTip(&self, _array: Option<&IShellItemArray>) -> Result<PWSTR> {
            alloc_pwstr(Kind::Root.title())
        }
        fn GetCanonicalName(&self) -> Result<GUID> {
            Ok(Kind::Root.canonical())
        }
        fn GetState(&self, _array: Option<&IShellItemArray>, _slow: BOOL) -> Result<u32> {
            if !shell_setting("ShellIntegration") || !shell_setting("CascadedMenus") {
                return Ok(ECS_HIDDEN.0 as u32);
            }
            Ok(ECS_ENABLED.0 as u32)
        }
        fn Invoke(&self, array: Option<&IShellItemArray>, _pbc: Option<&IBindCtx>) -> Result<()> {
            if !shell_enabled() {
                return Err(Error::from_hresult(E_NOTIMPL));
            }
            guard(|| {
                invoke_kind(Kind::Root, &selection_paths(array));
                Ok(())
            })
        }
        fn GetFlags(&self) -> Result<u32> {
            Ok(ECF_HASSUBCOMMANDS.0 as u32)
        }
        fn EnumSubCommands(&self) -> Result<IEnumExplorerCommand> {
            if !shell_enabled() {
                return Err(Error::from_hresult(E_NOTIMPL));
            }
            let enumerator: IEnumExplorerCommand = Enumerator::new(0).into();
            Ok(enumerator)
        }
    }

    impl IShellPropSheetExt_Impl for LegacyMenu_Impl {
        fn AddPages(&self, pfnaddpage: LPFNSVADDPROPSHEETPAGE, lparam: LPARAM) -> Result<()> {
            if !shell_enabled() {
                return Err(Error::from_hresult(E_NOTIMPL));
            }
            add_prop_pages(self.paths.borrow().first().cloned(), pfnaddpage, lparam)
        }
        fn ReplacePage(
            &self,
            _upageid: u32,
            _pfnreplacewith: LPFNSVADDPROPSHEETPAGE,
            _lparam: LPARAM,
        ) -> Result<()> {
            Err(Error::from_hresult(E_NOTIMPL))
        }
    }

    #[derive(Clone, Copy)]
    enum ClassKind {
        Explorer,
        Legacy,
        Drop,
        Props,
    }

    #[implement(IClassFactory)]
    struct Factory {
        class: ClassKind,
    }

    impl Factory {
        fn new(class: ClassKind) -> Self {
            OBJECTS.fetch_add(1, Ordering::SeqCst);
            Self { class }
        }
    }
    impl Drop for Factory {
        fn drop(&mut self) {
            OBJECTS.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl IClassFactory_Impl for Factory_Impl {
        fn CreateInstance(
            &self,
            punkouter: Option<&IUnknown>,
            riid: *const GUID,
            ppvobject: *mut *mut core::ffi::c_void,
        ) -> Result<()> {
            if punkouter.is_some() {
                return Err(Error::from_hresult(HRESULT(0x80040110u32 as i32))); // CLASS_E_NOAGGREGATION
            }
            // One registered CLSID for every role (original
            // shape): dispatch on the requested interface.
            // Legacy per-role CLSIDs still resolve for stale
            // registrations from older installs.
            unsafe {
                let iid = if riid.is_null() {
                    IUnknown::IID
                } else {
                    *riid
                };
                match self.class {
                    ClassKind::Explorer
                        if iid == IDropTarget::IID
                            || iid == IPersistFile::IID
                            || iid == IPersist::IID =>
                    {
                        let target: IDropTarget = DropTarget::new().into();
                        target.query(riid, ppvobject).ok()
                    }
                    ClassKind::Explorer => {
                        // IContextMenu / IShellExtInit /
                        // IShellPropSheetExt / IUnknown: one
                        // object answers all three.
                        let menu: IContextMenu = LegacyMenu::new().into();
                        menu.query(riid, ppvobject).ok()
                    }
                    ClassKind::Legacy => {
                        let menu: IContextMenu = LegacyMenu::new().into();
                        menu.query(riid, ppvobject).ok()
                    }
                    ClassKind::Drop => {
                        let target: IDropTarget = DropTarget::new().into();
                        target.query(riid, ppvobject).ok()
                    }
                    ClassKind::Props => {
                        let ext: IShellPropSheetExt = PropSheetExt::new().into();
                        ext.query(riid, ppvobject).ok()
                    }
                }
            }
        }
        fn LockServer(&self, flock: BOOL) -> Result<()> {
            if flock.as_bool() {
                OBJECTS.fetch_add(1, Ordering::SeqCst);
            } else {
                let _ = OBJECTS.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    Some(n.saturating_sub(1))
                });
            }
            Ok(())
        }
    }

    // ---- registry helpers for DllRegisterServer / DllUnregisterServer ----

    fn set_reg_string(key: &str, name: Option<&str>, value: &str) -> Result<()> {
        set_reg_string_root(HKEY_CLASSES_ROOT, key, name, OsStr::new(value))
    }

    fn set_reg_string_root(root: HKEY, key: &str, name: Option<&str>, value: &OsStr) -> Result<()> {
        unsafe {
            let mut hkey = HKEY::default();
            let subkey = HSTRING::from(key);
            let status = RegCreateKeyExW(
                root,
                &subkey,
                0,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hkey,
                None,
            );
            if status.is_err() {
                return Err(Error::from_hresult(HRESULT::from_win32(status.0)));
            }
            let wide: Vec<u16> = value.encode_wide().chain([0]).collect();
            let bytes: &[u8] =
                std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2);
            let value_name = name.map(HSTRING::from);
            let name_ptr = value_name
                .as_ref()
                .map(|n| PCWSTR(n.as_ptr()))
                .unwrap_or(PCWSTR::null());
            let status = RegSetValueExW(hkey, name_ptr, 0, REG_SZ, Some(bytes));
            let _ = RegCloseKey(hkey);
            if status.is_err() {
                return Err(Error::from_hresult(HRESULT::from_win32(status.0)));
            }
            Ok(())
        }
    }

    fn delete_reg_tree(key: &str) {
        unsafe {
            let subkey = HSTRING::from(key);
            let _ = RegDeleteTreeW(HKEY_CLASSES_ROOT, &subkey);
        }
    }

    const APPROVED_KEY: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved";
    // Registration shape mirrors the original installer
    // exactly: ONE CLSID, no registry shell verbs at all.
    // Classic menu = shellex\ContextMenuHandlers on *, Folder,
    // lnkfile and the archive ProgIds; right-drag =
    // DragDropHandlers on Folder/Drive; drop-onto-archive and
    // property pages hang off the ProgIds (plus exefile pages
    // for SFX). The Windows 11 first-level menu comes only
    // from the sparse MSIX verb (* + Directory).
    const CLASSES: [(&str, &str); 1] = [(CLSID_STR, "RustRAR")];
    /// Per-role CLSIDs older installs registered; only deleted
    /// now, never written.
    const OLD_CLASSES: [&str; 3] = [LEGACY_CLSID_STR, DROP_CLSID_STR, PROPS_CLSID_STR];
    const PROGIDS: [&str; 4] = ["RustRAR", "RustRAR.ZIP", "RustRAR.REV", "RustRAR.Archive"];

    fn delete_approved_value(clsid: &str) {
        unsafe {
            let mut hkey = HKEY::default();
            let subkey = HSTRING::from(APPROVED_KEY);
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, &subkey, 0, KEY_WRITE, &mut hkey).is_ok() {
                let name = HSTRING::from(clsid);
                let _ = RegDeleteValueW(hkey, PCWSTR(name.as_ptr()));
                let _ = RegCloseKey(hkey);
            }
        }
    }

    fn dll_path() -> OsString {
        module_path()
            .map(|p| p.into_os_string())
            .unwrap_or_else(|| OsString::from("RustRARExt.dll"))
    }

    const EXTS: [&str; 26] = [
        "zip", "7z", "rar", "tar", "tgz", "gz", "bz2", "xz", "zst", "iso", "cab", "arj", "lzh",
        "jar", "zipx", "z", "uue", "uu", "lz", "001", "tbz2", "tbz", "txz", "tzst", "udf", "lha",
    ];
    /// Handler keys written by register(): (key, is DropHandler
    /// style where the key itself is the handler).
    fn handler_keys() -> Vec<String> {
        let mut v = vec![
            r"*\shellex\ContextMenuHandlers\RustRAR".to_string(),
            r"Folder\shellex\ContextMenuHandlers\RustRAR".into(),
            r"lnkfile\shellex\ContextMenuHandlers\RustRAR".into(),
            r"Folder\shellex\DragDropHandlers\RustRAR".into(),
            r"Drive\shellex\DragDropHandlers\RustRAR".into(),
            r"exefile\shellex\PropertySheetHandlers\RustRAR".into(),
        ];
        for prog in PROGIDS {
            v.push(format!(r"{prog}\shellex\ContextMenuHandlers\RustRAR"));
            v.push(format!(r"{prog}\shellex\DropHandler"));
            v.push(format!(r"{prog}\shellex\PropertySheetHandlers\RustRAR"));
        }
        v
    }
    /// Keys older installs wrote (registry verbs, per-extension
    /// shellex): register() deletes them so an upgrade cannot
    /// leave duplicate flat verbs beside the handler menu.
    fn stale_keys() -> Vec<String> {
        let mut v = Vec::new();
        for e in EXTS {
            for verb in [
                "RustRAR",
                "RustRAR.Open",
                "RustRAR.ExtractHere",
                "RustRAR.ExtractTo",
                "RustRAR.ExtractFiles",
                "RustRAR.Test",
                "RustRAR.Convert",
            ] {
                v.push(format!(r"SystemFileAssociations\.{e}\shell\{verb}"));
            }
            v.push(format!(
                r"SystemFileAssociations\.{e}\shellex\ContextMenuHandlers\RustRAR"
            ));
            v.push(format!(r"SystemFileAssociations\.{e}\shellex\DropHandler"));
            v.push(format!(
                r"SystemFileAssociations\.{e}\shellex\PropertySheetHandlers\RustRAR"
            ));
            v.push(format!(r"RustRAR.{e}\shellex\DropHandler"));
        }
        for base in ["*", "Directory"] {
            for verb in ["RustRAR", "RustRAR.AddToZip", "RustRAR.AddDialog"] {
                v.push(format!(r"{base}\shell\{verb}"));
            }
        }
        v.push(r"Directory\Background\shell\RustRAR".into());
        v.push(r"Drive\shell\RustRAR".into());
        v.push(r"Directory\shellex\ContextMenuHandlers\RustRAR".into());
        v
    }

    pub fn register() -> Result<()> {
        for key in stale_keys() {
            delete_reg_tree(&key);
        }
        for clsid in OLD_CLASSES {
            delete_reg_tree(&format!(r"CLSID\{clsid}"));
            delete_approved_value(clsid);
        }
        for (clsid, name) in CLASSES {
            let clsid_key = format!(r"CLSID\{clsid}");
            set_reg_string(&clsid_key, None, name)?;
            set_reg_string_root(
                HKEY_CLASSES_ROOT,
                &format!(r"{clsid_key}\InprocServer32"),
                None,
                &dll_path(),
            )?;
            set_reg_string(
                &format!(r"{clsid_key}\InprocServer32"),
                Some("ThreadingModel"),
                "Apartment",
            )?;
            let _ =
                set_reg_string_root(HKEY_LOCAL_MACHINE, APPROVED_KEY, Some(clsid), OsStr::new(name));
        }
        for key in handler_keys() {
            set_reg_string(&key, None, CLSID_STR)?;
        }
        Ok(())
    }

    pub fn unregister() {
        for key in handler_keys().iter().chain(stale_keys().iter()) {
            delete_reg_tree(key);
        }
        for (clsid, _) in CLASSES {
            delete_reg_tree(&format!(r"CLSID\{clsid}"));
            delete_approved_value(clsid);
        }
        for clsid in OLD_CLASSES {
            delete_reg_tree(&format!(r"CLSID\{clsid}"));
            delete_approved_value(clsid);
        }
    }

    // ---- DLL exports ----

    #[no_mangle]
    pub extern "system" fn DllMain(
        hinst: HINSTANCE,
        reason: u32,
        _reserved: *mut core::ffi::c_void,
    ) -> BOOL {
        if reason == 1 {
            // DLL_PROCESS_ATTACH
            MODULE.store(hinst.0 as usize, Ordering::SeqCst);
        }
        TRUE
    }

    #[no_mangle]
    pub extern "system" fn DllGetClassObject(
        rclsid: *const GUID,
        riid: *const GUID,
        ppv: *mut *mut core::ffi::c_void,
    ) -> HRESULT {
        unsafe {
            if rclsid.is_null() {
                return HRESULT(0x80040111u32 as i32); // CLASS_E_CLASSNOTAVAILABLE
            }
            let class = if *rclsid == CLSID_RUSTRAR {
                ClassKind::Explorer
            } else if *rclsid == CLSID_LEGACY {
                ClassKind::Legacy
            } else if *rclsid == CLSID_DROP {
                ClassKind::Drop
            } else if *rclsid == CLSID_PROPS {
                ClassKind::Props
            } else {
                return HRESULT(0x80040111u32 as i32); // CLASS_E_CLASSNOTAVAILABLE
            };
            let factory: IClassFactory = Factory::new(class).into();
            factory.query(riid, ppv)
        }
    }

    #[no_mangle]
    pub extern "system" fn DllCanUnloadNow() -> HRESULT {
        if OBJECTS.load(Ordering::SeqCst) == 0 {
            S_OK
        } else {
            S_FALSE
        }
    }

    #[no_mangle]
    pub extern "system" fn DllRegisterServer() -> HRESULT {
        match register() {
            Ok(()) => S_OK,
            Err(e) => e.code(),
        }
    }

    #[no_mangle]
    pub extern "system" fn DllUnregisterServer() -> HRESULT {
        unregister();
        S_OK
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn spawn_ladder_drops_breakaway_then_flags() {
            let ladder = spawn_flag_ladder();
            assert_ne!(ladder[0] & CREATE_BREAKAWAY_FROM_JOB, 0);
            assert_eq!(ladder[1] & CREATE_BREAKAWAY_FROM_JOB, 0);
            assert_ne!(ladder[1] & DETACHED_PROCESS, 0);
            assert_eq!(ladder[2], 0);
        }

        #[test]
        fn exe_path_is_absolute_existing_or_empty() {
            // Not installed (no exe beside the DLL, no
            // registry install) is empty, and callers
            // no-op on it; anything returned is the
            // absolute installed exe, never a bare name
            // resolved through Explorer's PATH/cwd.
            let exe = exe_path();
            assert!(
                exe.as_os_str().is_empty()
                    || (exe.is_absolute()
                        && exe.is_file()
                        && exe.file_name().is_some_and(|n| {
                            n.eq_ignore_ascii_case("rustrar.exe")
                        })),
                "{exe:?}"
            );
        }

        #[test]
        fn drop_target_reports_registered_class() {
            // Registration deletes the per-role CLSIDs, so the
            // reported class must be the registered root one.
            assert!(drop_target_class_id() == CLSID_RUSTRAR);
            assert!(drop_target_class_id() != CLSID_DROP);
        }

        #[test]
        fn archive_stem_part_digits_only() {
            let stem = |name: &str| {
                archive_stem(std::path::Path::new(name))
                    .to_string_lossy()
                    .into_owned()
            };
            assert_eq!(stem("a.part1.rar"), "a");
            assert_eq!(stem("a.part10.rev"), "a");
            assert_eq!(stem("my.partial.rar"), "my.partial");
            assert_eq!(stem("a.part1x.rar"), "a.part1x");
            assert_eq!(stem("a.part1.backup.rar"), "a.part1.backup");
            assert_eq!(stem("archive.tar.gz"), "archive");
        }

        #[test]
        fn add_title_directory_keeps_full_name() {
            // A directory selection archives under its full
            // name; the title must promise that name, not a
            // stem-stripped one.
            let dir = std::env::temp_dir().join(format!(
                "rustrar-shell-title-{}.part1",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let name = dir.file_name().unwrap().to_string_lossy().into_owned();
            for (kind, suffix) in
                [(Kind::AddToRar, ".rar"), (Kind::AddToZip, ".zip")]
            {
                let title = kind_title(kind, std::slice::from_ref(&dir))
                    .to_string_lossy()
                    .into_owned();
                assert_eq!(title, format!("Add to {name}{suffix}"));
            }
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn legacy_comment_decodes_without_replacement_chars() {
            // Valid UTF-8 passes through unchanged.
            assert_eq!(comment_text("caf\u{e9}".as_bytes()), "caf\u{e9}");
            // A lone ANSI byte is not valid UTF-8; it must
            // decode through the system code page instead of
            // becoming U+FFFD.
            let decoded = comment_text(&[b'c', b'a', b'f', 0xe9]);
            assert_eq!(decoded.chars().count(), 4);
            assert!(!decoded.contains('\u{fffd}'));
        }
    }
}

#[cfg(windows)]
pub use imp::{CLSID_STR, DROP_CLSID_STR, LEGACY_CLSID_STR, PROPS_CLSID_STR};
