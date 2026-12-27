//! RustRARExt: Explorer shell extension for RustRAR.
//!
//! Three COM classes share the Kind/SUBCOMMANDS menu model:
//! - IExplorerCommand cascade (Windows 11 command model), verb
//!   keys on archive extensions, all files and folders.
//! - Legacy IShellExtInit + IContextMenu cascade for
//!   ContextMenuHandlers and right-drag DragDropHandlers,
//!   gated by the LegacyContextMenus / DragAdd / DragExtract
//!   Settings DWORDs (legacy default off, drag defaults on).
//! - IDropTarget + IPersistFile drop handler: files dropped on
//!   an archive icon are added to it (`add-to` hidden command),
//!   gated by DragAdd.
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
    use windows::Win32::UI::Shell::Common::ITEMIDLIST;
    use windows::Win32::UI::Shell::*;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreatePopupMenu, DestroyMenu, InsertMenuW, HMENU, MF_BYPOSITION, MF_POPUP, MF_SEPARATOR,
        MF_STRING,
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
            // Original defaults (REA 7.30): Test and Convert
            // default OFF; Add to ZIP is our opt-in extra (the
            // original shows one "Add to <name>" item).
            if matches!(self, Kind::AddToZip | Kind::Test | Kind::Convert) {
                shell_setting_default(self.setting_name(), false)
            } else {
                shell_setting(self.setting_name())
            }
        }
    }

    // Original menu order (REA 7.30): open group, archiving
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

    fn archive_stem(path: &std::path::Path) -> String {
        // Never slice by indices from a lowercased copy: Unicode
        // lowercasing changes byte lengths, and a panic here aborts
        // Explorer. Suffixes are ASCII, so compare ASCII-insensitively
        // on the original and strip by char count.
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        for suf in [
            ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz", ".tzst",
        ] {
            // Byte compare, never str slicing: len-suf.len() can land
            // inside a multibyte char and slicing there panics, which
            // aborts Explorer across the COM boundary.
            if name.len() > suf.len()
                && name.as_bytes()[name.len() - suf.len()..].eq_ignore_ascii_case(suf.as_bytes())
            {
                return name[..name.len() - suf.len()].to_string();
            }
        }
        if name.to_ascii_lowercase().ends_with(".rar") {
            if let Some(i) = name.to_ascii_lowercase().find(".part") {
                return name[..i].to_string();
            }
        }
        path.file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    }

    fn shell_setting(name: &str) -> bool {
        shell_setting_default(name, true)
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
            if ok {
                data != 0
            } else {
                default
            }
        }
    }

    fn shell_setting_string(name: &str) -> String {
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
                return String::new();
            }
            let val: Vec<u16> = name.encode_utf16().chain([0]).collect();
            let mut buf = [0u16; 512];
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
            let _ = RegCloseKey(key);
            if !ok {
                return String::new();
            }
            let n = (len as usize / 2).min(buf.len());
            String::from_utf16_lossy(&buf[..n])
                .trim_end_matches('\0')
                .to_string()
        }
    }

    /// "Always display archiving items for" masks: space-separated
    /// wildcards ("*", "*.rar", "backup*") matched against the
    /// file name, case-insensitive, like the original.
    fn always_archiving_for(path: &std::path::Path) -> bool {
        // Original default masks: "*.iso" (REA 7.30). An
        // explicitly empty setting means no override; absent
        // setting falls back to the original default. The
        // settings writer always writes the value, seeding
        // "*.iso" when unset, so empty here is explicit.
        let masks = shell_setting_string("AlwaysArchivingFor");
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
        let wide: Vec<u16> = s.encode_utf16().chain([0]).collect();
        unsafe {
            let mem = CoTaskMemAlloc(wide.len() * 2) as *mut u16;
            if mem.is_null() {
                return Err(Error::from_hresult(E_OUTOFMEMORY));
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), mem, wide.len());
            Ok(PWSTR(mem))
        }
    }

    fn exe_path() -> PathBuf {
        let module = MODULE.load(Ordering::SeqCst);
        if module != 0 {
            let mut buf = [0u16; 1024];
            let len = unsafe { GetModuleFileNameW(HMODULE(module as *mut _), &mut buf) };
            if len > 0 {
                let dll = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
                if let Some(dir) = dll.parent() {
                    let exe = dir.join("rustrar.exe");
                    if exe.is_file() {
                        return exe;
                    }
                }
            }
        }
        PathBuf::from("rustrar.exe")
    }

    fn selection_paths(array: Option<&IShellItemArray>) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let Some(array) = array else { return out };
        unsafe {
            let count = array.GetCount().unwrap_or(0);
            for i in 0..count {
                if let Ok(item) = array.GetItemAt(i) {
                    if let Ok(pw) = item.GetDisplayName(SIGDN_FILESYSPATH) {
                        out.push(PathBuf::from(pw.to_string().unwrap_or_default()));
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
        // Keep in sync with the installer's extension set (flat verbs,
        // cascade verb, OpenWithProgids, Capabilities).
        [
            ".zip", ".7z", ".rar", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".zst", ".iso", ".cab",
            ".arj", ".lzh", ".jar", ".zipx", ".z", ".uue", ".lz", ".001", ".tbz2", ".txz", ".tzst",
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

    /// SFX exe: contains ZIP EOCD or RAR signature in tail/head scan.
    fn is_sfx(path: &std::path::Path) -> bool {
        if !sfx_check_allowed(path) {
            return false;
        }
        use std::io::{Read, Seek, SeekFrom};
        let Ok(mut f) = std::fs::File::open(path) else {
            return false;
        };
        let Ok(len) = f.seek(SeekFrom::End(0)) else {
            return false;
        };
        let scan = len.min(1 << 20);
        if f.seek(SeekFrom::End(-(scan as i64))).is_err() {
            return false;
        }
        let mut buf = vec![0u8; scan as usize];
        if f.read_exact(&mut buf).is_err() {
            return false;
        }
        buf.windows(4).any(|w| w == b"PK\x05\x06" || w == b"Rar!")
    }

    fn kind_title(kind: Kind, paths: &[PathBuf]) -> String {
        match (kind, paths.first()) {
            (Kind::ExtractTo, Some(p)) => format!("Extract to {}\\", archive_stem(p)),
            (Kind::AddToRar, Some(p)) => format!("Add to {}.rar", archive_stem(p)),
            (Kind::AddToZip, Some(p)) => format!("Add to {}.zip", archive_stem(p)),
            (Kind::CompressRarEmail, Some(p)) => {
                format!("Compress to {}.rar and email", archive_stem(p))
            }
            _ => kind.title().to_string(),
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

    fn spawn_detached(args: &[String]) {
        // Fully detached: no inherited Explorer handles/console,
        // own process group. Inheriting Explorer's handles and
        // job/console state can take Explorer down with us.
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        let _ = std::process::Command::new(exe_path())
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB)
            .spawn();
    }

    /// One process per action (batch), archives filtered for
    /// archive-only items in mixed selections.
    fn invoke_kind(kind: Kind, paths: &[PathBuf]) {
        if paths.is_empty() || kind == Kind::Root {
            return;
        }
        let archives: Vec<String> = paths
            .iter()
            .filter(|p| is_archive(p))
            .map(|p| p.display().to_string())
            .collect();
        let all: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
        let batch = |cmd: &str, items: &[String]| {
            if items.is_empty() {
                return;
            }
            let mut args = vec![cmd.to_string()];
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
            Kind::ExtractHere => batch("extract-here-batch", &archives),
            Kind::ExtractTo => batch("extract-to", &archives),
            Kind::ExtractEach => batch("extract-each", &archives),
            Kind::AddDialog => batch("gui-add", &all),
            Kind::AddToRar => batch("add-to-rar", &all),
            Kind::AddToZip => batch("add-to-zip", &all),
            Kind::CompressRarEmail => batch("compress-rar-email", &all),
            Kind::CompressEmail => batch("compress-email", &all),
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
                        out.push(PathBuf::from(String::from_utf16_lossy(
                            &buf[..got as usize],
                        )));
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
            alloc_pwstr(&kind_title(self.kind, &selection_paths(array)))
        }
        fn GetIcon(&self, _array: Option<&IShellItemArray>) -> Result<PWSTR> {
            if shell_setting("MenuIcons") {
                alloc_pwstr(&format!("{},0", exe_path().display()))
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
            invoke_kind(self.kind, &selection_paths(array));
            Ok(())
        }
        fn GetFlags(&self) -> Result<u32> {
            if self.kind == Kind::Root {
                Ok(ECF_HASSUBCOMMANDS.0 as u32)
            } else {
                Ok(0) // ECF_DEFAULT
            }
        }
        fn EnumSubCommands(&self) -> Result<IEnumExplorerCommand> {
            if self.kind != Kind::Root {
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
                    // on menu teardown (reproduced live 2026-12-26:
                    // expand cascade, Esc, Esc -> 0xc0000005).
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

    #[implement(IShellExtInit, IContextMenu)]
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
            if uflags & (CMF_DEFAULTONLY | CMF_VERBSONLY) != 0 {
                return Ok(0);
            }
            let drag = self.drag.get();
            if !drag && !shell_setting_default("LegacyContextMenus", false) {
                return Ok(0);
            }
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
            unsafe {
                let popup = CreatePopupMenu()?;
                let mut pos = 0u32;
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
                        .encode_utf16()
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
                        let _ = DestroyMenu(popup);
                        return Err(Error::from_hresult(HRESULT(0x8000_4005u32 as i32)));
                    }
                    pos += 1;
                }
                let root: Vec<u16> = "RustRAR".encode_utf16().chain([0]).collect();
                // On success the shell owns the popup through the
                // root item; on failure we still own it.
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
            let count = kinds.len() as u32;
            *self.shown.borrow_mut() = kinds;
            Ok(count)
        }

        fn invoke_command(&self, pici: *const CMINVOKECOMMANDINFO) -> Result<()> {
            if pici.is_null() {
                return Err(Error::from_hresult(E_POINTER));
            }
            let info = unsafe { &*pici };
            let verb_ptr = info.lpVerb.0 as usize;
            let kind = if verb_ptr >> 16 != 0 {
                // String verb: Unicode only when the EX struct
                // and CMIC_MASK_UNICODE say so.
                const CMIC_MASK_UNICODE: u32 = 0x0000_4000;
                let verb = if info.fMask & CMIC_MASK_UNICODE != 0
                    && info.cbSize as usize >= std::mem::size_of::<CMINVOKECOMMANDINFOEX>()
                {
                    unsafe {
                        (*(pici as *const CMINVOKECOMMANDINFOEX))
                            .lpVerbW
                            .to_string()
                    }
                    .unwrap_or_default()
                } else {
                    unsafe { info.lpVerb.to_string() }.unwrap_or_default()
                };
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
            if pszname.0.is_null() || cchmax == 0 {
                return Err(Error::from_hresult(E_POINTER));
            }
            let text = if utype == GCS_HELPTEXTA || utype == GCS_HELPTEXTW {
                kind.help()
            } else {
                kind.verb()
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
            shell_setting("DragAdd")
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
                let accept = self.accept.get() && shell_setting("DragAdd");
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
                let files: Vec<String> = match (archive.as_ref(), pdataobj) {
                    (Some(archive), Some(data)) if shell_setting("DragAdd") => hdrop_paths(data)
                        .into_iter()
                        .filter(|p| p != archive)
                        .map(|p| p.display().to_string())
                        .collect(),
                    _ => Vec::new(),
                };
                if let (Some(archive), false) = (archive, files.is_empty()) {
                    let mut args = vec!["add-to".to_string(), archive.display().to_string()];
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

    impl IPersist_Impl for DropTarget_Impl {
        fn GetClassID(&self) -> Result<GUID> {
            Ok(CLSID_DROP)
        }
    }

    impl IPersistFile_Impl for DropTarget_Impl {
        fn IsDirty(&self) -> HRESULT {
            S_FALSE
        }
        fn Load(&self, pszfilename: &PCWSTR, _dwmode: STGM) -> Result<()> {
            guard(|| {
                let path = unsafe { pszfilename.to_string() }
                    .map_err(|_| Error::from_hresult(E_INVALIDARG))?;
                *self.archive.borrow_mut() = Some(PathBuf::from(path));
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
                Some(path) => alloc_pwstr(&path.display().to_string()),
                None => Err(Error::from_hresult(HRESULT(0x8000_4005u32 as i32))),
            }
        }
    }

    #[derive(Clone, Copy)]
    enum ClassKind {
        Explorer,
        Legacy,
        Drop,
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
            unsafe {
                match self.class {
                    ClassKind::Explorer => {
                        let cmd: IExplorerCommand = Command::new(Kind::Root).into();
                        cmd.query(riid, ppvobject).ok()
                    }
                    ClassKind::Legacy => {
                        let menu: IContextMenu = LegacyMenu::new().into();
                        menu.query(riid, ppvobject).ok()
                    }
                    ClassKind::Drop => {
                        let target: IDropTarget = DropTarget::new().into();
                        target.query(riid, ppvobject).ok()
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
        set_reg_string_root(HKEY_CLASSES_ROOT, key, name, value)
    }

    fn set_reg_string_root(root: HKEY, key: &str, name: Option<&str>, value: &str) -> Result<()> {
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
            let wide: Vec<u16> = value.encode_utf16().chain([0]).collect();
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
    const CLASSES: [(&str, &str); 3] = [
        (CLSID_STR, "RustRAR Explorer Command"),
        (LEGACY_CLSID_STR, "RustRAR Legacy Context Menu"),
        (DROP_CLSID_STR, "RustRAR Drop Handler"),
    ];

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

    fn dll_path_string() -> String {
        let module = MODULE.load(Ordering::SeqCst);
        let mut buf = [0u16; 1024];
        let len = unsafe { GetModuleFileNameW(HMODULE(module as *mut _), &mut buf) };
        String::from_utf16_lossy(&buf[..len as usize])
    }

    /// Verb keys that get the cascading menu: every archive extension
    /// the installer registers (same set as its flat verbs,
    /// OpenWithProgids and Capabilities), any file, and folders
    /// (Add to ZIP). Keep in sync with installer.nsi.
    const EXTS: [&str; 22] = [
        "zip", "7z", "rar", "tar", "tgz", "gz", "bz2", "xz", "zst", "iso", "cab", "arj", "lzh",
        "jar", "zipx", "z", "uue", "lz", "001", "tbz2", "txz", "tzst",
    ];
    fn verb_keys() -> Vec<String> {
        let mut v: Vec<String> = EXTS
            .iter()
            .map(|e| format!(r"SystemFileAssociations\.{e}\shell\RustRAR"))
            .collect();
        v.extend([
            r"*\shell\RustRAR".into(),
            r"Directory\shell\RustRAR".into(),
            r"Directory\Background\shell\RustRAR".into(),
            r"Drive\shell\RustRAR".into(),
        ]);
        v
    }
    /// Legacy shellex ContextMenuHandlers keys: default value is
    /// the legacy CLSID. The handler itself gates on the
    /// LegacyContextMenus DWORD (default off), so registering
    /// unconditionally is safe.
    fn legacy_keys() -> Vec<String> {
        let mut v: Vec<String> = EXTS
            .iter()
            .map(|e| format!(r"SystemFileAssociations\.{e}\shellex\ContextMenuHandlers\RustRAR"))
            .collect();
        v.extend([
            r"*\shellex\ContextMenuHandlers\RustRAR".into(),
            r"Directory\shellex\ContextMenuHandlers\RustRAR".into(),
        ]);
        v
    }
    /// Right-drag handlers: same legacy class, DragAdd /
    /// DragExtract group gates apply in drag mode.
    fn drag_keys() -> Vec<String> {
        vec![
            r"Folder\shellex\DragDropHandlers\RustRAR".into(),
            r"Drive\shellex\DragDropHandlers\RustRAR".into(),
        ]
    }
    /// Drop-onto-archive handlers: default value is the drop
    /// CLSID, on the archive ProgIds and per-extension
    /// SystemFileAssociations (covers archives whose default
    /// ProgId is another app).
    fn drop_keys() -> Vec<String> {
        let mut v = vec![r"RustRAR.Archive\shellex\DropHandler".to_string()];
        for e in EXTS {
            v.push(format!(r"RustRAR.{e}\shellex\DropHandler"));
            v.push(format!(r"SystemFileAssociations\.{e}\shellex\DropHandler"));
        }
        v
    }

    pub fn register() -> Result<()> {
        for (clsid, name) in CLASSES {
            let clsid_key = format!(r"CLSID\{clsid}");
            set_reg_string(&clsid_key, None, name)?;
            set_reg_string(
                &format!(r"{clsid_key}\InprocServer32"),
                None,
                &dll_path_string(),
            )?;
            set_reg_string(
                &format!(r"{clsid_key}\InprocServer32"),
                Some("ThreadingModel"),
                "Apartment",
            )?;
            // Approved list is HKLM; best effort (needs admin,
            // and only matters with shell-extension restrictions).
            let _ = set_reg_string_root(HKEY_LOCAL_MACHINE, APPROVED_KEY, Some(clsid), name);
        }
        for key in verb_keys() {
            set_reg_string(&key, Some("MUIVerb"), "RustRAR")?;
            set_reg_string(&key, Some("ExplorerCommandHandler"), CLSID_STR)?;
            set_reg_string(&key, Some("Icon"), &format!("{},0", exe_path().display()))?;
        }
        for key in legacy_keys().iter().chain(drag_keys().iter()) {
            set_reg_string(key, None, LEGACY_CLSID_STR)?;
        }
        for key in drop_keys() {
            set_reg_string(&key, None, DROP_CLSID_STR)?;
        }
        Ok(())
    }

    pub fn unregister() {
        for key in verb_keys()
            .iter()
            .chain(legacy_keys().iter())
            .chain(drag_keys().iter())
            .chain(drop_keys().iter())
        {
            delete_reg_tree(key);
        }
        for (clsid, _) in CLASSES {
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
}

#[cfg(windows)]
pub use imp::{CLSID_STR, DROP_CLSID_STR, LEGACY_CLSID_STR};
