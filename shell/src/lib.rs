//! RustRARExt: Explorer cascading context menu for RustRAR.
//!
//! Implements IExplorerCommand with subcommands (Open with RustRAR,
//! Extract Here, Extract to folder, Test archive, Add to ZIP). This is
//! the Windows 11-compatible command model; registration (done by the
//! NSIS installer, or DllRegisterServer) puts an ExplorerCommandHandler
//! verb on archive extensions, all files and folders. There is no
//! shellex ContextMenuHandlers registration: this DLL implements
//! IExplorerCommand only, not IContextMenu, so a ContextMenuHandlers
//! key pointing at it could never load. Unregistration still deletes
//! the legacy ContextMenuHandlers keys older installers wrote.
//!
//! On non-Windows targets this crate is an empty stub so the workspace
//! builds everywhere; the real implementation is cfg(windows).
#![allow(non_snake_case)] // DLL file name is RustRARExt.dll by design

#[cfg(not(windows))]
pub const STUB: &str = "RustRARExt is Windows-only";

#[cfg(windows)]
mod imp {
    use std::cell::Cell;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use windows::core::*;
    use windows::Win32::Foundation::*;
    use windows::Win32::System::Com::*;
    use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows::Win32::System::Registry::*;
    use windows::Win32::UI::Shell::*;

    /// CLSID of the root RustRAR explorer command.
    pub const CLSID_RUSTRAR: GUID = GUID::from_u128(0xb7e1c4a2_5d3f_4a9b_8e6c_1f2d3a4b5c6d);
    pub const CLSID_STR: &str = "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}";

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
            matches!(self, Kind::Open | Kind::ExtractFiles | Kind::ExtractHere
                | Kind::ExtractTo | Kind::ExtractEach | Kind::Test | Kind::Convert)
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
        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        for suf in [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz", ".tzst"] {
            // Byte compare, never str slicing: len-suf.len() can land
            // inside a multibyte char and slicing there panics, which
            // aborts Explorer across the COM boundary.
            if name.len() > suf.len()
                && name.as_bytes()[name.len() - suf.len()..]
                    .eq_ignore_ascii_case(suf.as_bytes())
            {
                return name[..name.len() - suf.len()].to_string();
            }
        }
        if name.to_ascii_lowercase().ends_with(".rar") {
            if let Some(i) = name.to_ascii_lowercase().find(".part") {
                return name[..i].to_string();
            }
        }
        path.file_stem().unwrap_or_default().to_string_lossy().into_owned()
    }

    fn shell_setting(name: &str) -> bool {
        shell_setting_default(name, true)
    }

    fn shell_setting_default(name: &str, default: bool) -> bool {
        // HKCU\Software\RustRAR\Shell DWORDs written by Settings.
        unsafe {
            let mut key = HKEY::default();
            let sub: Vec<u16> = "Software\\RustRAR\\Shell\0".encode_utf16().collect();
            if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(sub.as_ptr()), 0, KEY_READ, &mut key).is_err() {
                return default;
            }
            let val: Vec<u16> = name.encode_utf16().chain([0]).collect();
            let mut data = 1u32;
            let mut len = 4u32;
            let mut ty = REG_VALUE_TYPE::default();
            let ok = RegQueryValueExW(key, PCWSTR(val.as_ptr()), None, Some(&mut ty), Some(&mut data as *mut u32 as *mut u8), Some(&mut len)).is_ok();
            let _ = RegCloseKey(key);
            if ok { data != 0 } else { default }
        }
    }

    fn shell_setting_string(name: &str) -> String {
        unsafe {
            let mut key = HKEY::default();
            let sub: Vec<u16> = "Software\\RustRAR\\Shell\0".encode_utf16().collect();
            if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(sub.as_ptr()), 0, KEY_READ, &mut key).is_err() {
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
        let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        // Keep in sync with the installer's extension set (flat verbs,
        // cascade verb, OpenWithProgids, Capabilities).
        [".zip", ".7z", ".rar", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".zst",
         ".iso", ".cab", ".arj", ".lzh", ".jar", ".zipx", ".z", ".uue", ".lz",
         ".001", ".tbz2", ".txz", ".tzst"]
            .iter()
            .any(|ext| name.ends_with(ext))
    }

    fn is_archive(path: &std::path::Path) -> bool {
        is_archive_ext(path)
            || (path.file_name().unwrap_or_default().to_string_lossy()
                .to_lowercase().ends_with(".exe") && is_sfx(path))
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
        let Ok(mut f) = std::fs::File::open(path) else { return false };
        let Ok(len) = f.seek(SeekFrom::End(0)) else { return false };
        let scan = len.min(1 << 20);
        if f.seek(SeekFrom::End(-(scan as i64))).is_err() { return false; }
        let mut buf = vec![0u8; scan as usize];
        if f.read_exact(&mut buf).is_err() { return false; }
        buf.windows(4).any(|w| w == b"PK\x05\x06" || w == b"Rar!")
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
            let paths = selection_paths(array);
            let title = match (self.kind, paths.first()) {
                (Kind::ExtractTo, Some(p)) => format!("Extract to {}\\", archive_stem(p)),
                (Kind::AddToRar, Some(p)) => format!("Add to {}.rar", archive_stem(p)),
                (Kind::AddToZip, Some(p)) => format!("Add to {}.zip", archive_stem(p)),
                (Kind::CompressRarEmail, Some(p)) => format!("Compress to {}.rar and email", archive_stem(p)),
                _ => self.kind.title().to_string(),
            };
            alloc_pwstr(&title)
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
            // Add to ZIP is opt-in: the original shows one
            // "Add to <name>" item (profile format), not both
            // RAR and ZIP variants (Ilya, 2026-12-27: menu had
            // too many items vs the original).
            // Original defaults (REA 7.30): Test and Convert
            // default OFF; Add to ZIP is our opt-in extra.
            let item_on = if matches!(self.kind, Kind::AddToZip | Kind::Test | Kind::Convert) {
                shell_setting_default(self.kind.setting_name(), false)
            } else {
                shell_setting(self.kind.setting_name())
            };
            if self.kind != Kind::Root && !item_on {
                return Ok(ECS_HIDDEN.0 as u32);
            }
            if self.kind != Kind::Root {
                // Context-sensitive like the original: archive
                // selections get open/extract/test/convert,
                // common files/folders get add/email, mixed
                // selections get both. Extract-each only for a
                // group of archives. Fast call (fOkToBeSlow
                // false): extension check only, never the 1 MiB
                // SFX content scan per item.
                let paths = selection_paths(array);
                let archive_count = paths
                    .iter()
                    .filter(|p| {
                        if slow.as_bool() { is_archive(p) } else { is_archive_ext(p) }
                    })
                    .count();
                if self.kind.archive_only()
                    && (archive_count == 0
                        || (self.kind == Kind::ExtractEach && archive_count < 2))
                {
                    return Ok(ECS_HIDDEN.0 as u32);
                }
                // Original rule (5.60 changelog/help): a single
                // right-clicked archive shows only extraction
                // commands; archiving items return for groups
                // and mixed selections.
                if !self.kind.archive_only()
                    && paths.len() == 1
                    && archive_count == 1
                    && !always_archiving_for(&paths[0])
                {
                    return Ok(ECS_HIDDEN.0 as u32);
                }
            }
            Ok(ECS_ENABLED.0 as u32)
        }
        fn Invoke(&self, array: Option<&IShellItemArray>, _pbc: Option<&IBindCtx>) -> Result<()> {
            let paths = selection_paths(array);
            if paths.is_empty() || self.kind == Kind::Root {
                return Ok(());
            }
            let exe = exe_path();
            let spawn = |args: &[String]| {
                // Fully detached: no inherited Explorer handles/console,
                // own process group. Inheriting Explorer's handles and
                // job/console state can take Explorer down with us.
                use std::os::windows::process::CommandExt;
                const DETACHED_PROCESS: u32 = 0x0000_0008;
                const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
                const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
                let _ = std::process::Command::new(&exe)
                    .args(args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .creation_flags(
                        DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
                    )
                    .spawn();
            };
            // One process per action (batch), archives filtered for
            // archive-only items in mixed selections.
            let archives: Vec<String> = paths.iter().filter(|p| is_archive(p))
                .map(|p| p.display().to_string()).collect();
            let all: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
            let batch = |cmd: &str, items: &[String]| {
                if items.is_empty() { return; }
                let mut args = vec![cmd.to_string()];
                args.extend(items.iter().cloned());
                spawn(&args);
            };
            match self.kind {
                Kind::Open => { if let Some(p) = archives.first() { spawn(&[p.clone()]); } }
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
            Self { index: Cell::new(index) }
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

    #[implement(IClassFactory)]
    struct Factory;

    impl Factory {
        fn new() -> Self {
            OBJECTS.fetch_add(1, Ordering::SeqCst);
            Self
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
            let cmd: IExplorerCommand = Command::new(Kind::Root).into();
            unsafe { cmd.query(riid, ppvobject).ok() }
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
        unsafe {
            let mut hkey = HKEY::default();
            let subkey = HSTRING::from(key);
            let status = RegCreateKeyExW(
                HKEY_CLASSES_ROOT,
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
            let bytes: &[u8] = std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2);
            let value_name = name.map(HSTRING::from);
            let name_ptr = value_name
                .as_ref()
                .map(|n| PCWSTR(n.as_ptr()))
                .unwrap_or(PCWSTR::null());
            let status = RegSetValueExW(
                hkey,
                name_ptr,
                0,
                REG_SZ,
                Some(bytes),
            );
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
    const EXTS: [&str; 22] = ["zip","7z","rar","tar","tgz","gz","bz2","xz","zst",
        "iso","cab","arj","lzh","jar","zipx","z","uue","lz","001","tbz2","txz","tzst"];
    fn verb_keys() -> Vec<String> {
        let mut v: Vec<String> = EXTS.iter()
            .map(|e| format!(r"SystemFileAssociations\.{e}\shell\RustRAR")).collect();
        v.extend([r"*\shell\RustRAR".into(), r"Directory\shell\RustRAR".into(),
            r"Directory\Background\shell\RustRAR".into(), r"Drive\shell\RustRAR".into()]);
        v
    }
    /// Legacy shellex ContextMenuHandlers keys written by installers
    /// up to 1.1.1 (including the Directory one DllUnregisterServer
    /// used to miss, leaving it dangling at a deleted DLL). This DLL
    /// has no IContextMenu, so these are only ever deleted, never
    /// written.
    fn legacy_keys() -> Vec<String> {
        let mut v: Vec<String> = EXTS.iter()
            .map(|e| format!(r"SystemFileAssociations\.{e}\shellex\ContextMenuHandlers\RustRAR")).collect();
        v.extend([r"*\shellex\ContextMenuHandlers\RustRAR".into(),
            r"Directory\shellex\ContextMenuHandlers\RustRAR".into()]);
        v
    }

    pub fn register() -> Result<()> {
        let clsid_key = format!(r"CLSID\{CLSID_STR}");
        set_reg_string(&clsid_key, None, "RustRAR Explorer Command")?;
        set_reg_string(&format!(r"{clsid_key}\InprocServer32"), None, &dll_path_string())?;
        set_reg_string(&format!(r"{clsid_key}\InprocServer32"), Some("ThreadingModel"), "Apartment")?;
        for key in verb_keys() {
            set_reg_string(&key, Some("MUIVerb"), "RustRAR")?;
            set_reg_string(&key, Some("ExplorerCommandHandler"), CLSID_STR)?;
            set_reg_string(&key, Some("Icon"), &format!("{},0", exe_path().display()))?;
        }
        for key in legacy_keys() {
            delete_reg_tree(&key);
        }
        Ok(())
    }

    pub fn unregister() {
        for key in verb_keys().iter().chain(legacy_keys().iter()) {
            delete_reg_tree(key);
        }
        delete_reg_tree(&format!(r"CLSID\{CLSID_STR}"));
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
            if rclsid.is_null() || *rclsid != CLSID_RUSTRAR {
                return HRESULT(0x80040111u32 as i32); // CLASS_E_CLASSNOTAVAILABLE
            }
            let factory: IClassFactory = Factory::new().into();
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
pub use imp::CLSID_STR;
