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
        ExtractHere,
        ExtractTo,
        Test,
        AddToZip,
    }

    impl Kind {
        fn title(self) -> &'static str {
            match self {
                Kind::Root => "RustRAR",
                Kind::Open => "Open with RustRAR",
                Kind::ExtractHere => "Extract Here",
                Kind::ExtractTo => "Extract to folder",
                Kind::Test => "Test archive",
                Kind::AddToZip => "Add to ZIP archive",
            }
        }
        fn canonical(self) -> GUID {
            let base: u128 = 0xb7e1c4a2_5d3f_4a9b_8e6c_1f2d3a4b5c70;
            GUID::from_u128(base + self as u128)
        }
        fn archive_only(self) -> bool {
            matches!(self, Kind::Open | Kind::ExtractHere | Kind::ExtractTo | Kind::Test)
        }
    }

    const SUBCOMMANDS: [Kind; 5] = [
        Kind::Open,
        Kind::ExtractHere,
        Kind::ExtractTo,
        Kind::Test,
        Kind::AddToZip,
    ];

    fn shell_setting(name: &str) -> bool {
        // HKCU\Software\RustRAR\Shell DWORDs written by Settings.
        unsafe {
            let mut key = HKEY::default();
            let sub: Vec<u16> = "Software\\RustRAR\\Shell\0".encode_utf16().collect();
            if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(sub.as_ptr()), 0, KEY_READ, &mut key).is_err() {
                return true;
            }
            let val: Vec<u16> = name.encode_utf16().chain([0]).collect();
            let mut data = 1u32;
            let mut len = 4u32;
            let mut ty = REG_VALUE_TYPE::default();
            let ok = RegQueryValueExW(key, PCWSTR(val.as_ptr()), None, Some(&mut ty), Some(&mut data as *mut u32 as *mut u8), Some(&mut len)).is_ok();
            let _ = RegCloseKey(key);
            !ok || data != 0
        }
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

    fn is_archive(path: &std::path::Path) -> bool {
        let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        // Keep in sync with the installer's extension set (flat verbs,
        // cascade verb, OpenWithProgids, Capabilities).
        [".zip", ".7z", ".rar", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".zst"]
            .iter()
            .any(|ext| name.ends_with(ext))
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
        fn GetTitle(&self, _array: Option<&IShellItemArray>) -> Result<PWSTR> {
            alloc_pwstr(self.kind.title())
        }
        fn GetIcon(&self, _array: Option<&IShellItemArray>) -> Result<PWSTR> {
            if shell_setting("MenuIcons") {
                alloc_pwstr(&format!("{},0", exe_path().display()))
            } else {
                alloc_pwstr("")
            }
        }
        fn GetToolTip(&self, _array: Option<&IShellItemArray>) -> Result<PWSTR> {
            alloc_pwstr(self.kind.title())
        }
        fn GetCanonicalName(&self) -> Result<GUID> {
            Ok(self.kind.canonical())
        }
        fn GetState(&self, array: Option<&IShellItemArray>, _slow: BOOL) -> Result<u32> {
            if self.kind == Kind::Root && !shell_setting("CascadedMenus") {
                return Ok(ECS_HIDDEN.0 as u32);
            }
            if self.kind.archive_only() {
                let paths = selection_paths(array);
                if paths.is_empty() || !paths.iter().all(|p| is_archive(p)) {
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
            match self.kind {
                Kind::AddToZip => {
                    let mut args = vec!["add-to-zip".to_string()];
                    args.extend(paths.iter().map(|p| p.display().to_string()));
                    spawn(&args);
                }
                Kind::Open => {
                    for p in &paths {
                        spawn(&[p.display().to_string()]);
                    }
                }
                Kind::ExtractHere => {
                    for p in &paths {
                        spawn(&["extract-here".into(), p.display().to_string()]);
                    }
                }
                Kind::ExtractTo => {
                    for p in &paths {
                        spawn(&["extract-to".into(), p.display().to_string()]);
                    }
                }
                Kind::Test => {
                    for p in &paths {
                        spawn(&["t".into(), p.display().to_string()]);
                    }
                }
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
            let mut fetched = 0u32;
            while fetched < celt {
                let i = self.index.get();
                if i >= SUBCOMMANDS.len() {
                    break;
                }
                self.index.set(i + 1);
                let cmd: IExplorerCommand = Command::new(SUBCOMMANDS[i]).into();
                unsafe {
                    *pelt.add(fetched as usize) = Some(cmd);
                }
                fetched += 1;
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
                OBJECTS.fetch_sub(1, Ordering::SeqCst);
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
    const VERB_KEYS: [&str; 11] = [
        r"SystemFileAssociations\.zip\shell\RustRAR",
        r"SystemFileAssociations\.7z\shell\RustRAR",
        r"SystemFileAssociations\.rar\shell\RustRAR",
        r"SystemFileAssociations\.tar\shell\RustRAR",
        r"SystemFileAssociations\.tgz\shell\RustRAR",
        r"SystemFileAssociations\.gz\shell\RustRAR",
        r"SystemFileAssociations\.bz2\shell\RustRAR",
        r"SystemFileAssociations\.xz\shell\RustRAR",
        r"SystemFileAssociations\.zst\shell\RustRAR",
        r"*\shell\RustRAR",
        r"Directory\shell\RustRAR",
    ];
    /// Legacy shellex ContextMenuHandlers keys written by installers
    /// up to 1.1.1 (including the Directory one DllUnregisterServer
    /// used to miss, leaving it dangling at a deleted DLL). This DLL
    /// has no IContextMenu, so these are only ever deleted, never
    /// written.
    const LEGACY_HANDLER_KEYS: [&str; 6] = [
        r"SystemFileAssociations\.zip\shellex\ContextMenuHandlers\RustRAR",
        r"SystemFileAssociations\.7z\shellex\ContextMenuHandlers\RustRAR",
        r"SystemFileAssociations\.rar\shellex\ContextMenuHandlers\RustRAR",
        r"SystemFileAssociations\.tar\shellex\ContextMenuHandlers\RustRAR",
        r"*\shellex\ContextMenuHandlers\RustRAR",
        r"Directory\shellex\ContextMenuHandlers\RustRAR",
    ];

    pub fn register() -> Result<()> {
        let clsid_key = format!(r"CLSID\{CLSID_STR}");
        set_reg_string(&clsid_key, None, "RustRAR Explorer Command")?;
        set_reg_string(&format!(r"{clsid_key}\InprocServer32"), None, &dll_path_string())?;
        set_reg_string(&format!(r"{clsid_key}\InprocServer32"), Some("ThreadingModel"), "Apartment")?;
        for key in VERB_KEYS {
            set_reg_string(key, Some("MUIVerb"), "RustRAR")?;
            set_reg_string(key, Some("ExplorerCommandHandler"), CLSID_STR)?;
            set_reg_string(key, Some("Icon"), &format!("{},0", exe_path().display()))?;
        }
        // Clean up legacy ContextMenuHandlers keys from older
        // installers; never write new ones (no IContextMenu here).
        for key in LEGACY_HANDLER_KEYS {
            delete_reg_tree(key);
        }
        Ok(())
    }

    pub fn unregister() {
        for key in VERB_KEYS.iter().chain(LEGACY_HANDLER_KEYS.iter()) {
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
