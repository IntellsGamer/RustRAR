// ShellInvokeTest: native shell-extension invoke checks.
//
// Replaces the old PowerShell UI Automation context-menu drive
// (focus Explorer, Shift+F10, find/expand menu items), which
// kept capturing the wrong menu on the CI runner. This harness
// talks to the installed handler exactly like Explorer does,
// with no PowerShell COM casts:
//
//   1. Registry shape: no HKCR *\shell\RustRAR* verb keys;
//      ContextMenuHandlers\RustRAR = CLSID on *, Folder and
//      lnkfile; .zip default ProgId is RustRAR.ZIP.
//   2. Classic menu: CoCreateInstance the one CLSID, QI
//      IShellExtInit, Initialize with an IDataObject carrying
//      CF_HDROP for setup.exe + a.txt, QI IContextMenu,
//      QueryContextMenu on a real popup menu, assert the
//      RustRAR submenu and its items, then InvokeCommand the
//      direct "Add to setup.rar" item by offset and assert
//      the archive appears beside the files.
//   3. Windows 11 cascade: CoCreateInstance the same CLSID,
//      QI IExplorerCommand, GetTitle/GetState/GetFlags with a
//      real IShellItemArray, EnumSubCommands, assert the Add
//      items are present and enabled, then Invoke
//      "Add to archive..." and assert the Add dialog window
//      appears (and close it again).
//
// Built in CI with the in-box .NET Framework csc.exe, so the
// code stays C# 5 compatible (no interpolation, no out var).
// Exit code 0 = all checks passed, 1 = first failure (with
// diagnostics on stdout).

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;
using System.Threading;
using Microsoft.Win32;

internal static class ShellInvokeTest
{
    private const string ClsidText = "{B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D}";
    private static readonly Guid Clsid = new Guid("B7E1C4A2-5D3F-4A9B-8E6C-1F2D3A4B5C6D");
    private static readonly Guid IidUnknown = new Guid("00000000-0000-0000-C000-000000000046");
    private static readonly Guid IidShellExtInit = new Guid("000214E8-0000-0000-C000-000000000046");
    private static readonly Guid IidContextMenu = new Guid("000214E4-0000-0000-C000-000000000046");
    private static readonly Guid IidExplorerCommand = new Guid("A08CE4D0-FA25-44AB-B57C-C7B1C323E0B9");

    private const int S_OK = 0;
    private const uint CLSCTX_INPROC_SERVER = 1;
    private const uint COINIT_APARTMENTTHREADED = 2;
    private const short CF_HDROP = 15;
    private const uint MF_BYPOSITION = 0x00000400;
    private const uint GCS_VERBW = 0x00000004;
    private const uint ECS_ENABLED = 0;
    private const uint ECS_HIDDEN = 2;
    private const uint ECF_HASSUBCOMMANDS = 1;
    private const uint WM_CLOSE = 0x0010;
    private const int SW_SHOWNORMAL = 1;

    // ---- COM interfaces (raw, PreserveSig: HRESULTs checked) ----

    [ComImport, Guid("000214E8-0000-0000-C000-000000000046"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellExtInit
    {
        [PreserveSig]
        int Initialize(IntPtr pidlFolder, IDataObject pdtobj, IntPtr hkeyProgId);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CMINVOKECOMMANDINFO
    {
        public uint cbSize;
        public uint fMask;
        public IntPtr hwnd;
        public IntPtr lpVerb;
        public IntPtr lpParameters;
        public IntPtr lpDirectory;
        public int nShow;
        public uint dwHotKey;
        public IntPtr hIcon;
    }

    [ComImport, Guid("000214E4-0000-0000-C000-000000000046"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IContextMenu
    {
        [PreserveSig]
        int QueryContextMenu(IntPtr hmenu, uint indexMenu, uint idCmdFirst,
            uint idCmdLast, uint uFlags);
        [PreserveSig]
        int InvokeCommand(ref CMINVOKECOMMANDINFO pici);
        [PreserveSig]
        int GetCommandString(UIntPtr idCmd, uint uType, IntPtr pReserved,
            IntPtr pszName, uint cchMax);
    }

    [ComImport, Guid("A08CE4D0-FA25-44AB-B57C-C7B1C323E0B9"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IExplorerCommand
    {
        [PreserveSig] int GetTitle(IntPtr psiItemArray, out IntPtr ppszName);
        [PreserveSig] int GetIcon(IntPtr psiItemArray, out IntPtr ppszIcon);
        [PreserveSig] int GetToolTip(IntPtr psiItemArray, out IntPtr ppszInfotip);
        [PreserveSig] int GetCanonicalName(out Guid pguidCommandName);
        [PreserveSig] int GetState(IntPtr psiItemArray, int fOkToBeSlow, out uint pCmdState);
        [PreserveSig] int Invoke(IntPtr psiItemArray, IntPtr pbc);
        [PreserveSig] int GetFlags(out uint pFlags);
        [PreserveSig] int EnumSubCommands(out IntPtr ppEnum);
    }

    [ComImport, Guid("A88826F8-186F-4987-AADE-EA0CEF8FBFE8"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IEnumExplorerCommand
    {
        // out IntPtr, not IntPtr[]: .NET marshals arrays to COM
        // as SAFEARRAY by default, and the DLL writing the
        // command pointer into the SAFEARRAY header AVs.
        [PreserveSig] int Next(uint celt, out IntPtr pelt, out uint pceltFetched);
        [PreserveSig] int Skip(uint celt);
        [PreserveSig] int Reset();
        [PreserveSig] int Clone(out IntPtr ppEnum);
    }

    // IDataObject serving one format: CF_HDROP over the two
    // test files, the same payload Explorer hands the handler
    // for a multi-selection.
    private sealed class HdropDataObject : IDataObject
    {
        private readonly string[] _files;

        public HdropDataObject(string[] files) { _files = files; }

        private static bool IsHdrop(ref FORMATETC format)
        {
            return format.cfFormat == CF_HDROP
                && (format.tymed & TYMED.TYMED_HGLOBAL) != 0;
        }

        public void GetData(ref FORMATETC format, out STGMEDIUM medium)
        {
            medium = new STGMEDIUM();
            if (!IsHdrop(ref format))
                throw new COMException("unsupported format", unchecked((int)0x80040064)); // DV_E_FORMATETC

            // DROPFILES header (pFiles offset, POINT, fNC, fWide)
            // followed by double-null-terminated UTF-16 paths.
            var payload = new MemoryStream();
            var header = new byte[20];
            BitConverter.GetBytes(20).CopyTo(header, 0); // pFiles
            BitConverter.GetBytes(1).CopyTo(header, 16); // fWide
            payload.Write(header, 0, header.Length);
            foreach (string file in _files)
            {
                byte[] bytes = Encoding.Unicode.GetBytes(file + "\0");
                payload.Write(bytes, 0, bytes.Length);
            }
            payload.WriteByte(0);
            payload.WriteByte(0);
            byte[] data = payload.ToArray();

            IntPtr hGlobal = GlobalAlloc(0x0002 | 0x0040, (UIntPtr)data.Length); // MOVEABLE|ZEROINIT
            if (hGlobal == IntPtr.Zero)
                throw new COMException("GlobalAlloc failed", unchecked((int)0x8007000E)); // E_OUTOFMEMORY
            IntPtr locked = GlobalLock(hGlobal);
            Marshal.Copy(data, 0, locked, data.Length);
            GlobalUnlock(hGlobal);

            medium.tymed = TYMED.TYMED_HGLOBAL;
            medium.unionmember = hGlobal;
            medium.pUnkForRelease = null;
        }

        public void GetDataHere(ref FORMATETC format, ref STGMEDIUM medium)
        {
            throw new COMException("not implemented", unchecked((int)0x80004001));
        }

        public int QueryGetData(ref FORMATETC format)
        {
            return IsHdrop(ref format) ? S_OK : unchecked((int)0x80040064);
        }

        public int GetCanonicalFormatEtc(ref FORMATETC formatIn, out FORMATETC formatOut)
        {
            formatOut = new FORMATETC();
            return unchecked((int)0x80040064); // DV_E_FORMATETC: use formatIn as-is
        }

        public void SetData(ref FORMATETC formatIn, ref STGMEDIUM medium, bool release)
        {
            throw new COMException("not implemented", unchecked((int)0x80004001));
        }

        public IEnumFORMATETC EnumFormatEtc(DATADIR direction)
        {
            throw new COMException("not implemented", unchecked((int)0x80004001));
        }

        public int DAdvise(ref FORMATETC pFormatetc, ADVF advf,
            IAdviseSink pAdvSink, out int pdwConnection)
        {
            pdwConnection = 0;
            return unchecked((int)0x80004001);
        }

        public void DUnadvise(int dwConnection)
        {
            throw new COMException("not implemented", unchecked((int)0x80004001));
        }

        public int EnumDAdvise(out IEnumSTATDATA enumAdvise)
        {
            enumAdvise = null;
            return unchecked((int)0x80004001);
        }
    }

    // ---- P/Invoke ----

    [DllImport("ole32.dll")]
    private static extern int CoInitializeEx(IntPtr reserved, uint coInit);
    [DllImport("ole32.dll")]
    private static extern void CoUninitialize();
    [DllImport("ole32.dll")]
    private static extern int CoCreateInstance(ref Guid clsid, IntPtr outer,
        uint clsContext, ref Guid iid, out IntPtr ppv);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalAlloc(uint flags, UIntPtr bytes);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalLock(IntPtr hMem);
    [DllImport("kernel32.dll")]
    private static extern bool GlobalUnlock(IntPtr hMem);

    [DllImport("user32.dll")]
    private static extern IntPtr CreatePopupMenu();
    [DllImport("user32.dll")]
    private static extern bool DestroyMenu(IntPtr hMenu);
    [DllImport("user32.dll")]
    private static extern int GetMenuItemCount(IntPtr hMenu);
    [DllImport("user32.dll")]
    private static extern uint GetMenuItemID(IntPtr hMenu, int pos);
    [DllImport("user32.dll")]
    private static extern IntPtr GetSubMenu(IntPtr hMenu, int pos);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetMenuStringW(IntPtr hMenu, uint idItem,
        StringBuilder lpString, int cchMax, uint flags);
    [DllImport("user32.dll")]
    private static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassNameW(IntPtr hWnd, StringBuilder buf, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextW(IntPtr hWnd, StringBuilder buf, int max);
    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr param);
    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr param);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr ILCreateFromPathW(string path);
    [DllImport("shell32.dll")]
    private static extern int SHCreateShellItemArrayFromIDLists(uint cidl,
        IntPtr[] rgpidl, out IntPtr ppsiItemArray);
    [DllImport("shell32.dll")]
    private static extern void ILFree(IntPtr pidl);

    // ---- helpers ----

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception("ASSERT: " + message);
        Console.WriteLine("ok: " + message);
    }

    private static string Hr(int hr) { return "0x" + hr.ToString("X8"); }

    private static IntPtr CoCreate()
    {
        Guid clsid = Clsid;
        Guid iid = IidUnknown;
        IntPtr unk;
        int hr = CoCreateInstance(ref clsid, IntPtr.Zero,
            CLSCTX_INPROC_SERVER, ref iid, out unk);
        Assert(hr == S_OK && unk != IntPtr.Zero,
            "CoCreateInstance " + ClsidText + " hr=" + Hr(hr));
        return unk;
    }

    private static object QueryInterface(IntPtr unk, Guid iid, string what)
    {
        IntPtr ptr;
        int hr = Marshal.QueryInterface(unk, ref iid, out ptr);
        Assert(hr == S_OK && ptr != IntPtr.Zero, "QI " + what + " hr=" + Hr(hr));
        object obj = Marshal.GetObjectForIUnknown(ptr);
        Marshal.Release(ptr);
        return obj;
    }

    private static string MenuText(IntPtr hMenu, int pos)
    {
        var buf = new StringBuilder(512);
        GetMenuStringW(hMenu, (uint)pos, buf, buf.Capacity, MF_BYPOSITION);
        return buf.ToString();
    }

    private static string WindowClass(IntPtr hWnd)
    {
        var buf = new StringBuilder(256);
        GetClassNameW(hWnd, buf, buf.Capacity);
        return buf.ToString();
    }

    private static string WindowTitle(IntPtr hWnd)
    {
        var buf = new StringBuilder(512);
        GetWindowTextW(hWnd, buf, buf.Capacity);
        return buf.ToString();
    }

    private static IntPtr FindAddDialog()
    {
        IntPtr found = IntPtr.Zero;
        EnumWindows(delegate(IntPtr hWnd, IntPtr param)
        {
            if (IsWindowVisible(hWnd)
                && WindowClass(hWnd) == "RustRARDialogWindow"
                && WindowTitle(hWnd) == "Archive name and parameters")
            {
                found = hWnd;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    private static string DumpRustrarWindows()
    {
        var sb = new StringBuilder();
        EnumWindows(delegate(IntPtr hWnd, IntPtr param)
        {
            string cls = WindowClass(hWnd);
            if (cls.StartsWith("RustRAR", StringComparison.Ordinal))
                sb.AppendLine("  " + hWnd + " class=" + cls
                    + " title=" + WindowTitle(hWnd)
                    + " visible=" + IsWindowVisible(hWnd));
            return true;
        }, IntPtr.Zero);
        return sb.Length == 0 ? "  (none)" : sb.ToString();
    }

    // ---- checks ----

    private static void CheckRegistry()
    {
        Console.WriteLine("== registry ==");
        using (RegistryKey shell = Registry.ClassesRoot.OpenSubKey(@"*\shell"))
        {
            var offenders = new List<string>();
            if (shell != null)
            {
                foreach (string name in shell.GetSubKeyNames())
                {
                    if (name.StartsWith("RustRAR", StringComparison.OrdinalIgnoreCase))
                        offenders.Add(name);
                }
            }
            Assert(offenders.Count == 0,
                @"no HKCR *\shell\RustRAR* verb keys (found: "
                + string.Join(", ", offenders.ToArray()) + ")");
        }

        foreach (string root in new[] { "*", "Folder", "lnkfile" })
        {
            string path = root + @"\shellex\ContextMenuHandlers\RustRAR";
            using (RegistryKey key = Registry.ClassesRoot.OpenSubKey(path))
            {
                Assert(key != null, "handler key exists: HKCR\\" + path);
                string value = key.GetValue("") as string;
                Assert(string.Equals(value, ClsidText, StringComparison.OrdinalIgnoreCase),
                    "HKCR\\" + path + " = " + ClsidText + " (actual: " + (value ?? "<null>") + ")");
            }
        }

        using (RegistryKey zip = Registry.ClassesRoot.OpenSubKey(".zip"))
        {
            Assert(zip != null, "HKCR\\.zip key exists");
            string progId = zip.GetValue("") as string;
            Assert(string.Equals(progId, "RustRAR.ZIP", StringComparison.OrdinalIgnoreCase),
                ".zip default ProgId is RustRAR.ZIP (actual: " + (progId ?? "<null>") + ")");
        }
    }

    private static void CheckContextMenu(string dir, string[] files)
    {
        Console.WriteLine("== IContextMenu (classic menu) ==");
        IntPtr unk = CoCreate();
        try
        {
            var init = (IShellExtInit)QueryInterface(unk, IidShellExtInit, "IShellExtInit");
            int hr = init.Initialize(IntPtr.Zero, new HdropDataObject(files), IntPtr.Zero);
            Assert(hr == S_OK, "IShellExtInit.Initialize(CF_HDROP setup.exe+a.txt) hr=" + Hr(hr));

            var menu = (IContextMenu)QueryInterface(unk, IidContextMenu, "IContextMenu");
            IntPtr hMenu = CreatePopupMenu();
            Assert(hMenu != IntPtr.Zero, "CreatePopupMenu");
            try
            {
                const uint idCmdFirst = 0x100;
                const uint idCmdLast = 0x1FF;
                hr = menu.QueryContextMenu(hMenu, 0, idCmdFirst, idCmdLast, 0);
                int count = hr & 0xFFFF;
                Assert(hr >= 0 && count > 0,
                    "QueryContextMenu hr=" + Hr(hr) + " items=" + count);

                IntPtr subMenu = IntPtr.Zero;
                int topCount = GetMenuItemCount(hMenu);
                for (int i = 0; i < topCount; i++)
                {
                    string text = MenuText(hMenu, i);
                    Console.WriteLine("  top[" + i + "] '" + text + "' id="
                        + GetMenuItemID(hMenu, i) + " submenu=" + GetSubMenu(hMenu, i));
                    if (text == "RustRAR") subMenu = GetSubMenu(hMenu, i);
                }
                Assert(subMenu != IntPtr.Zero, "RustRAR submenu inserted");

                var items = new Dictionary<string, uint>();
                int subCount = GetMenuItemCount(subMenu);
                for (int i = 0; i < subCount; i++)
                {
                    string text = MenuText(subMenu, i);
                    uint id = GetMenuItemID(subMenu, i);
                    Console.WriteLine("  sub[" + i + "] '" + text + "' id=" + id);
                    if (text.Length > 0 && id != 0xFFFFFFFF) items[text] = id;
                }
                Assert(items.ContainsKey("Add to archive..."),
                    "submenu has 'Add to archive...'");
                Assert(items.ContainsKey("Add to setup.rar"),
                    "submenu has direct 'Add to setup.rar'");

                uint offset = items["Add to setup.rar"] - idCmdFirst;
                IntPtr verbBuf = Marshal.AllocCoTaskMem(512);
                try
                {
                    hr = menu.GetCommandString((UIntPtr)offset, GCS_VERBW,
                        IntPtr.Zero, verbBuf, 256);
                    string verb = hr == S_OK ? Marshal.PtrToStringUni(verbBuf) : null;
                    Assert(verb == "RustRAR.AddArchive",
                        "GetCommandString(GCS_VERBW) = RustRAR.AddArchive (actual: "
                        + (verb ?? Hr(hr)) + ")");
                }
                finally { Marshal.FreeCoTaskMem(verbBuf); }

                string archive = Path.Combine(dir, "setup.rar");
                Assert(!File.Exists(archive), "setup.rar absent before invoke");
                var info = new CMINVOKECOMMANDINFO();
                info.cbSize = (uint)Marshal.SizeOf(typeof(CMINVOKECOMMANDINFO));
                info.lpVerb = new IntPtr((int)offset); // MAKEINTRESOURCE(offset)
                info.nShow = SW_SHOWNORMAL;
                hr = menu.InvokeCommand(ref info);
                Assert(hr == S_OK, "InvokeCommand(Add to setup.rar) hr=" + Hr(hr));

                // The handler spawns rustrar.exe detached; the
                // archive must land beside the selected files.
                for (int i = 0; i < 60 && !File.Exists(archive); i++)
                    Thread.Sleep(500);
                Assert(File.Exists(archive),
                    "archive created by InvokeCommand: " + archive);
                Thread.Sleep(500);
                long length = new FileInfo(archive).Length;
                Assert(length > 0, "setup.rar non-empty (" + length + " bytes)");
            }
            finally { DestroyMenu(hMenu); }
        }
        finally { Marshal.Release(unk); }
    }

    private static string ExplorerTitle(IExplorerCommand cmd, IntPtr array, string what)
    {
        IntPtr ptr;
        int hr = cmd.GetTitle(array, out ptr);
        Assert(hr == S_OK && ptr != IntPtr.Zero, what + " GetTitle hr=" + Hr(hr));
        string title = Marshal.PtrToStringUni(ptr);
        Marshal.FreeCoTaskMem(ptr);
        return title;
    }

    private static void CheckExplorerCommand(string[] files)
    {
        Console.WriteLine("== IExplorerCommand (cascade) ==");
        var pidls = new IntPtr[files.Length];
        IntPtr array = IntPtr.Zero;
        IntPtr unk = IntPtr.Zero;
        IExplorerCommand addDialog = null;
        try
        {
            for (int i = 0; i < files.Length; i++)
            {
                pidls[i] = ILCreateFromPathW(files[i]);
                Assert(pidls[i] != IntPtr.Zero, "ILCreateFromPathW " + files[i]);
            }
            int hr = SHCreateShellItemArrayFromIDLists(
                (uint)pidls.Length, pidls, out array);
            Assert(hr == S_OK && array != IntPtr.Zero,
                "SHCreateShellItemArrayFromIDLists hr=" + Hr(hr));

            unk = CoCreate();
            var root = (IExplorerCommand)QueryInterface(
                unk, IidExplorerCommand, "IExplorerCommand");

            string title = ExplorerTitle(root, array, "root");
            Assert(title == "RustRAR", "root GetTitle = RustRAR (actual: " + title + ")");

            uint state;
            hr = root.GetState(array, 1, out state);
            Assert(hr == S_OK && state == ECS_ENABLED,
                "root GetState enabled (state=" + state + " hr=" + Hr(hr) + ")");

            uint flags;
            hr = root.GetFlags(out flags);
            Assert(hr == S_OK && (flags & ECF_HASSUBCOMMANDS) != 0,
                "root GetFlags has ECF_HASSUBCOMMANDS (flags=" + flags + ")");

            IntPtr enumPtr;
            hr = root.EnumSubCommands(out enumPtr);
            Assert(hr == S_OK && enumPtr != IntPtr.Zero,
                "EnumSubCommands hr=" + Hr(hr));
            var enumerator = (IEnumExplorerCommand)
                Marshal.GetObjectForIUnknown(enumPtr);
            Marshal.Release(enumPtr);

            var titles = new List<string>();
            bool addDialogEnabled = false;
            bool addToRarEnabled = false;
            while (true)
            {
                IntPtr one;
                uint fetched;
                hr = enumerator.Next(1, out one, out fetched);
                if (fetched == 0) break;
                Assert(one != IntPtr.Zero, "subcommand pointer non-null");
                var sub = (IExplorerCommand)Marshal.GetObjectForIUnknown(one);
                Marshal.Release(one);
                string subTitle = ExplorerTitle(sub, array, "subcommand");
                uint subState;
                hr = sub.GetState(array, 1, out subState);
                Assert(hr == S_OK, "'" + subTitle + "' GetState hr=" + Hr(hr));
                Console.WriteLine("  sub '" + subTitle + "' state=" + subState
                    + (subState == ECS_HIDDEN ? " (hidden)" : ""));
                titles.Add(subTitle);
                if (subTitle == "Add to archive..." && subState == ECS_ENABLED)
                {
                    addDialog = sub; // keep for Invoke below
                    addDialogEnabled = true;
                }
                else
                {
                    if (subTitle == "Add to setup.rar" && subState == ECS_ENABLED)
                        addToRarEnabled = true;
                    Marshal.ReleaseComObject(sub);
                }
                Assert(titles.Count <= 20, "subcommand count sane");
            }
            Assert(titles.Contains("Add to archive..."),
                "subcommands include 'Add to archive...'");
            Assert(addDialogEnabled, "'Add to archive...' enabled for setup.exe+a.txt");
            Assert(addToRarEnabled, "'Add to setup.rar' present and enabled");

            // Invoke "Add to archive...": the Add dialog must
            // appear; then close it and wait for it to go away.
            IntPtr stale = FindAddDialog();
            if (stale != IntPtr.Zero)
            {
                Console.WriteLine("  closing pre-existing Add dialog " + stale);
                PostMessage(stale, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                for (int i = 0; i < 20 && FindAddDialog() != IntPtr.Zero; i++)
                    Thread.Sleep(500);
            }
            hr = addDialog.Invoke(array, IntPtr.Zero);
            Assert(hr == S_OK, "Invoke('Add to archive...') hr=" + Hr(hr));

            IntPtr dialog = IntPtr.Zero;
            for (int i = 0; i < 60 && dialog == IntPtr.Zero; i++)
            {
                dialog = FindAddDialog();
                if (dialog == IntPtr.Zero) Thread.Sleep(500);
            }
            if (dialog == IntPtr.Zero)
                Console.WriteLine("RustRAR windows:\n" + DumpRustrarWindows());
            Assert(dialog != IntPtr.Zero,
                "Add dialog appeared after Invoke (Archive name and parameters)");

            PostMessage(dialog, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
            for (int i = 0; i < 20 && FindAddDialog() != IntPtr.Zero; i++)
                Thread.Sleep(500);
            Assert(FindAddDialog() == IntPtr.Zero, "Add dialog closed on WM_CLOSE");
        }
        finally
        {
            if (addDialog != null) Marshal.ReleaseComObject(addDialog);
            if (unk != IntPtr.Zero) Marshal.Release(unk);
            if (array != IntPtr.Zero) Marshal.Release(array);
            foreach (IntPtr pidl in pidls)
                if (pidl != IntPtr.Zero) ILFree(pidl);
        }
    }

    // The classic menu is opt-in (LegacyContextMenus
    // defaults off; the Windows 11 cascade is the default
    // surface), so the classic-menu check enables it the
    // way Settings would and restores the prior value.
    private static object EnableLegacyContextMenus()
    {
        using (RegistryKey key = Registry.CurrentUser.CreateSubKey(
            @"Software\RustRAR\Shell"))
        {
            object previous = key.GetValue("LegacyContextMenus", null,
                RegistryValueOptions.DoNotExpandEnvironmentNames);
            key.SetValue("LegacyContextMenus", 1, RegistryValueKind.DWord);
            return previous;
        }
    }

    private static void RestoreLegacyContextMenus(object previous)
    {
        using (RegistryKey key = Registry.CurrentUser.CreateSubKey(
            @"Software\RustRAR\Shell"))
        {
            if (previous == null)
                key.DeleteValue("LegacyContextMenus", false);
            else if (previous is int)
                key.SetValue("LegacyContextMenus", previous,
                    RegistryValueKind.DWord);
            else
                key.SetValue("LegacyContextMenus", previous);
        }
    }

    [STAThread]
    private static int Main()
    {
        int hr = CoInitializeEx(IntPtr.Zero, COINIT_APARTMENTTHREADED);
        string dir = Path.Combine(Path.GetTempPath(),
            "rustrar-shell-invoke-" + Guid.NewGuid().ToString("N"));
        object previousLegacy = null;
        bool legacyEnabled = false;
        try
        {
            Directory.CreateDirectory(dir);
            string setup = Path.Combine(dir, "setup.exe");
            string text = Path.Combine(dir, "a.txt");
            // setup.exe-like: an .exe that is not an SFX archive,
            // so the selection is a plain archiving selection.
            File.WriteAllText(setup, "not an archive\r\n");
            File.WriteAllText(text, new string('x', 4096));
            string[] files = new[] { setup, text };
            Console.WriteLine("test dir: " + dir);

            CheckRegistry();
            previousLegacy = EnableLegacyContextMenus();
            legacyEnabled = true;
            CheckContextMenu(dir, files);
            RestoreLegacyContextMenus(previousLegacy);
            legacyEnabled = false;
            CheckExplorerCommand(files);

            Console.WriteLine("PASS: shell invoke checks");
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine("FAIL: " + ex.Message);
            Console.WriteLine("RustRAR windows:\n" + DumpRustrarWindows());
            return 1;
        }
        finally
        {
            if (legacyEnabled)
            {
                try { RestoreLegacyContextMenus(previousLegacy); }
                catch { /* best effort restore */ }
            }
            try { Directory.Delete(dir, true); }
            catch { /* spawned rustrar may still hold files */ }
            if (hr == S_OK) CoUninitialize();
        }
    }
}
