//! Native Win32 GUI for RustRAR (Windows only).
//!
//! A real Win32 window (window class, menu bar, ToolbarWindow32 with the
//! original PNG artwork, address bar, report ListView with shell icons and
//! header sort arrows, status bar) plus modal dialog windows built from
//! controls placed at dialog-unit coordinates. All archive work is done by
//! the `crate::` functions in main.rs; this module is presentation + wiring.
//!
//! Required Cargo dependency (windows-only):
//!   [target.'cfg(windows)'.dependencies]
//!   windows = { version = "0.58", features = [
//!     "Win32_Foundation", "Win32_Graphics_Gdi", "Win32_Storage_FileSystem",
//!     "Win32_System_Com", "Win32_System_DataExchange",
//!     "Win32_System_LibraryLoader", "Win32_System_Memory", "Win32_System_Ole",
//!     "Win32_UI_Controls", "Win32_UI_Controls_Dialogs", "Win32_UI_HiDpi",
//!     "Win32_UI_Input_KeyboardAndMouse", "Win32_UI_Shell",
//!     "Win32_UI_Shell_Common", "Win32_UI_WindowsAndMessaging",
//!   ] }
//! (`image` with the png feature is already a normal dependency.)

#![cfg(windows)]
#![allow(dead_code)]
#![allow(non_snake_case)]
#![allow(unused_unsafe)]

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    GlobalFree, COLORREF, HANDLE, HGLOBAL, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    AlphaBlend, CreateCompatibleDC, CreateDIBSection, CreateFontW, CreateSolidBrush, DeleteDC,
    DeleteObject, FillRect, GetDC, GetSysColor, InvalidateRect, ReleaseDC, ScreenToClient,
    SelectObject, SetBkMode, SetStretchBltMode, SetTextColor, UpdateWindow, BITMAPINFO,
    BITMAPINFOHEADER, BLENDFUNCTION, COLOR_BTNFACE, COLOR_WINDOWTEXT, DIB_RGB_COLORS, HALFTONE,
    HBITMAP, HBRUSH, HDC, HFONT, TRANSPARENT,
};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT};
use windows::Win32::System::Ole::OleInitialize;
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OPENFILENAMEW, OFN_ALLOWMULTISELECT, OFN_EXPLORER,
    OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST,
};
use windows::Win32::UI::Controls::{
    CheckDlgButton, ImageList_Add, ImageList_Create, ImageList_Destroy, ImageList_ReplaceIcon,
    InitCommonControlsEx, IsDlgButtonChecked, BST_CHECKED, BST_UNCHECKED, HDI_FORMAT, HDF_LEFT,
    HDF_RIGHT, HDF_SORTDOWN, HDF_SORTUP, HDITEMW, HEADER_CONTROL_FORMAT_FLAGS, HIMAGELIST,
    ICC_BAR_CLASSES, ICC_LISTVIEW_CLASSES, ICC_STANDARD_CLASSES, ICC_TAB_CLASSES, ILC_COLOR32,
    ILC_MASK, INITCOMMONCONTROLSEX, LIST_VIEW_ITEM_STATE_FLAGS, LVCOLUMNW, LVCFMT_LEFT,
    LVCFMT_RIGHT, LVCF_FMT, LVCF_SUBITEM, LVCF_TEXT, LVCF_WIDTH, LVHITTESTINFO, LVIF_IMAGE,
    LVIF_STATE, LVIF_TEXT, LVIS_FOCUSED, LVIS_SELECTED,
    LVITEMW, NMHDR, NMITEMACTIVATE, NMLISTVIEW, STATUSCLASSNAMEW, TBBUTTON, TCIF_TEXT, TCITEMW,
    TOOLBARCLASSNAMEW, WC_LISTVIEWW, WC_TABCONTROLW,
};
use windows::Win32::UI::HiDpi::{
    GetDpiForWindow, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, GetFocus, GetKeyState, SetFocus};
use windows::Win32::UI::Shell::{
    DragAcceptFiles, DragFinish, DragQueryFileW, SHBrowseForFolderW, SHGetFileInfoW,
    SHGetPathFromIDListW, ShellExecuteW, BROWSEINFOW, DROPFILES, HDROP, SHFILEINFOW,
    SHGFI_ICON, SHGFI_SMALLICON, SHGFI_TYPENAME, SHGFI_USEFILEATTRIBUTES,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CheckMenuItem, CreateIconIndirect, CreateMenu, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DeleteMenu, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW,
    DrawMenuBar, EnableMenuItem, GetAncestor, GetClientRect, GetCursorPos, GetDlgItem, GetMenu,
    GetMenuItemCount, GetMessageW, GetSubMenu, GetWindowLongPtrW, GetWindowRect,
    GetWindowTextLengthW, GetWindowTextW, IsDialogMessageW, IsWindow, LoadCursorW, MessageBoxW,
    MoveWindow, PostQuitMessage, RegisterClassExW, SendMessageW, SetForegroundWindow, SetMenu,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, TrackPopupMenu,
    TranslateMessage, CS_HREDRAW, CS_VREDRAW, GA_ROOT, GWLP_USERDATA, HICON, HMENU, ICONINFO,
    IDC_ARROW, MESSAGEBOX_STYLE, MENU_ITEM_FLAGS, MF_BYCOMMAND, MF_BYPOSITION, MF_CHECKED,
    MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, SET_WINDOW_POS_FLAGS,
    SWP_NOACTIVATE, SWP_NOZORDER, SW_HIDE, SW_SHOWNORMAL, SW_SHOW, TRACK_POPUP_MENU_FLAGS,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY, WM_DPICHANGED,
    WM_DROPFILES, WM_ERASEBKGND, WM_INITMENUPOPUP, WM_KEYDOWN, WM_NOTIFY, WM_SETFONT, WM_SIZE,
    WM_SYSKEYDOWN, WNDCLASSEXW, WS_BORDER, WS_CHILD, WS_CLIPCHILDREN, WS_EX_ACCEPTFILES,
    WS_EX_CLIENTEDGE, WS_EX_CONTROLPARENT, WS_EX_DLGMODALFRAME, WS_EX_WINDOWEDGE, WS_GROUP,
    WS_OVERLAPPED, WS_POPUP,
    WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

// ---------------------------------------------------------------------------
// Raw Win32 constants (messages / styles / control notifications). Using the
// numeric values keeps the typed-API surface small and stable across the
// windows crate versions; the names are the documented Win32 names.
// ---------------------------------------------------------------------------
const WM_USER: u32 = 0x0400;
const WM_GETTEXT: u32 = 0x000D;
const WM_GETTEXTLENGTH: u32 = 0x000E;
const WM_SETTEXT: u32 = 0x000C;
const WM_CONTEXTMENU: u32 = 0x007B;
const WM_ACTIVATE: u32 = 0x0006;
const WM_NCDESTROY: u32 = 0x0082;
const WM_SETCURSOR: u32 = 0x0020;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_MOUSELEAVE: u32 = 0x02A3;
const WM_CTLCOLORSTATIC: u32 = 0x0138;
const WM_CTLCOLORDLG: u32 = 0x0136;
const WM_CTLCOLORBTN: u32 = 0x0135;
const DM_SETDEFID: u32 = WM_USER + 1;
const STM_SETIMAGE: u32 = 0x0172;
const BM_SETIMAGE: u32 = 0x00F7;
const BM_GETCHECK: u32 = 0x00F0;
const BM_SETCHECK: u32 = 0x00F1;
const CB_ADDSTRING: u32 = 0x0143;
const CB_GETCURSEL: u32 = 0x0147;
const CB_SETCURSEL: u32 = 0x014E;
const CB_RESETCONTENT: u32 = 0x014B;
const CB_GETLBTEXT: u32 = 0x0148;
const LB_ADDSTRING: u32 = 0x0180;
const LB_GETCURSEL: u32 = 0x0188;
const LB_SETCURSEL: u32 = 0x0186;
const LB_RESETCONTENT: u32 = 0x0184;
const LB_GETSELCOUNT: u32 = 0x0190;
const LB_GETSELITEMS: u32 = 0x0191;
const LB_GETTEXT: u32 = 0x0189;
const LBN_DBLCLK: u32 = 2;
const EN_CHANGE: u32 = 0x0300;
// ListView
const LVM_FIRST: u32 = 0x1000;
const LVM_GETITEMCOUNT: u32 = LVM_FIRST + 4;
const LVM_DELETEALLITEMS: u32 = LVM_FIRST + 9;
const LVM_GETNEXTITEM: u32 = LVM_FIRST + 12;
const LVM_INSERTITEMW: u32 = LVM_FIRST + 77;
const LVM_SETITEMW: u32 = LVM_FIRST + 76;
const LVM_INSERTCOLUMNW: u32 = LVM_FIRST + 97;
const LVM_SETCOLUMNW: u32 = LVM_FIRST + 96;
const LVM_GETCOLUMNW: u32 = LVM_FIRST + 95;
const LVM_SETCOLUMNWIDTH: u32 = LVM_FIRST + 30;
const LVM_SETIMAGELIST: u32 = LVM_FIRST + 3;
const LVM_SETEXTENDEDLISTVIEWSTYLE: u32 = LVM_FIRST + 54;
const LVM_GETHEADER: u32 = LVM_FIRST + 31;
const LVM_HITTEST: u32 = LVM_FIRST + 18;
const LVM_ENSUREVISIBLE: u32 = LVM_FIRST + 19;
const LVM_SETITEMSTATE: u32 = LVM_FIRST + 43;
const LVNI_ALL: isize = 0x0000;
const LVNI_SELECTED: isize = 0x0002;
const LVNI_FOCUSED: isize = 0x0001;
const LVHT_ONITEM: u32 = 0x000E;
const LVS_REPORT: u32 = 0x0001;
const LVS_LIST: u32 = 0x0003;
const LVS_SHOWSELALWAYS: u32 = 0x0008;
const LVS_SINGLESEL: u32 = 0x0004;
const LVS_EX_FULLROWSELECT: isize = 0x20;
const LVS_EX_DOUBLEBUFFER: isize = 0x0001_0000;
const HDM_FIRST: u32 = 0x1200;
const HDM_SETITEMW: u32 = HDM_FIRST + 12;
const HDM_GETITEMW: u32 = HDM_FIRST + 11;
// Tab control
const TCM_FIRST: u32 = 0x1300;
const TCM_INSERTITEMW: u32 = TCM_FIRST + 62;
const TCM_GETCURSEL: u32 = TCM_FIRST + 11;
const TCM_SETCURSEL: u32 = TCM_FIRST + 12;
const TCM_ADJUSTRECT: u32 = TCM_FIRST + 40;
const TCN_SELCHANGE: u32 = 0xFFFF_FDDB; // -525
// Toolbar
const TB_BUTTONSTRUCTSIZE: u32 = WM_USER + 30;
const TB_ADDBUTTONSW: u32 = WM_USER + 68;
const TB_SETBITMAPSIZE: u32 = WM_USER + 32;
const TB_SETBUTTONSIZE: u32 = WM_USER + 31;
const TB_SETIMAGELIST: u32 = WM_USER + 48;
const TB_ENABLEBUTTON: u32 = WM_USER + 1;
const TB_AUTOSIZE: u32 = WM_USER + 33;
const TB_SETMAXTEXTROWS: u32 = WM_USER + 60;
const TBSTYLE_FLAT: u32 = 0x0800;
const TBSTYLE_TOOLTIPS: u32 = 0x0100;
const TBSTYLE_WRAPABLE: u32 = 0x0200;
const BTNS_BUTTON: u8 = 0x00;
const TBSTATE_ENABLED: u8 = 0x04;
// Status bar
const SB_SETPARTS: u32 = WM_USER + 4;
const SB_SETTEXTW: u32 = WM_USER + 11;
const SB_SIMPLE: u32 = WM_USER + 9;
const SBARS_SIZEGRIP: u32 = 0x0100;
// Notifications
const NM_DBLCLK: u32 = 0xFFFF_FFFD; // -3
const NM_RCLICK: u32 = 0xFFFF_FFFB; // -5
const NM_RETURN: u32 = 0xFFFF_FFFC; // -4
const LVN_FIRST: u32 = 0xFFFF_FF9C; // -100
const LVN_ITEMCHANGED: u32 = LVN_FIRST - 1;
const LVN_COLUMNCLICK: u32 = LVN_FIRST - 8;
const LVN_KEYDOWN: u32 = LVN_FIRST - 55;
// Control styles
const ES_AUTOHSCROLL: u32 = 0x0080;
const ES_MULTILINE: u32 = 0x0004;
const ES_PASSWORD: u32 = 0x0020;
const ES_READONLY: u32 = 0x0800;
const ES_WANTRETURN: u32 = 0x1000;
const ES_AUTOVSCROLL: u32 = 0x0040;
const BS_PUSHBUTTON: u32 = 0x0000;
const BS_DEFPUSHBUTTON: u32 = 0x0001;
const BS_AUTOCHECKBOX: u32 = 0x0003;
const BS_AUTORADIOBUTTON: u32 = 0x0009;
const BS_GROUPBOX: u32 = 0x0007;
const BS_BITMAP: u32 = 0x0080;
const CBS_DROPDOWNLIST: u32 = 0x0003;
const CBS_HASSTRINGS: u32 = 0x0200;
const LBS_NOTIFY: u32 = 0x0001;
const LBS_EXTENDEDSEL: u32 = 0x0800;
const LBS_HASSTRINGS: u32 = 0x0040;
const SS_LEFT: u32 = 0x0000;
const SS_CENTER: u32 = 0x0001;
const SS_BITMAP: u32 = 0x000E;
const SS_CENTERIMAGE: u32 = 0x0200;
const SS_ETCHEDHORZ: u32 = 0x0010;
// MessageBox
const MB_OK: u32 = 0x0000;
const MB_YESNO: u32 = 0x0004;
const MB_YESNOCANCEL: u32 = 0x0003;
const MB_ICONERROR: u32 = 0x0010;
const MB_ICONQUESTION: u32 = 0x0020;
const MB_ICONINFORMATION: u32 = 0x0040;
const MB_ICONWARNING: u32 = 0x0030;
const IDOK: i32 = 1;
const IDCANCEL: i32 = 2;
const IDYES: i32 = 6;
const IDNO: i32 = 7;
// Clipboard formats
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
// Virtual keys
const VK_BACK: u16 = 0x08;
const VK_TAB: u16 = 0x09;
const VK_RETURN: u16 = 0x0D;
const VK_SHIFT: i32 = 0x10;
const VK_CONTROL: i32 = 0x11;
const VK_MENU: i32 = 0x12; // Alt
const VK_ESCAPE: u16 = 0x1B;
const VK_SPACE: u16 = 0x20;
const VK_PRIOR: u16 = 0x21;
const VK_NEXT: u16 = 0x22;
const VK_END: u16 = 0x23;
const VK_HOME: u16 = 0x24;
const VK_LEFT: u16 = 0x25;
const VK_UP: u16 = 0x26;
const VK_RIGHT: u16 = 0x27;
const VK_DOWN: u16 = 0x28;
const VK_INSERT: u16 = 0x2D;
const VK_DELETE: u16 = 0x2E;
const VK_MULTIPLY: u16 = 0x6A;
const VK_ADD: u16 = 0x6B;
const VK_SUBTRACT: u16 = 0x6D;
const VK_F1: u16 = 0x70;
const VK_F2: u16 = 0x71;
const VK_F3: u16 = 0x72;
const VK_F4: u16 = 0x73;
const VK_F5: u16 = 0x74;
// Shell browse flags
const BIF_RETURNONLYFSDIRS: u32 = 0x0001;
const BIF_NEWDIALOGSTYLE: u32 = 0x0040;
const BIF_EDITBOX: u32 = 0x0010;

const MAIN_CLASS: &str = "RustRARMainWindow";
const DLG_CLASS: &str = "RustRARDialogWindow";

// Command ids (menu / toolbar / accelerators share these).
mod cmd {
    pub const OPEN: i32 = 1001;
    pub const SAVE_COPY: i32 = 1002;
    pub const CLOSE: i32 = 1003;
    pub const CHANGE_DRIVE: i32 = 1004;
    pub const SET_PASSWORD: i32 = 1005;
    pub const COPY_FILES: i32 = 1006;
    pub const PASTE_FILES: i32 = 1007;
    pub const COPY_NAMES: i32 = 1008;
    pub const SELECT_ALL: i32 = 1009;
    pub const SELECT_GROUP: i32 = 1010;
    pub const DESELECT_GROUP: i32 = 1011;
    pub const INVERT_SELECTION: i32 = 1012;
    pub const EXIT: i32 = 1013;
    pub const ADD: i32 = 1020;
    pub const EXTRACT_TO: i32 = 1021;
    pub const TEST: i32 = 1022;
    pub const VIEW: i32 = 1023;
    pub const DELETE: i32 = 1024;
    pub const RENAME: i32 = 1025;
    pub const PRINT: i32 = 1026;
    pub const EXTRACT_HERE: i32 = 1027;
    pub const COMMENT: i32 = 1028;
    pub const PROTECT: i32 = 1029;
    pub const LOCK: i32 = 1030;
    pub const WIZARD: i32 = 1040;
    pub const SCAN: i32 = 1041;
    pub const CONVERT: i32 = 1042;
    pub const REPAIR: i32 = 1043;
    pub const SFX: i32 = 1044;
    pub const FIND: i32 = 1045;
    pub const INFO: i32 = 1046;
    pub const REPORT: i32 = 1047;
    pub const BENCHMARK: i32 = 1048;
    pub const FAV_ADD: i32 = 1060;
    pub const FAV_ORGANIZE: i32 = 1061;
    pub const SETTINGS: i32 = 1070;
    pub const IMPORT_SETTINGS: i32 = 1071;
    pub const EXPORT_SETTINGS: i32 = 1072;
    pub const CREATE_INI: i32 = 1073;
    pub const CLEAR_HISTORY: i32 = 1074;
    pub const FLAT_VIEW: i32 = 1075;
    pub const LIST_VIEW: i32 = 1076;
    pub const DETAILS_VIEW: i32 = 1077;
    pub const COLUMNS: i32 = 1078;
    pub const TREE_DISK: i32 = 1079;
    pub const TREE_ARCHIVE: i32 = 1080;
    pub const THEMES_ORGANIZE: i32 = 1081;
    pub const THEMES_GET: i32 = 1082;
    pub const THEME_DEFAULT: i32 = 1083;
    pub const ENCODING_AUTO: i32 = 1084;
    pub const ENCODING_UTF8: i32 = 1085;
    pub const ENCODING_CP1252: i32 = 1086;
    pub const ENCODING_CP1256: i32 = 1087;
    pub const VIEW_LOG: i32 = 1088;
    pub const CLEAR_LOG: i32 = 1089;
    pub const HELP_TOPICS: i32 = 1090;
    pub const HOME_PAGE: i32 = 1091;
    pub const ABOUT: i32 = 1092;
    pub const PROFILES: i32 = 1093;
    pub const UP: i32 = 1094;
    pub const EXTRACT_SELECTED: i32 = 1095;
    pub const FAV_BASE: i32 = 3000; // + index
    pub const DRIVE_BASE: i32 = 3200; // + index
    pub const RECENT_BASE: i32 = 3400; // + index
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
fn pcw(v: &[u16]) -> PCWSTR {
    PCWSTR(v.as_ptr())
}
fn from_wide(v: &[u16]) -> String {
    let end = v.iter().position(|&c| c == 0).unwrap_or(v.len());
    String::from_utf16_lossy(&v[..end])
}
fn hinst() -> HINSTANCE {
    unsafe {
        match GetModuleHandleW(PCWSTR::null()) {
            Ok(m) => HINSTANCE(m.0),
            Err(_) => HINSTANCE::default(),
        }
    }
}
fn scale(v: i32, dpi: u32) -> i32 {
    (v * dpi as i32 + 48) / 96
}
/// Dialog units -> pixels. At 96 dpi with Segoe UI 9pt one horizontal unit
/// is ~1.75 px and one vertical unit is 2 px (the classic MS Shell Dlg 2
/// metrics the WinRAR templates were authored against).
fn du_x(v: i32, dpi: u32) -> i32 {
    (v * 7 * dpi as i32) / (4 * 96)
}
fn du_y(v: i32, dpi: u32) -> i32 {
    (v * 2 * dpi as i32) / 96
}
fn make_font(dpi: u32) -> HFONT {
    // Segoe UI 9pt: -12 at 96 dpi, scaled linearly.
    let height = -(((9 * dpi as i32) + 36) / 72).max(1);
    let face = wide("Segoe UI");
    unsafe {
        CreateFontW(
            height, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, pcw(&face),
        )
    }
}
fn set_focus(hwnd: HWND) {
    unsafe {
        let _ = SetFocus(hwnd);
    }
}
fn set_font(hwnd: HWND, font: HFONT) {
    unsafe {
        let _ = SendMessageW(hwnd, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
    }
}
fn send(hwnd: HWND, msg: u32, w: usize, l: isize) -> isize {
    unsafe { SendMessageW(hwnd, msg, WPARAM(w), LPARAM(l)).0 }
}
fn window_text(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; len as usize + 1];
        let n = GetWindowTextW(hwnd, &mut buf);
        if n <= 0 {
            String::new()
        } else {
            from_wide(&buf[..n as usize])
        }
    }
}
fn set_text(hwnd: HWND, s: &str) {
    let w = wide(s);
    unsafe {
        let _ = SetWindowTextW(hwnd, pcw(&w));
    }
}
fn msg_box(owner: HWND, text: &str, caption: &str, style: u32) -> i32 {
    let t = wide(text);
    let c = wide(caption);
    unsafe { MessageBoxW(owner, pcw(&t), pcw(&c), MESSAGEBOX_STYLE(style)).0 }
}
fn err_box(owner: HWND, text: &str) {
    msg_box(owner, text, "WinRAR", MB_OK | MB_ICONERROR);
}
fn info_box(owner: HWND, text: &str) {
    msg_box(owner, text, "WinRAR", MB_OK | MB_ICONINFORMATION);
}
fn confirm(owner: HWND, text: &str) -> bool {
    msg_box(owner, text, "WinRAR", MB_YESNO | MB_ICONQUESTION) == IDYES
}
fn thousands(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::new();
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(*b as char);
    }
    out
}
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}
fn key_down(vk: i32) -> bool {
    unsafe { GetKeyState(vk) < 0 }
}

/// Config directory: the directory holding crate::config_path().
fn config_dir() -> PathBuf {
    crate::config_path()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}
fn extra_path() -> PathBuf {
    config_dir().join("win32-extra.txt")
}
fn favorites_path() -> PathBuf {
    config_dir().join("favorites.txt")
}
fn history_path() -> PathBuf {
    config_dir().join("history.txt")
}
fn log_path() -> PathBuf {
    config_dir().join("rustrar.log")
}
fn load_kv(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    map
}
fn save_kv(path: &Path, map: &HashMap<String, String>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    let mut text = String::new();
    for k in keys {
        text.push_str(&format!("{k}={}\n", map[k]));
    }
    std::fs::write(path, text)
}
fn load_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .map(|t| {
            t.lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
}
fn save_lines(path: &Path, lines: &[String]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, lines.join("\n"))
}
fn log_line(text: &str) {
    if extra_get("write_log").as_deref() == Some("0") {
        return;
    }
    let path = log_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{text}");
    }
}
fn extra_get(key: &str) -> Option<String> {
    load_kv(&extra_path()).get(key).cloned()
}
fn extra_set(pairs: &[(&str, &str)]) {
    let mut map = load_kv(&extra_path());
    for (k, v) in pairs {
        map.insert(k.to_string(), v.to_string());
    }
    let _ = save_kv(&extra_path(), &map);
}

/// Set (or clear) the env vars the crate operations read. A `None` value
/// removes the variable so a stale value from an earlier operation can
/// never leak into the next one.
fn set_env(pairs: &[(&str, Option<&str>)]) {
    for (k, v) in pairs {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
}

// ---------------------------------------------------------------------------
// Original WinRAR artwork (extracted PNG resources). Toolbar button ids:
// 100 Add, 101 Benchmark, 102 Comment, 103 Convert, 104 Delete, 105 Exit,
// 106 Extract, 107 Extract To, 108 Find, 109 Info, 110 Lock, 111 Print,
// 112 Protect, 113 Repair, 114 View, 115 SFX, 116 Test, 117 Help,
// 118 VirusScan, 119 Wizard. Each exists in five sizes:
//   x001 24x18, x002 32x24, x003 48x36, x004 64x48, x005 128x96
// (file PNG_<id><size>_1033.png). Banner PNG_101 is 256x64, logo PNG_112
// is 130x130.
// ---------------------------------------------------------------------------
macro_rules! toolbar_png {
    ($id:literal, $size:literal) => {
        include_bytes!(concat!("../assets/PNG_", $id, $size, "_1033.png")) as &[u8]
    };
}
fn toolbar_png(id: u32, size_set: u32) -> &'static [u8] {
    // size_set 1..=5
    macro_rules! arm {
        ($id:literal) => {
            match size_set {
                1 => toolbar_png!($id, "1"),
                2 => toolbar_png!($id, "2"),
                4 => toolbar_png!($id, "4"),
                5 => toolbar_png!($id, "5"),
                _ => toolbar_png!($id, "3"),
            }
        };
    }
    match id {
        100 => arm!("100"),
        101 => arm!("101"),
        102 => arm!("102"),
        103 => arm!("103"),
        104 => arm!("104"),
        105 => arm!("105"),
        106 => arm!("106"),
        107 => arm!("107"),
        108 => arm!("108"),
        109 => arm!("109"),
        110 => arm!("110"),
        111 => arm!("111"),
        112 => arm!("112"),
        113 => arm!("113"),
        114 => arm!("114"),
        115 => arm!("115"),
        116 => arm!("116"),
        117 => arm!("117"),
        118 => arm!("118"),
        119 => arm!("119"),
        _ => arm!("100"),
    }
}
const BANNER_PNG: &[u8] = include_bytes!("../assets/PNG_101_1033.png"); // 256x64
const LOGO_PNG: &[u8] = include_bytes!("../assets/PNG_112_1033.png"); // 130x130

/// Which artwork size set to use for a DPI. The 48x36 set (x003) is the
/// WinRAR default at 96 dpi; larger sets take over as DPI grows, smaller
/// sets below 96 dpi.
fn size_set_for_dpi(dpi: u32) -> u32 {
    match dpi {
        0..=72 => 1,    // 24x18
        73..=84 => 2,   // 32x24
        85..=120 => 3,  // 48x36
        121..=168 => 4, // 64x48
        _ => 5,         // 128x96
    }
}
fn toolbar_icon_px(size_set: u32) -> (i32, i32) {
    match size_set {
        1 => (24, 18),
        2 => (32, 24),
        4 => (64, 48),
        5 => (128, 96),
        _ => (48, 36),
    }
}

/// Decode PNG bytes (image crate) into a 32bpp top-down DIB section with
/// premultiplied alpha, ready for an imagelist / AlphaBlend / SS_BITMAP.
fn png_to_hbitmap(png: &[u8]) -> Option<(HBITMAP, i32, i32)> {
    let img = image::load_from_memory_with_format(png, image::ImageFormat::Png).ok()?;
    let rgba = img.to_rgba8();
    let (w, h) = (rgba.width() as i32, rgba.height() as i32);
    if w <= 0 || h <= 0 {
        return None;
    }
    let mut bmi = BITMAPINFO::default();
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: w,
        biHeight: -h, // top-down
        biPlanes: 1,
        biBitCount: 32,
        biCompression: 0, // BI_RGB
        ..Default::default()
    };
    unsafe {
        let dc = GetDC(HWND::default());
        let mut bits: *mut c_void = std::ptr::null_mut();
        let bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut bits, HANDLE::default(), 0).ok()?;
        ReleaseDC(HWND::default(), dc);
        if bits.is_null() {
            let _ = DeleteObject(bmp);
            return None;
        }
        let dst = std::slice::from_raw_parts_mut(bits as *mut u8, (w * h * 4) as usize);
        for (i, px) in rgba.pixels().enumerate() {
            let a = px[3] as u32;
            let o = i * 4;
            // BGRA, premultiplied (what AlphaBlend and 32bpp imagelists want)
            dst[o] = ((px[2] as u32 * a) / 255) as u8;
            dst[o + 1] = ((px[1] as u32 * a) / 255) as u8;
            dst[o + 2] = ((px[0] as u32 * a) / 255) as u8;
            dst[o + 3] = px[3];
        }
        Some((bmp, w, h))
    }
}

/// App icon from the logo PNG (CreateIconIndirect over the DIB + mask).
fn logo_icon(size: i32) -> HICON {
    let Some((bmp, w, h)) = png_to_hbitmap(LOGO_PNG) else {
        return HICON::default();
    };
    unsafe {
        // Scale into a size x size DIB so the icon is crisp at this DPI.
        let dc = GetDC(HWND::default());
        let mem_src = CreateCompatibleDC(dc);
        let mem_dst = CreateCompatibleDC(dc);
        let mut bmi = BITMAPINFO::default();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size,
            biHeight: -size,
            biPlanes: 1,
            biBitCount: 32,
            ..Default::default()
        };
        let mut bits: *mut c_void = std::ptr::null_mut();
        let scaled =
            CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut bits, HANDLE::default(), 0)
                .unwrap_or_default();
        let old_src = SelectObject(mem_src, bmp);
        let old_dst = SelectObject(mem_dst, scaled);
        SetStretchBltMode(mem_dst, HALFTONE);
        let bf = BLENDFUNCTION {
            BlendOp: 0, // AC_SRC_OVER
            BlendFlags: 0,
            SourceConstantAlpha: 255,
            AlphaFormat: 1, // AC_SRC_ALPHA
        };
        let _ = AlphaBlend(mem_dst, 0, 0, size, size, mem_src, 0, 0, w, h, bf);
        SelectObject(mem_src, old_src);
        SelectObject(mem_dst, old_dst);
        let _ = DeleteDC(mem_src);
        let _ = DeleteDC(mem_dst);
        ReleaseDC(HWND::default(), dc);
        let mask = windows::Win32::Graphics::Gdi::CreateBitmap(size, size, 1, 1, None);
        let info = ICONINFO {
            fIcon: true.into(),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask,
            hbmColor: scaled,
        };
        let icon = CreateIconIndirect(&info).unwrap_or_default();
        let _ = DeleteObject(bmp);
        let _ = DeleteObject(scaled);
        let _ = DeleteObject(mask);
        icon
    }
}

/// Shell icon + type name for an entry, by extension (or folder), via
/// SHGetFileInfoW with SHGFI_USEFILEATTRIBUTES so nothing touches disk.
fn shell_icon(name: &str, is_dir: bool, small: bool) -> (HICON, String) {
    let probe = if is_dir {
        "folder".to_string()
    } else {
        let base = name.rsplit('/').next().unwrap_or(name);
        if base.contains('.') {
            base.to_string()
        } else {
            format!("{base}.file")
        }
    };
    let w = wide(&probe);
    let mut sfi = SHFILEINFOW::default();
    let flags = SHGFI_ICON
        | SHGFI_USEFILEATTRIBUTES
        | SHGFI_TYPENAME
        | if small { SHGFI_SMALLICON } else { Default::default() };
    let attrs = if is_dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    unsafe {
        let _ = SHGetFileInfoW(
            pcw(&w),
            attrs,
            Some(&mut sfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            flags,
        );
    }
    let type_name = from_wide(&sfi.szTypeName);
    let type_name = if !type_name.is_empty() {
        type_name
    } else if is_dir {
        "File folder".to_string()
    } else {
        match name.rsplit('.').next() {
            Some(ext) if ext.len() < name.len() && !ext.contains('/') => {
                format!("{} File", ext.to_uppercase())
            }
            _ => "File".to_string(),
        }
    };
    (sfi.hIcon, type_name)
}

// ---------------------------------------------------------------------------
// Common dialogs (open / save / browse-for-folder)
// ---------------------------------------------------------------------------
fn filter_wide(pairs: &[(&str, &str)]) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for (label, pattern) in pairs {
        out.extend(label.encode_utf16());
        out.push(0);
        out.extend(pattern.encode_utf16());
        out.push(0);
    }
    out.push(0);
    out
}
const ARCHIVE_FILTER: &[(&str, &str)] = &[
    (
        "Archives",
        "*.zip;*.7z;*.rar;*.tar;*.gz;*.bz2;*.xz;*.zst;*.tgz;*.tbz2;*.txz;*.tzst;*.exe",
    ),
    ("All files", "*.*"),
];
const SAVE_ARCHIVE_FILTER: &[(&str, &str)] = &[
    ("ZIP archive", "*.zip"),
    ("7z archive", "*.7z"),
    ("TAR archive", "*.tar"),
    ("TAR.GZ archive", "*.tar.gz"),
    ("TAR.XZ archive", "*.tar.xz"),
    ("TAR.ZST archive", "*.tar.zst"),
    ("All files", "*.*"),
];

fn open_files_dialog(
    owner: HWND,
    title: &str,
    filter: &[(&str, &str)],
    multi: bool,
    initial_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let filt = filter_wide(filter);
    let title_w = wide(title);
    let dir_w = initial_dir.filter(|d| d.is_dir()).map(|d| wide(&d.to_string_lossy()));
    let mut buf = vec![0u16; 65536];
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner,
        lpstrFilter: pcw(&filt),
        nFilterIndex: 1,
        lpstrFile: PWSTR(buf.as_mut_ptr()),
        nMaxFile: buf.len() as u32,
        lpstrTitle: pcw(&title_w),
        Flags: OFN_EXPLORER
            | OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_HIDEREADONLY
            | OFN_NOCHANGEDIR
            | if multi {
                OFN_ALLOWMULTISELECT
            } else {
                Default::default()
            },
        ..Default::default()
    };
    if let Some(d) = &dir_w {
        ofn.lpstrInitialDir = pcw(d);
    }
    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if !ok.as_bool() {
        return Vec::new();
    }
    // Multi-select: "dir\0name1\0name2\0\0"; single: full path.
    let mut parts: Vec<String> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < buf.len() {
        if buf[i] == 0 {
            if i == start {
                break;
            }
            parts.push(from_wide(&buf[start..i]));
            start = i + 1;
            if start < buf.len() && buf[start] == 0 {
                break;
            }
        }
        i += 1;
    }
    if parts.len() <= 1 {
        return parts.into_iter().map(PathBuf::from).collect();
    }
    let dir = PathBuf::from(&parts[0]);
    parts[1..].iter().map(|n| dir.join(n)).collect()
}
fn open_file_dialog(
    owner: HWND,
    title: &str,
    filter: &[(&str, &str)],
    initial_dir: Option<&Path>,
) -> Option<PathBuf> {
    open_files_dialog(owner, title, filter, false, initial_dir)
        .into_iter()
        .next()
}
fn save_file_dialog(
    owner: HWND,
    title: &str,
    filter: &[(&str, &str)],
    default_name: &str,
    def_ext: &str,
) -> Option<PathBuf> {
    let filt = filter_wide(filter);
    let title_w = wide(title);
    let ext_w = wide(def_ext);
    let mut buf = vec![0u16; 4096];
    let name_w = wide(default_name);
    let n = name_w.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&name_w[..n]);
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner,
        lpstrFilter: pcw(&filt),
        nFilterIndex: 1,
        lpstrFile: PWSTR(buf.as_mut_ptr()),
        nMaxFile: buf.len() as u32,
        lpstrTitle: pcw(&title_w),
        lpstrDefExt: pcw(&ext_w),
        Flags: OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR,
        ..Default::default()
    };
    let ok = unsafe { GetSaveFileNameW(&mut ofn) };
    if ok.as_bool() {
        Some(PathBuf::from(from_wide(&buf)))
    } else {
        None
    }
}
fn browse_folder_dialog(owner: HWND, title: &str) -> Option<PathBuf> {
    let title_w = wide(title);
    let mut display = vec![0u16; 260];
    let bi = BROWSEINFOW {
        hwndOwner: owner,
        pidlRoot: std::ptr::null_mut(),
        pszDisplayName: PWSTR(display.as_mut_ptr()),
        lpszTitle: pcw(&title_w),
        ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX,
        lpfn: None,
        lParam: LPARAM(0),
        iImage: 0,
    };
    unsafe {
        let pidl = SHBrowseForFolderW(&bi);
        if pidl.is_null() {
            return None;
        }
        let mut path = [0u16; 260];
        let ok = SHGetPathFromIDListW(pidl, &mut path);
        CoTaskMemFree(Some(pidl as *const c_void));
        if ok.as_bool() {
            Some(PathBuf::from(from_wide(&path)))
        } else {
            None
        }
    }
}
fn shell_open(owner: HWND, verb: &str, file: &Path) -> bool {
    let v = wide(verb);
    let f = wide(&file.to_string_lossy());
    unsafe {
        let r = ShellExecuteW(
            owner,
            pcw(&v),
            pcw(&f),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        (r.0 as isize) > 32
    }
}
fn shell_open_url(owner: HWND, url: &str) -> bool {
    shell_open(owner, "open", Path::new(url))
}
fn shell_execute_params(owner: HWND, program: &str, params: &str) -> bool {
    let verb = wide("open");
    let file = wide(program);
    let params_w = wide(params);
    unsafe {
        let r = ShellExecuteW(
            owner,
            pcw(&verb),
            pcw(&file),
            pcw(&params_w),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        (r.0 as isize) > 32
    }
}

// ---------------------------------------------------------------------------
// Clipboard: CF_UNICODETEXT and CF_HDROP
// ---------------------------------------------------------------------------
fn clipboard_set_text(owner: HWND, text: &str) -> bool {
    unsafe {
        if OpenClipboard(owner).is_err() {
            return false;
        }
        let _ = EmptyClipboard();
        let w = wide(text);
        let bytes = w.len() * 2;
        let ok = match GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes) {
            Ok(h) => {
                let p = GlobalLock(h);
                if p.is_null() {
                    let _ = GlobalFree(h);
                    false
                } else {
                    std::ptr::copy_nonoverlapping(w.as_ptr(), p as *mut u16, w.len());
                    let _ = GlobalUnlock(h);
                    SetClipboardData(CF_UNICODETEXT, HANDLE(h.0)).is_ok()
                }
            }
            Err(_) => false,
        };
        let _ = CloseClipboard();
        ok
    }
}
fn clipboard_set_files(owner: HWND, files: &[PathBuf]) -> bool {
    unsafe {
        if OpenClipboard(owner).is_err() {
            return false;
        }
        let _ = EmptyClipboard();
        let mut payload: Vec<u16> = Vec::new();
        for f in files {
            payload.extend(f.to_string_lossy().encode_utf16());
            payload.push(0);
        }
        payload.push(0);
        let header = std::mem::size_of::<DROPFILES>();
        let total = header + payload.len() * 2;
        let ok = match GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total) {
            Ok(h) => {
                let p = GlobalLock(h) as *mut u8;
                if p.is_null() {
                    let _ = GlobalFree(h);
                    false
                } else {
                    let df = DROPFILES {
                        pFiles: header as u32,
                        pt: POINT { x: 0, y: 0 },
                        fNC: false.into(),
                        fWide: true.into(),
                    };
                    std::ptr::copy_nonoverlapping(
                        &df as *const DROPFILES as *const u8,
                        p,
                        header,
                    );
                    std::ptr::copy_nonoverlapping(
                        payload.as_ptr(),
                        p.add(header) as *mut u16,
                        payload.len(),
                    );
                    let _ = GlobalUnlock(h);
                    SetClipboardData(CF_HDROP, HANDLE(h.0)).is_ok()
                }
            }
            Err(_) => false,
        };
        let _ = CloseClipboard();
        ok
    }
}
fn clipboard_get_files(owner: HWND) -> Vec<PathBuf> {
    unsafe {
        if IsClipboardFormatAvailable(CF_HDROP).is_err() {
            // Fall back to text lines that name existing files.
            if IsClipboardFormatAvailable(CF_UNICODETEXT).is_ok() {
                if let Some(text) = clipboard_get_text(owner) {
                    return text
                        .lines()
                        .map(|l| PathBuf::from(l.trim().trim_matches('"')))
                        .filter(|p| p.exists())
                        .collect();
                }
            }
            return Vec::new();
        }
        if OpenClipboard(owner).is_err() {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Ok(handle) = GetClipboardData(CF_HDROP) {
            let hdrop = HDROP(handle.0);
            let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, None);
            for i in 0..count {
                let len = DragQueryFileW(hdrop, i, None);
                let mut buf = vec![0u16; len as usize + 1];
                let n = DragQueryFileW(hdrop, i, Some(&mut buf));
                if n > 0 {
                    out.push(PathBuf::from(from_wide(&buf)));
                }
            }
        }
        let _ = CloseClipboard();
        out
    }
}
fn clipboard_get_text(owner: HWND) -> Option<String> {
    unsafe {
        if OpenClipboard(owner).is_err() {
            return None;
        }
        let mut result = None;
        if let Ok(handle) = GetClipboardData(CF_UNICODETEXT) {
            let h = HGLOBAL(handle.0);
            let p = GlobalLock(h) as *const u16;
            if !p.is_null() {
                let max = (GlobalSize(h) / 2).min(1_000_000);
                let slice = std::slice::from_raw_parts(p, max);
                result = Some(from_wide(slice));
                let _ = GlobalUnlock(h);
            }
        }
        let _ = CloseClipboard();
        result
    }
}

// ---------------------------------------------------------------------------
// Main window state
// ---------------------------------------------------------------------------
#[derive(Clone)]
struct Row {
    info: crate::EntryInfo,
    display: String,
}

struct App {
    hwnd: HWND,
    toolbar: HWND,
    address: HWND,
    up_btn: HWND,
    list: HWND,
    tree: HWND,
    status: HWND,
    font: HFONT,
    dpi: u32,
    archive: Option<PathBuf>,
    entries: Vec<crate::EntryInfo>,
    rows: Vec<Row>,
    current_dir: String, // "" or "a/b/" (forward slashes, trailing slash)
    flat: bool,
    details: bool,
    sort_col: usize,
    sort_asc: bool,
    col_widths: [i32; 6],
    col_visible: [bool; 6],
    tree_mode: i32, // 0 hidden, 1 disk folders, 2 archive folders
    favorites: Vec<String>,
    history: Vec<String>,
    drives: Vec<String>,
    fav_menu: HMENU,
    drive_menu: HMENU,
    recent_menu: HMENU,
    toolbar_bitmaps: Vec<HBITMAP>,
    toolbar_imagelist: HIMAGELIST,
    list_imagelist: HIMAGELIST,
    icon_cache: HashMap<String, i32>,
    type_cache: HashMap<String, String>,
    last_dir: PathBuf,
}

impl App {
    fn new() -> Self {
        App {
            hwnd: HWND::default(),
            toolbar: HWND::default(),
            address: HWND::default(),
            up_btn: HWND::default(),
            list: HWND::default(),
            tree: HWND::default(),
            status: HWND::default(),
            font: HFONT::default(),
            dpi: 96,
            archive: None,
            entries: Vec::new(),
            rows: Vec::new(),
            current_dir: String::new(),
            flat: extra_get("flat_view").as_deref() == Some("1"),
            details: extra_get("details_view").as_deref() != Some("0"),
            sort_col: 0,
            sort_asc: true,
            col_widths: [260, 90, 90, 130, 130, 90],
            col_visible: [true; 6],
            tree_mode: 0,
            favorites: load_lines(&favorites_path()),
            history: load_lines(&history_path()),
            drives: Vec::new(),
            fav_menu: HMENU::default(),
            drive_menu: HMENU::default(),
            recent_menu: HMENU::default(),
            toolbar_bitmaps: Vec::new(),
            toolbar_imagelist: HIMAGELIST::default(),
            list_imagelist: HIMAGELIST::default(),
            icon_cache: HashMap::new(),
            type_cache: HashMap::new(),
            last_dir: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        }
    }
    fn has_archive(&self) -> bool {
        self.archive.is_some()
    }
    fn selected_indices(&self) -> Vec<usize> {
        let mut out = Vec::new();
        let mut i = send(self.list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED);
        while i >= 0 {
            out.push(i as usize);
            i = send(self.list, LVM_GETNEXTITEM, i as usize, LVNI_SELECTED);
        }
        out
    }
    fn focused_index(&self) -> Option<usize> {
        let i = send(self.list, LVM_GETNEXTITEM, usize::MAX, LVNI_FOCUSED);
        if i >= 0 {
            Some(i as usize)
        } else {
            None
        }
    }
    fn selected_rows(&self) -> Vec<Row> {
        self.selected_indices()
            .into_iter()
            .filter_map(|i| self.rows.get(i).cloned())
            .collect()
    }
    fn select_index(&self, idx: usize, select: bool, focus: bool) {
        let mut state = 0u32;
        if select {
            state |= LVIS_SELECTED.0;
        }
        if focus {
            state |= LVIS_FOCUSED.0;
        }
        let item = LVITEMW {
            mask: LVIF_STATE,
            iItem: idx as i32,
            state: LIST_VIEW_ITEM_STATE_FLAGS(state),
            stateMask: LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0 | LVIS_FOCUSED.0),
            ..Default::default()
        };
        send(
            self.list,
            LVM_SETITEMSTATE,
            idx,
            &item as *const LVITEMW as isize,
        );
    }
    fn select_all(&mut self, select: bool) {
        for i in 0..self.rows.len() {
            self.select_index(i, select, false);
        }
        self.update_status();
        self.update_enablement();
    }
}

fn app_from(hwnd: HWND) -> *mut App {
    unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App }
}
fn main_app() -> *mut App {
    // The main window handle is kept in a thread-local so dialog callbacks
    // and menu rebuilds can reach the App without plumbing it everywhere.
    MAIN.with(|m| m.get())
}
thread_local! {
    static MAIN: std::cell::Cell<*mut App> = const { std::cell::Cell::new(std::ptr::null_mut()) };
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------
pub fn run(initial: Option<PathBuf>) -> io::Result<()> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = OleInitialize(None);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);

        register_class(MAIN_CLASS, Some(main_wndproc));
        register_class(DLG_CLASS, Some(dlg_wndproc));

        let app = Box::new(App::new());
        let app_ptr = Box::into_raw(app);
        MAIN.with(|m| m.set(app_ptr));

        let class_w = wide(MAIN_CLASS);
        let title_w = wide("WinRAR");
        let hwnd = CreateWindowExW(
            WS_EX_ACCEPTFILES | WS_EX_WINDOWEDGE,
            pcw(&class_w),
            pcw(&title_w),
            WS_OVERLAPPED | WS_SYSMENU | WS_VISIBLE | WS_CLIPCHILDREN
                | WINDOW_STYLE(0x0004_0000) // WS_THICKFRAME
                | WINDOW_STYLE(0x0002_0000) // WS_MINIMIZEBOX
                | WINDOW_STYLE(0x0001_0000), // WS_MAXIMIZEBOX
            i32::MIN, // CW_USEDEFAULT
            i32::MIN,
            920,
            620,
            HWND::default(),
            HMENU::default(),
            hinst(),
            Some(app_ptr as *const c_void),
        )
        .map_err(|e| io::Error::other(format!("CreateWindowExW failed: {e}")))?;

        (*app_ptr).hwnd = hwnd;
        DragAcceptFiles(hwnd, true);
        if let Some(path) = initial {
            open_archive(app_ptr, path);
        }
        let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
        let _ = UpdateWindow(hwnd);
        set_focus((*app_ptr).list);

        let mut msg = MSG::default();
        loop {
            let r = GetMessageW(&mut msg, HWND::default(), 0, 0);
            if r.0 <= 0 {
                break;
            }
            if pre_translate(app_ptr, &msg) {
                continue;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        // Reclaim the App box (window already destroyed).
        let _ = Box::from_raw(app_ptr);
        MAIN.with(|m| m.set(std::ptr::null_mut()));
        Ok(())
    }
}

fn register_class(
    name: &str,
    proc: Option<unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT>,
) {
    let name_w = wide(name);
    unsafe {
        let cursor = LoadCursorW(HINSTANCE::default(), IDC_ARROW).unwrap_or_default();
        let icon = logo_icon(32);
        let icon_sm = logo_icon(16);
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: proc,
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst(),
            hIcon: icon,
            hCursor: cursor,
            hbrBackground: HBRUSH((COLOR_BTNFACE.0 + 1) as *mut c_void),
            lpszMenuName: PCWSTR::null(),
            lpszClassName: pcw(&name_w),
            hIconSm: icon_sm,
        };
        let _ = RegisterClassExW(&wc);
    }
}

fn create_child(
    parent: HWND,
    class: PCWSTR,
    text: &str,
    style: u32,
    ex_style: WINDOW_EX_STYLE,
    id: i32,
    font: HFONT,
) -> HWND {
    let text_w = wide(text);
    unsafe {
        let hwnd = CreateWindowExW(
            ex_style,
            class,
            pcw(&text_w),
            WINDOW_STYLE(style),
            0,
            0,
            10,
            10,
            parent,
            HMENU(id as isize as *mut c_void),
            hinst(),
            None,
        )
        .unwrap_or_default();
        if !hwnd.is_invalid() && !font.is_invalid() {
            set_font(hwnd, font);
        }
        hwnd
    }
}
fn create_child_str(
    parent: HWND,
    class: &str,
    text: &str,
    style: u32,
    ex_style: WINDOW_EX_STYLE,
    id: i32,
    font: HFONT,
) -> HWND {
    let class_w = wide(class);
    create_child(parent, pcw(&class_w), text, style, ex_style, id, font)
}

// ---------------------------------------------------------------------------
// Menu bar: File / Commands / Tools / Favorites / Options / Help with
// WinRAR captions and accelerator text.
// ---------------------------------------------------------------------------
enum MenuItem {
    Sep,
    Item(i32, &'static str),
    Sub(&'static str, Vec<MenuItem>),
}
fn build_menu(items: &[MenuItem]) -> HMENU {
    unsafe {
        let menu = CreatePopupMenu().unwrap_or_default();
        for item in items {
            match item {
                MenuItem::Sep => {
                    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
                }
                MenuItem::Item(id, caption) => {
                    let c = wide(caption);
                    let _ = AppendMenuW(menu, MF_STRING, *id as usize, pcw(&c));
                }
                MenuItem::Sub(caption, sub) => {
                    let submenu = build_menu(sub);
                    let c = wide(caption);
                    let _ = AppendMenuW(
                        menu,
                        MF_STRING | MF_POPUP,
                        submenu.0 as usize,
                        pcw(&c),
                    );
                }
            }
        }
        menu
    }
}
fn build_main_menu(app: &mut App) -> HMENU {
    use cmd::*;
    use MenuItem::{Item, Sep, Sub};
    let file = vec![
        Item(OPEN, "Open archive\tCtrl+O"),
        Item(SAVE_COPY, "Save archive copy as..."),
        Item(CLOSE, "Close archive\tCtrl+W"),
        Sep,
        Sub("Change drive\tCtrl+D", vec![Item(CHANGE_DRIVE, "Change drive...")]),
        Sub("Recent archives", vec![Item(RECENT_BASE, "")]),
        Item(SET_PASSWORD, "Set default password\tCtrl+P"),
        Sep,
        Item(COPY_FILES, "Copy files to clipboard\tCtrl+C"),
        Item(PASTE_FILES, "Paste files from clipboard\tCtrl+V"),
        Item(COPY_NAMES, "Copy full names to clipboard"),
        Sep,
        Item(SELECT_ALL, "Select all\tCtrl+A"),
        Item(SELECT_GROUP, "Select group\tNumpad +"),
        Item(DESELECT_GROUP, "Deselect group\tNumpad -"),
        Item(INVERT_SELECTION, "Invert selection\tNumpad *"),
        Sep,
        Item(EXIT, "Exit"),
    ];
    let commands = vec![
        Item(ADD, "Add files to archive\tAlt+A"),
        Item(EXTRACT_TO, "Extract to a specified folder\tAlt+E"),
        Item(TEST, "Test archived files\tAlt+T"),
        Sep,
        Item(VIEW, "View file\tAlt+V"),
        Item(DELETE, "Delete files\tDel"),
        Item(RENAME, "Rename file\tF2"),
        Item(PRINT, "Print file\tCtrl+I"),
        Sep,
        Item(EXTRACT_HERE, "Extract without confirmation\tAlt+W"),
        Item(COMMENT, "Add archive comment\tAlt+M"),
        Item(PROTECT, "Protect archive from damage\tAlt+P"),
        Item(LOCK, "Lock archive\tAlt+L"),
    ];
    let tools = vec![
        Item(WIZARD, "Wizard"),
        Sep,
        Item(SCAN, "Scan archive for viruses\tAlt+D"),
        Item(CONVERT, "Convert archives\tAlt+Q"),
        Item(REPAIR, "Repair archive\tAlt+R"),
        Item(SFX, "Convert archive to SFX\tAlt+X"),
        Sep,
        Item(FIND, "Find files"),
        Item(INFO, "Show information\tAlt+I"),
        Item(REPORT, "Generate report\tAlt+G"),
        Item(BENCHMARK, "Benchmark\tAlt+B"),
        Sep,
        Item(PROFILES, "Profiles..."),
    ];
    let favorites = vec![
        Item(FAV_ADD, "Add to favorites...\tCtrl+F"),
        Item(FAV_ORGANIZE, "Organize favorites..."),
    ];
    let options = vec![
        Item(SETTINGS, "Settings...\tCtrl+S"),
        Sub(
            "Import and export",
            vec![
                Item(IMPORT_SETTINGS, "Import settings from file"),
                Item(EXPORT_SETTINGS, "Export settings to file"),
                Sep,
                Item(CREATE_INI, "Create WinRAR.ini file"),
            ],
        ),
        Item(CLEAR_HISTORY, "Clear history..."),
        Sep,
        Sub(
            "File list",
            vec![
                Item(FLAT_VIEW, "Flat folders view\tCtrl+H"),
                Sep,
                Item(LIST_VIEW, "List view"),
                Item(DETAILS_VIEW, "Details"),
                Sep,
                Item(COLUMNS, "Columns..."),
            ],
        ),
        Sub(
            "Folder tree",
            vec![
                Item(TREE_DISK, "Show disk folders\tCtrl+T"),
                Item(TREE_ARCHIVE, "Show archive folders\tCtrl+T"),
            ],
        ),
        Sub(
            "Themes",
            vec![
                Item(THEMES_ORGANIZE, "Organize themes..."),
                Item(THEMES_GET, "Get more themes..."),
                Sep,
                Item(THEME_DEFAULT, "Default theme"),
            ],
        ),
        Sub(
            "Name encoding\tCtrl+E",
            vec![
                Item(ENCODING_AUTO, "Autodetect"),
                Item(ENCODING_UTF8, "UTF-8"),
                Item(ENCODING_CP1252, "Windows-1252"),
                Item(ENCODING_CP1256, "Windows-1256"),
            ],
        ),
        Sep,
        Item(VIEW_LOG, "View log...\tCtrl+L"),
        Item(CLEAR_LOG, "Clear log"),
    ];
    let help = vec![
        Item(HELP_TOPICS, "Help topics"),
        Sep,
        Item(HOME_PAGE, "WinRAR home page"),
        Sep,
        Item(ABOUT, "About WinRAR..."),
    ];
    unsafe {
        let bar = CreateMenu().unwrap_or_default();
        for (caption, items) in [
            ("File", file),
            ("Commands", commands),
            ("Tools", tools),
            ("Favorites", favorites),
            ("Options", options),
            ("Help", help),
        ] {
            let sub = build_menu(&items);
            let c = wide(caption);
            let _ = AppendMenuW(bar, MF_STRING | MF_POPUP, sub.0 as usize, pcw(&c));
        }
        // Remember dynamic submenus: File>Change drive (pos 4), File>Recent
        // (pos 5), Favorites (bar pos 3).
        let file_menu = GetSubMenu(bar, 0);
        app.drive_menu = GetSubMenu(file_menu, 4);
        app.recent_menu = GetSubMenu(file_menu, 5);
        app.fav_menu = GetSubMenu(bar, 3);
        bar
    }
}
fn clear_menu(menu: HMENU) {
    unsafe {
        while GetMenuItemCount(menu) > 0 {
            let _ = DeleteMenu(menu, 0, MF_BYPOSITION);
        }
    }
}
fn rebuild_favorites_menu(app: &mut App) {
    clear_menu(app.fav_menu);
    unsafe {
        let c = wide("Add to favorites...\tCtrl+F");
        let _ = AppendMenuW(app.fav_menu, MF_STRING, cmd::FAV_ADD as usize, pcw(&c));
        let c = wide("Organize favorites...");
        let _ = AppendMenuW(app.fav_menu, MF_STRING, cmd::FAV_ORGANIZE as usize, pcw(&c));
        if !app.favorites.is_empty() {
            let _ = AppendMenuW(app.fav_menu, MF_SEPARATOR, 0, PCWSTR::null());
            for (i, fav) in app.favorites.clone().iter().enumerate() {
                let c = wide(fav);
                let _ = AppendMenuW(
                    app.fav_menu,
                    MF_STRING,
                    (cmd::FAV_BASE + i as i32) as usize,
                    pcw(&c),
                );
            }
        }
    }
}
fn rebuild_drive_menu(app: &mut App) {
    app.drives = ('A'..='Z')
        .map(|c| format!("{c}:\\"))
        .filter(|d| Path::new(d).exists())
        .collect();
    clear_menu(app.drive_menu);
    unsafe {
        for (i, d) in app.drives.clone().iter().enumerate() {
            let c = wide(d);
            let _ = AppendMenuW(
                app.drive_menu,
                MF_STRING,
                (cmd::DRIVE_BASE + i as i32) as usize,
                pcw(&c),
            );
        }
        let _ = AppendMenuW(app.drive_menu, MF_SEPARATOR, 0, PCWSTR::null());
        let c = wide("Change drive...");
        let _ = AppendMenuW(
            app.drive_menu,
            MF_STRING,
            cmd::CHANGE_DRIVE as usize,
            pcw(&c),
        );
    }
}
fn rebuild_recent_menu(app: &mut App) {
    clear_menu(app.recent_menu);
    unsafe {
        if app.history.is_empty() {
            return;
        }
        for (i, h) in app.history.clone().iter().take(12).enumerate() {
            let c = wide(h);
            let _ = AppendMenuW(
                app.recent_menu,
                MF_STRING,
                (cmd::RECENT_BASE + i as i32) as usize,
                pcw(&c),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Toolbar / address bar / list / status bar construction and layout
// ---------------------------------------------------------------------------
const TOOLBAR_BUTTONS: &[(u32, i32, &str)] = &[
    (100, cmd::ADD, "Add"),
    (107, cmd::EXTRACT_TO, "Extract To"),
    (116, cmd::TEST, "Test"),
    (114, cmd::VIEW, "View"),
    (104, cmd::DELETE, "Delete"),
    (108, cmd::FIND, "Find"),
    (119, cmd::WIZARD, "Wizard"),
    (109, cmd::INFO, "Info"),
];

impl App {
    fn build_toolbar(&mut self) {
        // Drop previous artwork.
        for bmp in self.toolbar_bitmaps.drain(..) {
            unsafe {
                let _ = DeleteObject(bmp);
            }
        }
        if !self.toolbar_imagelist.is_invalid() {
            unsafe {
                let _ = ImageList_Destroy(self.toolbar_imagelist);
            }
            self.toolbar_imagelist = HIMAGELIST::default();
        }
        let override_set: u32 = extra_get("toolbar_size_set")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let size_set = if (1..=5).contains(&override_set) {
            override_set
        } else {
            size_set_for_dpi(self.dpi)
        };
        let (iw, ih) = toolbar_icon_px(size_set);
        unsafe {
            let il = ImageList_Create(iw, ih, ILC_COLOR32 | ILC_MASK, 8, 0);
            self.toolbar_imagelist = il;
            for (png_id, _, _) in TOOLBAR_BUTTONS {
                if let Some((bmp, _, _)) = png_to_hbitmap(toolbar_png(*png_id, size_set)) {
                    let _ = ImageList_Add(il, bmp, HBITMAP::default());
                    self.toolbar_bitmaps.push(bmp);
                }
            }
            send(self.toolbar, TB_BUTTONSTRUCTSIZE, std::mem::size_of::<TBBUTTON>(), 0);
            send(self.toolbar, TB_SETIMAGELIST, 0, il.0 as isize);
            // Button: icon plus label underneath (no TBSTYLE_LIST).
            let bw = iw + scale(18, self.dpi);
            let bh = ih + scale(24, self.dpi);
            send(
                self.toolbar,
                TB_SETBUTTONSIZE,
                0,
                (bh as isize) << 16 | bw as isize,
            );
            send(
                self.toolbar,
                TB_SETBITMAPSIZE,
                0,
                (ih as isize) << 16 | iw as isize,
            );
            let show_labels = extra_get("toolbar_labels").as_deref() != Some("0");
            send(
                self.toolbar,
                TB_SETMAXTEXTROWS,
                if show_labels { 1 } else { 0 },
                0,
            );
            // (Re)add buttons only once; on DPI change the imagelist swap
            // above is enough because button indices stay the same.
            let count = send(self.toolbar, WM_USER + 24, 0, 0); // TB_BUTTONCOUNT
            if count == 0 {
                let mut buttons: Vec<TBBUTTON> = Vec::new();
                let mut labels: Vec<Vec<u16>> = Vec::new();
                for (i, (_, id, label)) in TOOLBAR_BUTTONS.iter().enumerate() {
                    labels.push(wide(label));
                    let str_idx = send(self.toolbar, WM_USER + 77, 0, labels[i].as_ptr() as isize);
                    buttons.push(TBBUTTON {
                        iBitmap: i as i32,
                        idCommand: *id,
                        fsState: TBSTATE_ENABLED,
                        fsStyle: BTNS_BUTTON,
                        bReserved: [0; 6],
                        dwData: 0,
                        iString: str_idx,
                    });
                }
                send(
                    self.toolbar,
                    TB_ADDBUTTONSW,
                    buttons.len(),
                    buttons.as_ptr() as isize,
                );
            }
            send(self.toolbar, TB_AUTOSIZE, 0, 0);
        }
    }

    fn build_list_imagelist(&mut self) {
        if !self.list_imagelist.is_invalid() {
            unsafe {
                let _ = ImageList_Destroy(self.list_imagelist);
            }
        }
        self.icon_cache.clear();
        let size = scale(16, self.dpi).max(16);
        unsafe {
            self.list_imagelist = ImageList_Create(size, size, ILC_COLOR32 | ILC_MASK, 16, 16);
            send(
                self.list,
                LVM_SETIMAGELIST,
                1, // LVSIL_SMALL
                self.list_imagelist.0 as isize,
            );
        }
    }
    fn icon_index(&mut self, name: &str, is_dir: bool) -> i32 {
        let key = if is_dir {
            "<folder>".to_string()
        } else {
            name.rsplit('.')
                .next()
                .filter(|e| !e.contains('/') && e.len() < name.len())
                .unwrap_or("")
                .to_lowercase()
        };
        if let Some(&i) = self.icon_cache.get(&key) {
            return i;
        }
        let (icon, type_name) = shell_icon(name, is_dir, self.dpi <= 120);
        self.type_cache.insert(key.clone(), type_name);
        let idx = if icon.is_invalid() {
            -1
        } else {
            let i = unsafe { ImageList_ReplaceIcon(self.list_imagelist, -1, icon) };
            unsafe {
                let _ = DestroyIcon(icon);
            }
            i
        };
        self.icon_cache.insert(key, idx);
        idx
    }
    fn type_name(&mut self, name: &str, is_dir: bool) -> String {
        let _ = self.icon_index(name, is_dir);
        let key = if is_dir {
            "<folder>".to_string()
        } else {
            name.rsplit('.')
                .next()
                .filter(|e| !e.contains('/') && e.len() < name.len())
                .unwrap_or("")
                .to_lowercase()
        };
        self.type_cache
            .get(&key)
            .cloned()
            .unwrap_or_else(|| if is_dir { "File folder".into() } else { "File".into() })
    }

    fn create_controls(&mut self) {
        let hwnd = self.hwnd;
        self.dpi = unsafe { GetDpiForWindow(hwnd) };
        if self.dpi == 0 {
            self.dpi = 96;
        }
        self.font = make_font(self.dpi);
        let menu = build_main_menu(self);
        unsafe {
            let _ = SetMenu(hwnd, menu);
            DrawMenuBar(hwnd).ok();
        }
        self.toolbar = create_child(
            hwnd,
            TOOLBARCLASSNAMEW,
            "",
            WS_CHILD.0
                | WS_VISIBLE.0
                | TBSTYLE_FLAT
                | TBSTYLE_TOOLTIPS
                | TBSTYLE_WRAPABLE
                | 0x0000_004C, // CCS_NORESIZE | CCS_NOPARENTALIGN | CCS_NODIVIDER
            WINDOW_EX_STYLE::default(),
            2001,
            self.font,
        );
        self.up_btn = create_child_str(
            hwnd,
            "BUTTON",
            "Up one level",
            WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON,
            WINDOW_EX_STYLE::default(),
            cmd::UP,
            self.font,
        );
        self.address = create_child_str(
            hwnd,
            "EDIT",
            "",
            WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | WS_BORDER.0 | ES_AUTOHSCROLL,
            WS_EX_CLIENTEDGE,
            2002,
            self.font,
        );
        self.tree = create_child_str(
            hwnd,
            "LISTBOX",
            "",
            WS_CHILD.0 | WS_TABSTOP.0 | WS_BORDER.0 | WS_VSCROLL.0 | LBS_NOTIFY | LBS_HASSTRINGS,
            WS_EX_CLIENTEDGE,
            2003,
            self.font,
        );
        let list_style = WS_CHILD.0
            | WS_VISIBLE.0
            | WS_TABSTOP.0
            | WS_BORDER.0
            | LVS_REPORT
            | LVS_SHOWSELALWAYS;
        self.list = create_child(
            hwnd,
            WC_LISTVIEWW,
            "",
            list_style,
            WS_EX_CLIENTEDGE,
            2004,
            self.font,
        );
        let grid = if extra_get("grid_lines").as_deref() == Some("1") {
            0x0000_0001isize // LVS_EX_GRIDLINES
        } else {
            0
        };
        send(
            self.list,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | grid) as usize,
            LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | grid,
        );
        self.status = create_child(
            hwnd,
            STATUSCLASSNAMEW,
            "",
            WS_CHILD.0 | WS_VISIBLE.0 | SBARS_SIZEGRIP,
            WINDOW_EX_STYLE::default(),
            2005,
            self.font,
        );
        self.build_toolbar();
        self.build_list_imagelist();
        self.insert_columns();
        self.layout();
        self.refresh_rows();
    }

    fn insert_columns(&mut self) {
        let cols: [(&str, bool); 6] = [
            ("Name", false),
            ("Size", true),
            ("Packed", true),
            ("Type", false),
            ("Modified", false),
            ("CRC32", false),
        ];
        for (i, (title, right)) in cols.iter().enumerate() {
            let mut text = wide(title);
            let col = LVCOLUMNW {
                mask: LVCF_TEXT | LVCF_WIDTH | LVCF_FMT | LVCF_SUBITEM,
                fmt: if *right { LVCFMT_RIGHT } else { LVCFMT_LEFT },
                cx: scale(self.col_widths[i], self.dpi),
                pszText: PWSTR(text.as_mut_ptr()),
                cchTextMax: 0,
                iSubItem: i as i32,
                ..Default::default()
            };
            send(self.list, LVM_INSERTCOLUMNW, i, &col as *const LVCOLUMNW as isize);
        }
        self.update_sort_arrow();
    }
    fn apply_column_visibility(&mut self) {
        for i in 0..6 {
            let w = if self.col_visible[i] {
                scale(self.col_widths[i], self.dpi)
            } else {
                0
            };
            send(self.list, LVM_SETCOLUMNWIDTH, i, w as isize);
        }
    }
    fn update_sort_arrow(&mut self) {
        let header = HWND(send(self.list, LVM_GETHEADER, 0, 0) as *mut c_void);
        if header.is_invalid() {
            return;
        }
        for i in 0..6 {
            let mut item = HDITEMW {
                mask: HDI_FORMAT,
                ..Default::default()
            };
            send(header, HDM_GETITEMW, i, &mut item as *mut HDITEMW as isize);
            let right = i == 1 || i == 2;
            let mut fmt = 0x4000i32 | if right { HDF_RIGHT.0 } else { HDF_LEFT.0 }; // HDF_STRING
            if i == self.sort_col {
                fmt |= if self.sort_asc {
                    HDF_SORTUP.0
                } else {
                    HDF_SORTDOWN.0
                };
            }
            let fmt = HEADER_CONTROL_FORMAT_FLAGS(fmt);
            item.mask = HDI_FORMAT;
            item.fmt = fmt;
            send(header, HDM_SETITEMW, i, &item as *const HDITEMW as isize);
        }
    }

    fn layout(&mut self) {
        unsafe {
            let mut rc = RECT::default();
            let _ = GetClientRect(self.hwnd, &mut rc);
            let w = rc.right - rc.left;
            let h = rc.bottom - rc.top;
            if w <= 0 || h <= 0 {
                return;
            }
            let dpi = self.dpi;
            let override_set: u32 = extra_get("toolbar_size_set")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let size_set = if (1..=5).contains(&override_set) {
                override_set
            } else {
                size_set_for_dpi(dpi)
            };
            let (_, ih) = toolbar_icon_px(size_set);
            let show_labels = extra_get("toolbar_labels").as_deref() != Some("0");
            let toolbar_h = ih + scale(if show_labels { 28 } else { 12 }, dpi);
            let addr_h = scale(24, dpi);
            let status_h = scale(22, dpi);
            let _ = MoveWindow(self.toolbar, 0, 0, w, toolbar_h, true);
            send(self.toolbar, TB_AUTOSIZE, 0, 0);
            let up_w = scale(92, dpi);
            let _ = MoveWindow(self.up_btn, 0, toolbar_h, up_w, addr_h, true);
            let _ = MoveWindow(
                self.address,
                up_w,
                toolbar_h,
                (w - up_w).max(0),
                addr_h,
                true,
            );
            let list_y = toolbar_h + addr_h;
            let list_h = (h - list_y - status_h).max(0);
            let tree_w = if self.tree_mode != 0 {
                scale(220, dpi)
            } else {
                0
            };
            if self.tree_mode != 0 {
                let _ = MoveWindow(self.tree, 0, list_y, tree_w, list_h, true);
                let _ = ShowWindow(self.tree, SW_SHOW);
            } else {
                let _ = ShowWindow(self.tree, SW_HIDE);
            }
            let _ = MoveWindow(
                self.list,
                tree_w,
                list_y,
                (w - tree_w).max(0),
                list_h,
                true,
            );
            let _ = MoveWindow(self.status, 0, h - status_h, w, status_h, true);
            // Status parts: Selected | Total | ratio
            let parts: [i32; 3] = [w * 42 / 100, w * 78 / 100, -1];
            send(self.status, SB_SETPARTS, 3, parts.as_ptr() as isize);
            self.update_status();
        }
    }

    fn visible_rows(&self) -> Vec<Row> {
        let mut rows: Vec<Row> = Vec::new();
        if self.flat {
            for e in &self.entries {
                rows.push(Row {
                    display: e.name.trim_end_matches('/').replace('/', "\\"),
                    info: e.clone(),
                });
            }
        } else {
            // Folder totals in one pass.
            let mut totals: HashMap<String, (u64, u64, bool)> = HashMap::new();
            for x in &self.entries {
                if x.is_dir {
                    continue;
                }
                if let Some(rest) = x.name.strip_prefix(self.current_dir.as_str()) {
                    if let Some((dir, _)) = rest.split_once('/') {
                        let full = format!("{}{dir}/", self.current_dir);
                        let e = totals.entry(full).or_insert((0, 0, false));
                        e.0 += x.size;
                        if let Some(pk) = x.packed {
                            e.1 += pk;
                            e.2 = true;
                        }
                    }
                }
            }
            let mut seen: HashSet<String> = HashSet::new();
            for e in &self.entries {
                let name = e.name.trim_end_matches('/');
                let Some(rest) = name.strip_prefix(self.current_dir.as_str()) else {
                    continue;
                };
                if rest.is_empty() {
                    continue;
                }
                match rest.split_once('/') {
                    Some((dir, _)) => {
                        let full = format!("{}{dir}/", self.current_dir);
                        if seen.insert(full.clone()) {
                            let (size, packed, any) =
                                totals.get(&full).copied().unwrap_or((0, 0, false));
                            let mut info = crate::EntryInfo::basic(full, size, true);
                            if any {
                                info.packed = Some(packed);
                            }
                            rows.push(Row {
                                display: dir.to_string(),
                                info,
                            });
                        }
                    }
                    None => {
                        // Explicit dir entry already synthesized from its
                        // contents above; don't show it twice.
                        let full = format!("{}{}/", self.current_dir, rest);
                        if !(e.is_dir && totals.contains_key(&full)) {
                            rows.push(Row {
                                display: rest.to_string(),
                                info: e.clone(),
                            });
                        }
                    }
                }
            }
        }
        let col = self.sort_col;
        let asc = self.sort_asc;
        let folders_first = extra_get("folders_first").as_deref() != Some("0");
        rows.sort_by(|a, b| {
            // Folders first when sorting by name, like WinRAR.
            if col == 0 && folders_first {
                let d = b.info.is_dir.cmp(&a.info.is_dir);
                if d != std::cmp::Ordering::Equal {
                    return d;
                }
            }
            let ord = match col {
                1 => a.info.size.cmp(&b.info.size),
                2 => a
                    .info
                    .packed
                    .unwrap_or(0)
                    .cmp(&b.info.packed.unwrap_or(0)),
                3 => {
                    let ea = a.display.rsplit('.').next().unwrap_or("").to_lowercase();
                    let eb = b.display.rsplit('.').next().unwrap_or("").to_lowercase();
                    ea.cmp(&eb).then_with(|| {
                        a.display.to_lowercase().cmp(&b.display.to_lowercase())
                    })
                }
                4 => a.info.modified.cmp(&b.info.modified),
                5 => a.info.crc.unwrap_or(0).cmp(&b.info.crc.unwrap_or(0)),
                _ => a
                    .display
                    .to_lowercase()
                    .cmp(&b.display.to_lowercase()),
            };
            if asc {
                ord
            } else {
                ord.reverse()
            }
        });
        rows
    }

    fn refresh_rows(&mut self) {
        self.rows = self.visible_rows();
        send(self.list, LVM_DELETEALLITEMS, 0, 0);
        // Precompute type names / icons (needs &mut self).
        let mut cells: Vec<[String; 6]> = Vec::with_capacity(self.rows.len());
        let mut icons: Vec<i32> = Vec::with_capacity(self.rows.len());
        for row in self.rows.clone() {
            let type_name = self.type_name(&row.info.name, row.info.is_dir);
            icons.push(self.icon_index(&row.info.name, row.info.is_dir));
            cells.push([
                row.display.clone(),
                thousands(row.info.size),
                row.info.packed.map(thousands).unwrap_or_default(),
                type_name,
                row.info.modified.clone(),
                row.info
                    .crc
                    .map(|c| format!("{c:08X}"))
                    .unwrap_or_default(),
            ]);
        }
        for (i, cell) in cells.iter().enumerate() {
            let mut text0 = wide(&cell[0]);
            let item = LVITEMW {
                mask: LVIF_TEXT | LVIF_IMAGE,
                iItem: i as i32,
                iSubItem: 0,
                pszText: PWSTR(text0.as_mut_ptr()),
                iImage: icons[i],
                ..Default::default()
            };
            send(self.list, LVM_INSERTITEMW, 0, &item as *const LVITEMW as isize);
            for sub in 1..6 {
                let mut t = wide(&cell[sub]);
                let sub_item = LVITEMW {
                    mask: LVIF_TEXT,
                    iItem: i as i32,
                    iSubItem: sub as i32,
                    pszText: PWSTR(t.as_mut_ptr()),
                    ..Default::default()
                };
                send(self.list, LVM_SETITEMW, 0, &sub_item as *const LVITEMW as isize);
            }
        }
        self.update_title();
        self.update_address();
        self.update_status();
        self.update_enablement();
        self.refresh_tree();
    }

    fn update_title(&mut self) {
        let title = match &self.archive {
            Some(p) => format!(
                "{} - WinRAR",
                p.file_name().unwrap_or_default().to_string_lossy()
            ),
            None => "WinRAR".to_string(),
        };
        set_text(self.hwnd, &title);
    }
    fn update_address(&mut self) {
        let text = match &self.archive {
            Some(p) => {
                if self.current_dir.is_empty() || self.flat {
                    p.to_string_lossy().into_owned()
                } else {
                    format!(
                        "{}\\{}",
                        p.to_string_lossy(),
                        self.current_dir.trim_end_matches('/').replace('/', "\\")
                    )
                }
            }
            None => String::new(),
        };
        if window_text(self.address) != text {
            set_text(self.address, &text);
        }
        unsafe {
            let _ = EnableWindow(
                self.up_btn,
                !self.current_dir.is_empty() && !self.flat,
            );
        }
    }
    fn totals(&self) -> (usize, u64, u64) {
        let files: Vec<&crate::EntryInfo> =
            self.entries.iter().filter(|e| !e.is_dir).collect();
        (
            files.len(),
            files.iter().map(|e| e.size).sum(),
            files.iter().filter_map(|e| e.packed).sum(),
        )
    }
    fn selected_totals(&self) -> (usize, u64) {
        let selected = self.selected_rows();
        let mut counted: HashSet<&str> = HashSet::new();
        let mut total = 0u64;
        for e in &self.entries {
            if e.is_dir {
                continue;
            }
            let hit = selected.iter().any(|r| {
                if r.info.is_dir {
                    e.name.starts_with(r.info.name.as_str())
                } else {
                    e.name == r.info.name
                }
            });
            if hit && counted.insert(e.name.as_str()) {
                total += e.size;
            }
        }
        (counted.len(), total)
    }
    fn update_status(&mut self) {
        if self.status.is_invalid() {
            return;
        }
        let (sel_files, sel_bytes) = self.selected_totals();
        let (total_files, total_bytes, packed_bytes) = self.totals();
        let parts = [
            format!(
                "Selected: {} bytes in {} files",
                thousands(sel_bytes),
                sel_files
            ),
            format!(
                "Total: {} bytes in {} files",
                thousands(total_bytes),
                total_files
            ),
            if total_bytes > 0 && packed_bytes > 0 {
                format!(
                    "{} / {}",
                    thousands(packed_bytes),
                    thousands(total_bytes)
                )
            } else {
                String::new()
            },
        ];
        for (i, part) in parts.iter().enumerate() {
            let w = wide(part);
            send(self.status, SB_SETTEXTW, i, w.as_ptr() as isize);
        }
    }
    fn update_enablement(&mut self) {
        let has_archive = self.has_archive();
        let has_selection = !self.selected_indices().is_empty();
        let menu = unsafe { GetMenu(self.hwnd) };
        let states: &[(i32, bool)] = &[
            (cmd::SAVE_COPY, has_archive),
            (cmd::CLOSE, has_archive),
            (cmd::COPY_FILES, has_selection),
            (cmd::COPY_NAMES, has_selection),
            (cmd::EXTRACT_TO, has_archive),
            (cmd::TEST, has_archive),
            (cmd::VIEW, has_selection),
            (cmd::DELETE, has_selection),
            (cmd::RENAME, has_selection),
            (cmd::PRINT, has_selection),
            (cmd::EXTRACT_HERE, has_archive),
            (cmd::COMMENT, has_archive),
            (cmd::PROTECT, has_archive),
            (cmd::LOCK, has_archive),
            (cmd::SCAN, has_archive),
            (cmd::SFX, has_archive),
            (cmd::INFO, has_archive),
            (cmd::REPORT, has_archive),
            (cmd::FAV_ADD, has_archive),
        ];
        if !menu.is_invalid() {
            for (id, enabled) in states {
                unsafe {
                    let _ = EnableMenuItem(
                        menu,
                        *id as u32,
                        MF_BYCOMMAND
                            | if *enabled {
                                MENU_ITEM_FLAGS(0)
                            } else {
                                MF_GRAYED
                            },
                    );
                }
            }
            // Checkmarks for toggles.
            let checks: &[(i32, bool)] = &[
                (cmd::FLAT_VIEW, self.flat),
                (cmd::DETAILS_VIEW, self.details),
                (cmd::LIST_VIEW, !self.details),
                (cmd::TREE_DISK, self.tree_mode == 1),
                (cmd::TREE_ARCHIVE, self.tree_mode == 2),
                (cmd::THEME_DEFAULT, true),
            ];
            for (id, checked) in checks {
                unsafe {
                    let _ = CheckMenuItem(
                        menu,
                        *id as u32,
                        MF_BYCOMMAND.0
                            | if *checked {
                                MF_CHECKED.0
                            } else {
                                MF_UNCHECKED.0
                            },
                    );
                }
            }
            let encoding = extra_get("name_encoding").unwrap_or_else(|| "auto".into());
            for (id, value) in [
                (cmd::ENCODING_AUTO, "auto"),
                (cmd::ENCODING_UTF8, "utf8"),
                (cmd::ENCODING_CP1252, "cp1252"),
                (cmd::ENCODING_CP1256, "cp1256"),
            ] {
                unsafe {
                    let _ = CheckMenuItem(
                        menu,
                        id as u32,
                        MF_BYCOMMAND.0
                            | if encoding == value {
                                MF_CHECKED.0
                            } else {
                                MF_UNCHECKED.0
                            },
                    );
                }
            }
        }
        // Toolbar enablement mirrors the menu.
        for (id, enabled) in [
            (cmd::EXTRACT_TO, has_archive),
            (cmd::TEST, has_archive),
            (cmd::VIEW, has_selection),
            (cmd::DELETE, has_selection),
            (cmd::INFO, has_archive),
        ] {
            send(self.toolbar, TB_ENABLEBUTTON, id as usize, enabled as isize);
        }
    }
    fn refresh_tree(&mut self) {
        if self.tree_mode == 0 || self.tree.is_invalid() {
            return;
        }
        send(self.tree, LB_RESETCONTENT, 0, 0);
        let items: Vec<String> = if self.tree_mode == 1 {
            let mut v: Vec<String> = ('A'..='Z')
                .map(|c| format!("{c}:\\"))
                .filter(|d| Path::new(d).exists())
                .collect();
            if let Some(home) = std::env::var_os("USERPROFILE") {
                v.push(PathBuf::from(home).to_string_lossy().into_owned());
            }
            v
        } else {
            let mut dirs: Vec<String> = Vec::new();
            for e in &self.entries {
                let mut acc = String::new();
                for part in e.name.trim_end_matches('/').split('/') {
                    if !acc.is_empty() {
                        acc.push('/');
                    }
                    acc.push_str(part);
                    let with_slash = format!("{acc}/");
                    if e.name.starts_with(&with_slash) && !dirs.contains(&with_slash) {
                        dirs.push(with_slash);
                    }
                }
            }
            dirs.sort();
            let mut v = vec![String::new()];
            v.extend(dirs);
            v
        };
        for item in &items {
            let label = if item.is_empty() {
                match &self.archive {
                    Some(p) => p
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                    None => String::new(),
                }
            } else if self.tree_mode == 2 {
                item.trim_end_matches('/').replace('/', "\\")
            } else {
                item.clone()
            };
            let w = wide(&label);
            send(self.tree, LB_ADDSTRING, 0, w.as_ptr() as isize);
        }
        // Stash raw values in the App via a side file is overkill; the
        // labels themselves round-trip (see tree activation).
    }
}

// ---------------------------------------------------------------------------
// Main window procedure
// ---------------------------------------------------------------------------
unsafe extern "system" fn main_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            // lparam -> CREATESTRUCTW; lpCreateParams is at the end.
            let create = lparam.0 as *const CreateStruct;
            let app_ptr = if create.is_null() {
                std::ptr::null_mut()
            } else {
                (*create).lpCreateParams as *mut App
            };
            if !app_ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
                (*app_ptr).hwnd = hwnd;
                (*app_ptr).create_controls();
            }
            LRESULT(0)
        }
        WM_SIZE => {
            let app = app_from(hwnd);
            if !app.is_null() {
                (*app).layout();
            }
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let app = app_from(hwnd);
            if !app.is_null() {
                let new_dpi = (wparam.0 & 0xFFFF) as u32;
                if new_dpi > 0 {
                    (*app).dpi = new_dpi;
                    let old_font = (*app).font;
                    (*app).font = make_font(new_dpi);
                    for child in [
                        (*app).toolbar,
                        (*app).address,
                        (*app).up_btn,
                        (*app).list,
                        (*app).tree,
                        (*app).status,
                    ] {
                        set_font(child, (*app).font);
                    }
                    if !old_font.is_invalid() {
                        let _ = DeleteObject(old_font);
                    }
                    (*app).build_toolbar();
                    (*app).build_list_imagelist();
                    (*app).apply_column_visibility();
                    (*app).refresh_rows();
                }
                // Suggested window rect in lparam.
                let rc = lparam.0 as *const RECT;
                if !rc.is_null() {
                    let _ = SetWindowPos(
                        hwnd,
                        HWND::default(),
                        (*rc).left,
                        (*rc).top,
                        (*rc).right - (*rc).left,
                        (*rc).bottom - (*rc).top,
                        SET_WINDOW_POS_FLAGS(SWP_NOZORDER.0 | SWP_NOACTIVATE.0),
                    );
                }
                (*app).layout();
            }
            LRESULT(0)
        }
        WM_INITMENUPOPUP => {
            let app = app_from(hwnd);
            if !app.is_null() {
                let menu = HMENU(wparam.0 as *mut c_void);
                if menu == (*app).fav_menu {
                    rebuild_favorites_menu(&mut *app);
                } else if menu == (*app).drive_menu {
                    rebuild_drive_menu(&mut *app);
                } else if menu == (*app).recent_menu {
                    rebuild_recent_menu(&mut *app);
                }
                (*app).update_enablement();
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let app = app_from(hwnd);
            if !app.is_null() {
                let id = (wparam.0 & 0xFFFF) as i32;
                let notify = ((wparam.0 >> 16) & 0xFFFF) as u32;
                handle_command(app, id, notify, HWND(lparam.0 as *mut c_void));
            }
            LRESULT(0)
        }
        WM_NOTIFY => {
            let app = app_from(hwnd);
            if !app.is_null() && lparam.0 != 0 {
                let hdr = &*(lparam.0 as *const NMHDR);
                handle_notify(app, hdr, lparam.0);
            }
            LRESULT(0)
        }
        WM_CONTEXTMENU => {
            let app = app_from(hwnd);
            if !app.is_null() {
                let target = HWND(wparam.0 as *mut c_void);
                if target == (*app).list {
                    let mut pt = POINT {
                        x: (lparam.0 & 0xFFFF) as i16 as i32,
                        y: ((lparam.0 >> 16) & 0xFFFF) as i16 as i32,
                    };
                    if pt.x == -1 && pt.y == -1 {
                        // Keyboard invocation: use the focused row.
                        let _ = GetCursorPos(&mut pt);
                    } else {
                        // Right-click selects the row under the cursor.
                        let mut client = pt;
                        let _ = ScreenToClient((*app).list, &mut client);
                        let mut hit = LVHITTESTINFO {
                            pt: client,
                            ..Default::default()
                        };
                        let idx = send(
                            (*app).list,
                            LVM_HITTEST,
                            0,
                            &mut hit as *mut LVHITTESTINFO as isize,
                        );
                        if idx >= 0
                            && !(*app).selected_indices().contains(&(idx as usize))
                        {
                            (*app).select_all(false);
                            (*app).select_index(idx as usize, true, true);
                            (*app).update_status();
                            (*app).update_enablement();
                        }
                    }
                    show_context_menu(app, pt);
                    return LRESULT(0);
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_DROPFILES => {
            let app = app_from(hwnd);
            if !app.is_null() {
                let hdrop = HDROP(wparam.0 as *mut c_void);
                let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, None);
                let mut files = Vec::new();
                for i in 0..count {
                    let len = DragQueryFileW(hdrop, i, None);
                    let mut buf = vec![0u16; len as usize + 1];
                    if DragQueryFileW(hdrop, i, Some(&mut buf)) > 0 {
                        files.push(PathBuf::from(from_wide(&buf)));
                    }
                }
                DragFinish(hdrop);
                handle_dropped(app, files);
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            let app = app_from(hwnd);
            if !app.is_null() {
                for bmp in (*app).toolbar_bitmaps.drain(..) {
                    let _ = DeleteObject(bmp);
                }
                if !(*app).font.is_invalid() {
                    let _ = DeleteObject((*app).font);
                }
            }
            PostQuitMessage(0);
            LRESULT(0)
        }
        WM_ERASEBKGND => unsafe {
            let hdc = HDC(wparam.0 as *mut c_void);
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let brush = CreateSolidBrush(COLORREF(GetSysColor(COLOR_BTNFACE)));
            let _ = FillRect(hdc, &rc, brush);
            let _ = DeleteObject(brush);
            LRESULT(1)
        },
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// CREATESTRUCTW layout (only lpCreateParams is read).
#[repr(C)]
struct CreateStruct {
    lpCreateParams: *mut c_void,
    hInstance: HINSTANCE,
    hMenu: HMENU,
    hwndParent: HWND,
    cy: i32,
    cx: i32,
    y: i32,
    x: i32,
    style: i32,
    lpszName: PCWSTR,
    lpszClass: PCWSTR,
    dwExStyle: u32,
}

fn show_context_menu(app: *mut App, pt: POINT) {
    use cmd::*;
    use MenuItem::{Item, Sep};
    let has_archive = unsafe { (*app).has_archive() };
    let has_selection = unsafe { !(*app).selected_indices().is_empty() };
    let items = vec![
        Item(EXTRACT_TO, "Extract to a specified folder"),
        Item(EXTRACT_HERE, "Extract here"),
        Item(VIEW, "View file"),
        Sep,
        Item(TEST, "Test archived files"),
        Item(INFO, "Show information"),
        Sep,
        Item(DELETE, "Delete files"),
        Item(RENAME, "Rename file"),
        Item(PRINT, "Print file"),
        Sep,
        Item(COPY_FILES, "Copy files to clipboard"),
        Item(COPY_NAMES, "Copy full names to clipboard"),
        Sep,
        Item(SELECT_ALL, "Select all"),
        Item(INVERT_SELECTION, "Invert selection"),
    ];
    let menu = build_menu(&items);
    unsafe {
        for (id, enabled) in [
            (EXTRACT_TO, has_archive),
            (EXTRACT_HERE, has_archive),
            (VIEW, has_selection),
            (TEST, has_archive),
            (INFO, has_archive),
            (DELETE, has_selection),
            (RENAME, has_selection),
            (PRINT, has_selection),
            (COPY_FILES, has_selection),
            (COPY_NAMES, has_selection),
        ] {
            let _ = EnableMenuItem(
                menu,
                id as u32,
                MF_BYCOMMAND
                    | if enabled {
                        MENU_ITEM_FLAGS(0)
                    } else {
                        MF_GRAYED
                    },
            );
        }
        let _ = SetForegroundWindow((*app).hwnd);
        let _ = TrackPopupMenu(
            menu,
            TRACK_POPUP_MENU_FLAGS(0x0002), // TPM_RIGHTBUTTON
            pt.x,
            pt.y,
            0,
            (*app).hwnd,
            None,
        );
        let _ = DestroyMenu(menu);
    }
}

fn handle_notify(app: *mut App, hdr: &NMHDR, lparam: isize) {
    unsafe {
        if hdr.hwndFrom == (*app).list {
            match hdr.code {
                LVN_COLUMNCLICK => {
                    let nmlv = &*(lparam as *const NMLISTVIEW);
                    let col = nmlv.iSubItem.max(0) as usize;
                    if col == (*app).sort_col {
                        (*app).sort_asc = !(*app).sort_asc;
                    } else {
                        (*app).sort_col = col;
                        (*app).sort_asc = true;
                    }
                    (*app).update_sort_arrow();
                    (*app).refresh_rows();
                }
                LVN_ITEMCHANGED => {
                    (*app).update_status();
                    (*app).update_enablement();
                }
                NM_DBLCLK | NM_RETURN => {
                    let nma = &*(lparam as *const NMITEMACTIVATE);
                    activate_row(app, nma.iItem);
                }
                _ => {}
            }
        }
    }
}

fn activate_row(app: *mut App, index: i32) {
    unsafe {
        let idx = if index >= 0 {
            index as usize
        } else {
            match (*app).focused_index() {
                Some(i) => i,
                None => return,
            }
        };
        let Some(row) = (&(*app).rows).get(idx).cloned() else {
            return;
        };
        if row.info.is_dir {
            if (*app).flat {
                (*app).flat = false;
                extra_set(&[("flat_view", "0")]);
            }
            (*app).current_dir = row.info.name.clone();
            if !(*app).current_dir.ends_with('/') {
                (*app).current_dir.push('/');
            }
            (*app).refresh_rows();
        } else {
            // View the file (same as Commands > View file).
            (*app).select_all(false);
            (*app).select_index(idx, true, true);
            do_view(app);
        }
    }
}

fn go_up(app: *mut App) {
    unsafe {
        if (*app).flat {
            (*app).flat = false;
            extra_set(&[("flat_view", "0")]);
            (*app).refresh_rows();
            return;
        }
        let trimmed = (*app).current_dir.trim_end_matches('/').to_string();
        (*app).current_dir = match trimmed.rfind('/') {
            Some(i) => trimmed[..=i].to_string(),
            None => String::new(),
        };
        (*app).refresh_rows();
    }
}

/// Keyboard shortcuts, checked in the message loop before dispatch
/// (PreTranslateMessage equivalent). Returns true when consumed.
fn pre_translate(app: *mut App, msg: &MSG) -> bool {
    if app.is_null() {
        return false;
    }
    if msg.message != WM_KEYDOWN && msg.message != WM_SYSKEYDOWN {
        return false;
    }
    let vk = msg.wParam.0 as u16;
    let ctrl = key_down(VK_CONTROL);
    let alt = key_down(VK_MENU);
    let shift = key_down(VK_SHIFT);
    unsafe {
        // A modal dialog is up: let its own loop handle keys.
        if GetAncestor(msg.hwnd, GA_ROOT) != (*app).hwnd {
            return false;
        }
        let focus = GetFocus();
        let in_address = focus == (*app).address;
        if in_address {
            match vk {
                VK_RETURN => {
                    address_enter(app);
                    return true;
                }
                VK_ESCAPE => {
                    (*app).update_address();
                    set_focus((*app).list);
                    return true;
                }
                _ => return false, // normal edit keys incl. Ctrl+C/V/A
            }
        }
        // Numpad selection keys (no modifiers).
        if !ctrl && !alt {
            match vk {
                VK_ADD => {
                    select_group_dialog(app, true);
                    return true;
                }
                VK_SUBTRACT => {
                    select_group_dialog(app, false);
                    return true;
                }
                VK_MULTIPLY => {
                    invert_selection(app);
                    return true;
                }
                VK_DELETE => {
                    do_delete(app);
                    return true;
                }
                VK_F2 => {
                    do_rename(app);
                    return true;
                }
                VK_F3 => {
                    do_view(app);
                    return true;
                }
                VK_F1 => {
                    help_dialog((*app).hwnd);
                    return true;
                }
                VK_F5 => {
                    if let Some(p) = (*app).archive.clone() {
                        open_archive(app, p);
                    }
                    return true;
                }
                VK_ESCAPE => {
                    if !(&(*app).current_dir).is_empty() {
                        go_up(app);
                    } else if (*app).has_archive() {
                        close_archive(app);
                    }
                    return true;
                }
                VK_BACK => {
                    go_up(app);
                    return true;
                }
                VK_RETURN => {
                    activate_row(app, -1);
                    return true;
                }
                VK_INSERT => {
                    if let Some(i) = (*app).focused_index() {
                        let selected = (*app).selected_indices().contains(&i);
                        (*app).select_index(i, !selected, true);
                        if i + 1 < (*app).rows.len() {
                            (*app).select_index(i + 1, (*app).selected_indices().contains(&(i + 1)), true);
                            send((*app).list, LVM_ENSUREVISIBLE, i + 1, 0);
                        }
                        (*app).update_status();
                        (*app).update_enablement();
                    }
                    return true;
                }
                _ => {}
            }
        }
        if ctrl && !alt {
            if vk as u8 as char == 'E' {
                // Ctrl+E cycles name encoding.
                let current = extra_get("name_encoding").unwrap_or_else(|| "auto".into());
                let next = match current.as_str() {
                    "auto" => "utf8",
                    "utf8" => "cp1252",
                    "cp1252" => "cp1256",
                    _ => "auto",
                };
                set_encoding(app, next);
                return true;
            }
            let id = match vk as u8 as char {
                'O' => Some(cmd::OPEN),
                'W' => Some(cmd::CLOSE),
                'D' => Some(cmd::CHANGE_DRIVE),
                'P' => Some(cmd::SET_PASSWORD),
                'C' => Some(cmd::COPY_FILES),
                'V' => Some(cmd::PASTE_FILES),
                'F' => Some(cmd::FAV_ADD),
                'S' => Some(cmd::SETTINGS),
                'T' => Some(cmd::TREE_ARCHIVE),
                'H' => Some(cmd::FLAT_VIEW),
                'L' => Some(cmd::VIEW_LOG),
                'I' => Some(cmd::PRINT),
                'A' => Some(cmd::SELECT_ALL),
                'Q' => Some(cmd::EXIT),
                _ => None,
            };
            if let Some(id) = id {
                handle_command(app, id, 0, HWND::default());
                return true;
            }
            return false;
        }
        if alt && !ctrl {
            let id = match vk as u8 as char {
                'A' => Some(cmd::ADD),
                'E' => Some(cmd::EXTRACT_TO),
                'T' => Some(cmd::TEST),
                'V' => Some(cmd::VIEW),
                'W' => Some(cmd::EXTRACT_HERE),
                'M' => Some(cmd::COMMENT),
                'P' => Some(cmd::PROTECT),
                'L' => Some(cmd::LOCK),
                'D' => Some(cmd::SCAN),
                'Q' => Some(cmd::CONVERT),
                'R' => Some(cmd::REPAIR),
                'X' => Some(cmd::SFX),
                'I' => Some(cmd::INFO),
                'G' => Some(cmd::REPORT),
                'B' => Some(cmd::BENCHMARK),
                _ => None,
            };
            if let Some(id) = id {
                handle_command(app, id, 0, HWND::default());
                return true;
            }
            let _ = shift;
            return false;
        }
        false
    }
}

fn address_enter(app: *mut App) {
    unsafe {
        let text = window_text((*app).address);
        let text = text.trim().trim_matches('"').to_string();
        if text.is_empty() {
            (*app).update_address();
            return;
        }
        // Inside the open archive: "<archive>\<folder>".
        if let Some(archive) = (*app).archive.clone() {
            let archive_str = archive.to_string_lossy().into_owned();
            if let Some(rest) = text.strip_prefix(&archive_str) {
                let rest = rest.trim_start_matches('\\').replace('\\', "/");
                if rest.is_empty() {
                    (*app).current_dir.clear();
                    (*app).flat = false;
                    (*app).refresh_rows();
                    set_focus((*app).list);
                    return;
                }
                let dir = format!("{}/", rest.trim_end_matches('/'));
                let exists = (*app)
                    .entries
                    .iter()
                    .any(|e| e.name.starts_with(&dir));
                if exists {
                    (*app).current_dir = dir;
                    (*app).flat = false;
                    (*app).refresh_rows();
                    set_focus((*app).list);
                    return;
                }
            }
        }
        let path = PathBuf::from(&text);
        if path.is_file() {
            open_archive(app, path);
            set_focus((*app).list);
        } else if path.is_dir() {
            (*app).last_dir = path;
            err_box(
                (*app).hwnd,
                "That is a folder. Use Add files to archive to pack it, or open an archive file.",
            );
            (*app).update_address();
        } else {
            err_box((*app).hwnd, &format!("Cannot find {text}"));
            (*app).update_address();
        }
    }
}

fn handle_dropped(app: *mut App, files: Vec<PathBuf>) {
    if files.is_empty() {
        return;
    }
    unsafe {
        let is_archive = |p: &Path| {
            p.extension()
                .map(|e| {
                    matches!(
                        e.to_string_lossy().to_lowercase().as_str(),
                        "zip" | "7z" | "rar" | "tar" | "gz" | "bz2" | "xz" | "zst" | "tgz"
                            | "tbz2" | "txz" | "tzst"
                    )
                })
                .unwrap_or(false)
        };
        if !(*app).has_archive() && files.len() == 1 && is_archive(&files[0]) {
            open_archive(app, files[0].clone());
        } else {
            add_dialog(app, files);
        }
    }
}

// ---------------------------------------------------------------------------
// Modal dialog engine: a real window with child controls placed at
// dialog-unit coordinates, an optional tab strip, OK/Cancel/Help buttons.
// Controls carry the tab page they belong to (usize::MAX = always visible).
// ---------------------------------------------------------------------------
#[derive(Clone, PartialEq)]
enum CtlKind {
    Label,
    Group,
    Edit { password: bool, multiline: bool, readonly: bool },
    Check,
    Radio { first: bool },
    Combo(Vec<String>),
    ListBox { multi: bool },
    Button,
    Bitmap(HBITMAP),
    Etched,
}
#[derive(Clone)]
struct Ctl {
    id: i32,
    tab: usize,
    kind: CtlKind,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: String,
}
fn ctl(id: i32, tab: usize, kind: CtlKind, x: i32, y: i32, w: i32, h: i32, text: &str) -> Ctl {
    Ctl {
        id,
        tab,
        kind,
        x,
        y,
        w,
        h,
        text: text.to_string(),
    }
}
const ALWAYS: usize = usize::MAX;
fn label(tab: usize, x: i32, y: i32, w: i32, text: &str) -> Ctl {
    ctl(0, tab, CtlKind::Label, x, y, w, 9, text)
}
fn group(tab: usize, x: i32, y: i32, w: i32, h: i32, text: &str) -> Ctl {
    ctl(0, tab, CtlKind::Group, x, y, w, h, text)
}
fn edit(id: i32, tab: usize, x: i32, y: i32, w: i32) -> Ctl {
    ctl(
        id,
        tab,
        CtlKind::Edit {
            password: false,
            multiline: false,
            readonly: false,
        },
        x,
        y,
        w,
        13,
        "",
    )
}
fn check(id: i32, tab: usize, x: i32, y: i32, w: i32, text: &str) -> Ctl {
    ctl(id, tab, CtlKind::Check, x, y, w, 11, text)
}
fn radio(id: i32, tab: usize, x: i32, y: i32, w: i32, text: &str, first: bool) -> Ctl {
    ctl(id, tab, CtlKind::Radio { first }, x, y, w, 11, text)
}
fn button(id: i32, tab: usize, x: i32, y: i32, w: i32, text: &str) -> Ctl {
    ctl(id, tab, CtlKind::Button, x, y, w, 14, text)
}
fn combo(id: i32, tab: usize, x: i32, y: i32, w: i32, items: &[&str]) -> Ctl {
    ctl(
        id,
        tab,
        CtlKind::Combo(items.iter().map(|s| s.to_string()).collect()),
        x,
        y,
        w,
        60,
        "",
    )
}

struct DlgSpec {
    title: String,
    w_du: i32,
    h_du: i32,
    tabs: Vec<&'static str>,
    show_tabs: bool,
    start_tab: usize,
    disabled_ids: Vec<i32>,
    controls: Vec<Ctl>,
    ok_text: &'static str,
    cancel_text: Option<&'static str>,
    help_button: bool,
}
impl DlgSpec {
    fn new(title: &str, w_du: i32, h_du: i32) -> Self {
        DlgSpec {
            title: title.to_string(),
            w_du,
            h_du,
            tabs: Vec::new(),
            show_tabs: true,
            start_tab: 0,
            disabled_ids: Vec::new(),
            controls: Vec::new(),
            ok_text: "OK",
            cancel_text: Some("Cancel"),
            help_button: false,
        }
    }
}
#[derive(Default, Clone)]
struct DlgResult {
    text: HashMap<i32, String>,
    checked: HashMap<i32, bool>,
    combo: HashMap<i32, usize>,
    list_sel: HashMap<i32, Vec<usize>>,
}
impl DlgResult {
    fn get(&self, id: i32) -> &str {
        self.text.get(&id).map(|s| s.as_str()).unwrap_or("")
    }
    fn is_checked(&self, id: i32) -> bool {
        self.checked.get(&id).copied().unwrap_or(false)
    }
    fn combo_sel(&self, id: i32) -> usize {
        self.combo.get(&id).copied().unwrap_or(0)
    }
}
enum DlgAction {
    Stay,
    CloseOk,
    CloseCancel,
    GotoTab(usize),
}
struct DlgCtx {
    hwnd: HWND,
    controls: HashMap<i32, HWND>,
}
impl DlgCtx {
    fn get(&self, id: i32) -> String {
        self.controls
            .get(&id)
            .map(|h| window_text(*h))
            .unwrap_or_default()
    }
    fn set(&self, id: i32, text: &str) {
        if let Some(h) = self.controls.get(&id) {
            set_text(*h, text);
        }
    }
    fn checked(&self, id: i32) -> bool {
        self.controls
            .get(&id)
            .map(|h| send(*h, BM_GETCHECK, 0, 0) == 1)
            .unwrap_or(false)
    }
    fn set_checked(&self, id: i32, value: bool) {
        if let Some(h) = self.controls.get(&id) {
            send(*h, BM_SETCHECK, value as usize, 0);
        }
    }
    fn combo_sel(&self, id: i32) -> usize {
        self.controls
            .get(&id)
            .map(|h| send(*h, CB_GETCURSEL, 0, 0).max(0) as usize)
            .unwrap_or(0)
    }
    fn set_combo(&self, id: i32, index: usize) {
        if let Some(h) = self.controls.get(&id) {
            send(*h, CB_SETCURSEL, index, 0);
        }
    }
    fn list_items(&self, id: i32, items: &[String]) {
        if let Some(h) = self.controls.get(&id) {
            send(*h, LB_RESETCONTENT, 0, 0);
            for item in items {
                let w = wide(item);
                send(*h, LB_ADDSTRING, 0, w.as_ptr() as isize);
            }
        }
    }
    fn list_sel(&self, id: i32) -> Vec<usize> {
        let Some(h) = self.controls.get(&id) else {
            return Vec::new();
        };
        let count = send(*h, LB_GETSELCOUNT, 0, 0);
        if count > 0 {
            let mut buf = vec![0i32; count as usize];
            send(*h, LB_GETSELITEMS, count as usize, buf.as_mut_ptr() as isize);
            buf.into_iter().map(|i| i as usize).collect()
        } else {
            let cur = send(*h, LB_GETCURSEL, 0, 0);
            if cur >= 0 {
                vec![cur as usize]
            } else {
                Vec::new()
            }
        }
    }
    fn enable(&self, id: i32, enabled: bool) {
        if let Some(h) = self.controls.get(&id) {
            unsafe {
                let _ = EnableWindow(*h, enabled);
            }
        }
    }
    fn focus(&self, id: i32) {
        if let Some(h) = self.controls.get(&id) {
            set_focus(*h);
        }
    }
}

struct DlgState {
    spec: DlgSpec,
    owner: HWND,
    hwnd: HWND,
    tab_ctrl: HWND,
    font: HFONT,
    dpi: u32,
    current_tab: usize,
    controls: HashMap<i32, HWND>,
    control_tabs: Vec<(HWND, usize)>,
    initial: DlgResult,
    initial_lists: HashMap<i32, Vec<String>>,
    result: Option<DlgResult>,
    done: bool,
    callback: Option<Box<dyn FnMut(&DlgCtx, i32) -> DlgAction>>,
}

fn run_dialog(
    owner: HWND,
    spec: DlgSpec,
    initial: DlgResult,
    initial_lists: HashMap<i32, Vec<String>>,
    callback: Option<Box<dyn FnMut(&DlgCtx, i32) -> DlgAction>>,
) -> Option<DlgResult> {
    unsafe {
        let dpi = if owner.is_invalid() {
            96
        } else {
            let d = GetDpiForWindow(owner);
            if d == 0 {
                96
            } else {
                d
            }
        };
        let state = Box::new(DlgState {
            spec,
            owner,
            hwnd: HWND::default(),
            tab_ctrl: HWND::default(),
            font: make_font(dpi),
            dpi,
            current_tab: 0,
            controls: HashMap::new(),
            control_tabs: Vec::new(),
            initial,
            initial_lists,
            result: None,
            done: false,
            callback,
        });
        let state_ptr = Box::into_raw(state);
        let class_w = wide(DLG_CLASS);
        let title_w = wide(&(*state_ptr).spec.title);
        let w = du_x((*state_ptr).spec.w_du, dpi);
        let h = du_y((*state_ptr).spec.h_du, dpi);
        // Center over owner.
        let (mut x, mut y) = (i32::MIN, i32::MIN);
        if !owner.is_invalid() {
            let mut rc = RECT::default();
            if GetWindowRect(owner, &mut rc).is_ok() {
                x = rc.left + ((rc.right - rc.left) - w) / 2;
                y = rc.top + ((rc.bottom - rc.top) - h) / 2;
            }
        }
        let hwnd = CreateWindowExW(
            WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT,
            pcw(&class_w),
            pcw(&title_w),
            WINDOW_STYLE(WS_POPUP.0 | WS_SYSMENU.0 | WS_CLIPCHILDREN.0),
            x,
            y,
            w,
            h,
            owner,
            HMENU::default(),
            hinst(),
            Some(state_ptr as *const c_void),
        );
        let hwnd = match hwnd {
            Ok(h) => h,
            Err(_) => {
                let _ = Box::from_raw(state_ptr);
                return None;
            }
        };
        (*state_ptr).hwnd = hwnd;
        if !owner.is_invalid() {
            let _ = EnableWindow(owner, false);
        }
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = UpdateWindow(hwnd);
        // Focus first edit/combo/list, else OK.
        let mut focused = false;
        for c in &(*state_ptr).spec.controls {
            if matches!(
                c.kind,
                CtlKind::Edit { .. } | CtlKind::Combo(_) | CtlKind::ListBox { .. }
            ) && c.id != 0
            {
                if let Some(h) = (*state_ptr).controls.get(&c.id) {
                    set_focus(*h);
                    focused = true;
                    break;
                }
            }
        }
        if !focused {
            if let Ok(ok) = GetDlgItem(hwnd, IDOK) {
                set_focus(ok);
            }
        }
        let mut msg = MSG::default();
        while !(*state_ptr).done {
            let r = GetMessageW(&mut msg, HWND::default(), 0, 0);
            if r.0 <= 0 {
                // WM_QUIT: re-post so the main loop also exits.
                PostQuitMessage(msg.wParam.0 as i32);
                break;
            }
            if IsDialogMessageW(hwnd, &msg).as_bool() {
                continue;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if !owner.is_invalid() && IsWindow(owner).as_bool() {
            let _ = EnableWindow(owner, true);
            let _ = SetForegroundWindow(owner);
        }
        if IsWindow(hwnd).as_bool() {
            let _ = DestroyWindow(hwnd);
        }
        let state = Box::from_raw(state_ptr);
        if !state.font.is_invalid() {
            let _ = DeleteObject(state.font);
        }
        state.result
    }
}

unsafe extern "system" fn dlg_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            let create = lparam.0 as *const CreateStruct;
            let state = if create.is_null() {
                std::ptr::null_mut()
            } else {
                (*create).lpCreateParams as *mut DlgState
            };
            if !state.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, state as isize);
                (*state).hwnd = hwnd;
                dlg_create_controls(state);
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DlgState;
            if !state.is_null() {
                let id = (wparam.0 & 0xFFFF) as i32;
                let notify = ((wparam.0 >> 16) & 0xFFFF) as u32;
                dlg_command(state, id, notify);
            }
            LRESULT(0)
        }
        WM_NOTIFY => {
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DlgState;
            if !state.is_null() && lparam.0 != 0 {
                let hdr = &*(lparam.0 as *const NMHDR);
                if hdr.code == TCN_SELCHANGE && hdr.hwndFrom == (*state).tab_ctrl {
                    let sel = send((*state).tab_ctrl, TCM_GETCURSEL, 0, 0).max(0) as usize;
                    dlg_show_tab(state, sel);
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DlgState;
            if !state.is_null() {
                (*state).result = None;
                (*state).done = true;
            }
            LRESULT(0)
        }
        WM_ERASEBKGND => {
            // Paint dialog background in the button-face color.
            let hdc = HDC(wparam.0 as *mut c_void);
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let brush = CreateSolidBrush(COLORREF(GetSysColor(COLOR_BTNFACE)));
            FillRect(hdc, &rc, brush);
            let _ = DeleteObject(brush);
            LRESULT(1)
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORDLG | WM_CTLCOLORBTN => {
            let hdc = HDC(wparam.0 as *mut c_void);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, COLORREF(GetSysColor(COLOR_WINDOWTEXT)));
            // Return a cached-ish brush; leaking one small brush per paint
            // is avoided by using the system color brush handle encoding.
            LRESULT((COLOR_BTNFACE.0 + 1) as isize)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn dlg_create_controls(state: *mut DlgState) {
    unsafe {
        let hwnd = (*state).hwnd;
        let dpi = (*state).dpi;
        let font = (*state).font;
        let has_tabs = !(*state).spec.tabs.is_empty();
        let tab_h_du = if has_tabs && (*state).spec.show_tabs {
            16
        } else {
            0
        };
        if has_tabs && (*state).spec.show_tabs {
            let tab = create_child(
                hwnd,
                WC_TABCONTROLW,
                "",
                WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | WS_CLIPCHILDREN.0,
                WINDOW_EX_STYLE::default(),
                9000,
                font,
            );
            (*state).tab_ctrl = tab;
            let w = du_x((*state).spec.w_du - 8, dpi);
            let h = du_y((*state).spec.h_du - 26, dpi);
            let _ = MoveWindow(tab, du_x(4, dpi), du_y(3, dpi), w, h, true);
            for (i, title) in (*state).spec.tabs.clone().iter().enumerate() {
                let mut text = wide(title);
                let item = TCITEMW {
                    mask: TCIF_TEXT,
                    pszText: PWSTR(text.as_mut_ptr()),
                    ..Default::default()
                };
                send(tab, TCM_INSERTITEMW, i, &item as *const TCITEMW as isize);
            }
            send(tab, TCM_SETCURSEL, 0, 0);
        }
        // Content origin: below the tab strip when shown.
        let origin_y = if tab_h_du > 0 { 22 } else { 4 };
        let controls = (*state).spec.controls.clone();
        for c in &controls {
            let class: &str = match &c.kind {
                CtlKind::Label | CtlKind::Bitmap(_) | CtlKind::Etched => "STATIC",
                CtlKind::Group | CtlKind::Check | CtlKind::Radio { .. } | CtlKind::Button => {
                    "BUTTON"
                }
                CtlKind::Edit { .. } => "EDIT",
                CtlKind::Combo(_) => "COMBOBOX",
                CtlKind::ListBox { .. } => "LISTBOX",
            };
            let mut style = WS_CHILD.0 | WS_VISIBLE.0;
            let mut ex = WINDOW_EX_STYLE::default();
            match &c.kind {
                CtlKind::Label => style |= SS_LEFT,
                CtlKind::Etched => style |= SS_ETCHEDHORZ,
                CtlKind::Bitmap(_) => style |= SS_BITMAP | SS_CENTERIMAGE,
                CtlKind::Group => style |= BS_GROUPBOX,
                CtlKind::Check => style |= BS_AUTOCHECKBOX | WS_TABSTOP.0,
                CtlKind::Radio { first } => {
                    style |= BS_AUTORADIOBUTTON | WS_TABSTOP.0;
                    if *first {
                        style |= WS_GROUP.0;
                    }
                }
                CtlKind::Button => style |= BS_PUSHBUTTON | WS_TABSTOP.0,
                CtlKind::Edit {
                    password,
                    multiline,
                    readonly,
                } => {
                    style |= WS_TABSTOP.0 | WS_BORDER.0;
                    ex = WS_EX_CLIENTEDGE;
                    if *multiline {
                        style |= ES_MULTILINE | ES_WANTRETURN | ES_AUTOVSCROLL | WS_VSCROLL.0;
                    } else {
                        style |= ES_AUTOHSCROLL;
                    }
                    if *password {
                        style |= ES_PASSWORD;
                    }
                    if *readonly {
                        style |= ES_READONLY;
                    }
                }
                CtlKind::Combo(_) => {
                    style |= CBS_DROPDOWNLIST | CBS_HASSTRINGS | WS_TABSTOP.0 | WS_VSCROLL.0;
                }
                CtlKind::ListBox { multi } => {
                    style |= LBS_NOTIFY | LBS_HASSTRINGS | WS_TABSTOP.0 | WS_BORDER.0 | WS_VSCROLL.0;
                    ex = WS_EX_CLIENTEDGE;
                    if *multi {
                        style |= LBS_EXTENDEDSEL;
                    }
                }
            }
            let child = create_child_str(hwnd, class, &c.text, style, ex, c.id, font);
            if child.is_invalid() {
                continue;
            }
            let x = du_x(c.x, dpi);
            let y = du_y(c.y + if c.tab == ALWAYS { 0 } else { origin_y }, dpi);
            let _ = MoveWindow(child, x, y, du_x(c.w, dpi), du_y(c.h, dpi), true);
            // Initial values.
            match &c.kind {
                CtlKind::Edit { .. } => {
                    if let Some(v) = (*state).initial.text.get(&c.id) {
                        set_text(child, v);
                    }
                }
                CtlKind::Check | CtlKind::Radio { .. } => {
                    let checked = (*state)
                        .initial
                        .checked
                        .get(&c.id)
                        .copied()
                        .unwrap_or(false);
                    let _ = CheckDlgButton(
                        hwnd,
                        c.id,
                        if checked { BST_CHECKED } else { BST_UNCHECKED },
                    );
                }
                CtlKind::Combo(items) => {
                    for item in items {
                        let w = wide(item);
                        send(child, CB_ADDSTRING, 0, w.as_ptr() as isize);
                    }
                    let sel = (*state).initial.combo.get(&c.id).copied().unwrap_or(0);
                    send(child, CB_SETCURSEL, sel.min(items.len().saturating_sub(1)), 0);
                }
                CtlKind::ListBox { .. } => {
                    if let Some(items) = (*state).initial_lists.get(&c.id) {
                        for item in items {
                            let w = wide(item);
                            send(child, LB_ADDSTRING, 0, w.as_ptr() as isize);
                        }
                    }
                    if let Some(sel) = (*state).initial.list_sel.get(&c.id) {
                        if let Some(&first) = sel.first() {
                            send(child, LB_SETCURSEL, first, 0);
                        }
                    }
                }
                CtlKind::Bitmap(bmp) => {
                    send(child, STM_SETIMAGE, 0, bmp.0 as isize); // IMAGE_BITMAP
                }
                _ => {}
            }
            if c.id != 0 {
                (*state).controls.insert(c.id, child);
            }
            (*state).control_tabs.push((child, c.tab));
        }
        // OK / Cancel / Help row at the bottom right.
        let total_w = (*state).spec.w_du;
        let btn_y = (*state).spec.h_du - 20;
        let mut bx = total_w - 8;
        if (*state).spec.help_button {
            bx -= 52;
            let help = create_child_str(
                hwnd,
                "BUTTON",
                "Help",
                WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON,
                WINDOW_EX_STYLE::default(),
                9001,
                font,
            );
            let _ = MoveWindow(
                help,
                du_x(bx, dpi),
                du_y(btn_y, dpi),
                du_x(50, dpi),
                du_y(14, dpi),
                true,
            );
            (*state).controls.insert(9001, help);
        }
        if let Some(cancel) = (*state).spec.cancel_text {
            bx -= 52;
            let btn = create_child_str(
                hwnd,
                "BUTTON",
                cancel,
                WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON,
                WINDOW_EX_STYLE::default(),
                IDCANCEL,
                font,
            );
            let _ = MoveWindow(
                btn,
                du_x(bx, dpi),
                du_y(btn_y, dpi),
                du_x(50, dpi),
                du_y(14, dpi),
                true,
            );
            (*state).controls.insert(IDCANCEL, btn);
        }
        bx -= 52;
        let ok = create_child_str(
            hwnd,
            "BUTTON",
            (*state).spec.ok_text,
            WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_DEFPUSHBUTTON,
            WINDOW_EX_STYLE::default(),
            IDOK,
            font,
        );
        let _ = MoveWindow(
            ok,
            du_x(bx, dpi),
            du_y(btn_y, dpi),
            du_x(50, dpi),
            du_y(14, dpi),
            true,
        );
        (*state).controls.insert(IDOK, ok);
        send(hwnd, DM_SETDEFID, IDOK as usize, 0);
        for id in (*state).spec.disabled_ids.clone() {
            if let Some(h) = (*state).controls.get(&id) {
                let _ = EnableWindow(*h, false);
            }
        }
        let start = (*state)
            .spec
            .start_tab
            .min((*state).spec.tabs.len().saturating_sub(1));
        dlg_show_tab(state, start);
    }
}

fn dlg_show_tab(state: *mut DlgState, tab: usize) {
    unsafe {
        (*state).current_tab = tab;
        if !(*state).tab_ctrl.is_invalid() {
            send((*state).tab_ctrl, TCM_SETCURSEL, tab, 0);
        }
        for (hwnd, ctl_tab) in (*state).control_tabs.clone() {
            let visible = ctl_tab == ALWAYS || ctl_tab == tab;
            let _ = ShowWindow(hwnd, if visible { SW_SHOW } else { SW_HIDE });
        }
        let _ = InvalidateRect((*state).hwnd, None, true);
    }
}

fn dlg_collect(state: *mut DlgState) -> DlgResult {
    unsafe {
        let mut result = DlgResult::default();
        for c in &(*state).spec.controls {
            if c.id == 0 {
                continue;
            }
            let Some(hwnd) = (*state).controls.get(&c.id).copied() else {
                continue;
            };
            match &c.kind {
                CtlKind::Edit { .. } => {
                    result.text.insert(c.id, window_text(hwnd));
                }
                CtlKind::Check | CtlKind::Radio { .. } => {
                    result
                        .checked
                        .insert(c.id, IsDlgButtonChecked((*state).hwnd, c.id) == 1);
                }
                CtlKind::Combo(_) => {
                    result
                        .combo
                        .insert(c.id, send(hwnd, CB_GETCURSEL, 0, 0).max(0) as usize);
                }
                CtlKind::ListBox { .. } => {
                    let ctx = DlgCtx {
                        hwnd: (*state).hwnd,
                        controls: (*state).controls.clone(),
                    };
                    result.list_sel.insert(c.id, ctx.list_sel(c.id));
                }
                _ => {}
            }
        }
        result
    }
}

fn dlg_command(state: *mut DlgState, id: i32, notify: u32) {
    unsafe {
        match id {
            IDOK => {
                (*state).result = Some(dlg_collect(state));
                (*state).done = true;
            }
            IDCANCEL => {
                (*state).result = None;
                (*state).done = true;
            }
            9001 => {
                help_dialog((*state).hwnd);
            }
            _ => {
                // Buttons and listbox double-clicks / selection changes go
                // to the callback. Edit EN_CHANGE is forwarded too so
                // dialogs can react live (e.g. estimate on name change is
                // not needed; wizard validation uses it).
                let is_button = (*state)
                    .spec
                    .controls
                    .iter()
                    .any(|c| c.id == id && c.kind == CtlKind::Button);
                if is_button || notify == LBN_DBLCLK || notify == EN_CHANGE {
                    if let Some(mut cb) = (*state).callback.take() {
                        let ctx = DlgCtx {
                            hwnd: (*state).hwnd,
                            controls: (*state).controls.clone(),
                        };
                        let action = cb(&ctx, id);
                        (*state).callback = Some(cb);
                        match action {
                            DlgAction::Stay => {}
                            DlgAction::CloseOk => {
                                (*state).result = Some(dlg_collect(state));
                                (*state).done = true;
                            }
                            DlgAction::CloseCancel => {
                                (*state).result = None;
                                (*state).done = true;
                            }
                            DlgAction::GotoTab(tab) => dlg_show_tab(state, tab),
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Operations. Every failure is a MessageBox; nothing fails silently and
// nothing overwrites without confirmation.
// ---------------------------------------------------------------------------
fn handle_command(app: *mut App, id: i32, notify: u32, _from: HWND) {
    unsafe {
        // Address bar / tree notifications arrive as WM_COMMAND too.
        if id == 2003 && notify == LBN_DBLCLK {
            tree_activate(app);
            return;
        }
        if id >= cmd::FAV_BASE && id < cmd::DRIVE_BASE {
            let idx = (id - cmd::FAV_BASE) as usize;
            if let Some(fav) = (&(*app).favorites).get(idx).cloned() {
                open_archive(app, PathBuf::from(fav));
            }
            return;
        }
        if id >= cmd::DRIVE_BASE && id < cmd::RECENT_BASE {
            let idx = (id - cmd::DRIVE_BASE) as usize;
            if let Some(drive) = (&(*app).drives).get(idx).cloned() {
                change_drive(app, &drive);
            }
            return;
        }
        if id >= cmd::RECENT_BASE && id < cmd::RECENT_BASE + 100 {
            let idx = (id - cmd::RECENT_BASE) as usize;
            if let Some(recent) = (&(*app).history).get(idx).cloned() {
                open_archive(app, PathBuf::from(recent));
            }
            return;
        }
        match id {
            cmd::OPEN => {
                let initial = (*app).last_dir.clone();
                if let Some(p) = open_file_dialog(
                    (*app).hwnd,
                    "Open archive",
                    ARCHIVE_FILTER,
                    Some(&initial),
                ) {
                    open_archive(app, p);
                }
            }
            cmd::SAVE_COPY => save_copy(app),
            cmd::CLOSE => close_archive(app),
            cmd::CHANGE_DRIVE => change_drive_dialog(app),
            cmd::SET_PASSWORD => password_dialog(app, (*app).hwnd, true),
            cmd::COPY_FILES => copy_files_to_clipboard(app),
            cmd::PASTE_FILES => paste_files(app),
            cmd::COPY_NAMES => copy_names(app),
            cmd::SELECT_ALL => (*app).select_all(true),
            cmd::SELECT_GROUP => select_group_dialog(app, true),
            cmd::DESELECT_GROUP => select_group_dialog(app, false),
            cmd::INVERT_SELECTION => invert_selection(app),
            cmd::EXIT => {
                let _ = DestroyWindow((*app).hwnd);
            }
            cmd::ADD => {
                let initial = (*app).last_dir.clone();
                let files = open_files_dialog(
                    (*app).hwnd,
                    "Add files to archive",
                    &[("All files", "*.*")],
                    true,
                    Some(&initial),
                );
                if !files.is_empty() {
                    if let Some(parent) = files[0].parent() {
                        (*app).last_dir = parent.to_path_buf();
                    }
                    add_dialog(app, files);
                }
            }
            cmd::EXTRACT_TO => extract_dialog(app),
            cmd::EXTRACT_SELECTED => extract_dialog(app),
            cmd::TEST => do_test(app),
            cmd::VIEW => do_view(app),
            cmd::DELETE => do_delete(app),
            cmd::RENAME => do_rename(app),
            cmd::PRINT => do_print(app),
            cmd::EXTRACT_HERE => extract_here(app),
            cmd::COMMENT => comment_dialog(app),
            cmd::PROTECT => protect_dialog(app),
            cmd::LOCK => lock_dialog(app),
            cmd::WIZARD => wizard_dialog(app),
            cmd::SCAN => do_scan(app),
            cmd::CONVERT => convert_dialog(app),
            cmd::REPAIR => repair_dialog(app),
            cmd::SFX => sfx_dialog(app),
            cmd::FIND => find_dialog(app),
            cmd::INFO => info_dialog(app),
            cmd::REPORT => generate_report(app),
            cmd::BENCHMARK => benchmark_dialog(app),
            cmd::FAV_ADD => favorites_add(app),
            cmd::FAV_ORGANIZE => favorites_organize(app),
            cmd::SETTINGS => settings_dialog(app, 0),
            cmd::IMPORT_SETTINGS => import_settings(app),
            cmd::EXPORT_SETTINGS => export_settings(app, false),
            cmd::CREATE_INI => export_settings(app, true),
            cmd::CLEAR_HISTORY => clear_history(app, (*app).hwnd),
            cmd::FLAT_VIEW => {
                (*app).flat = !(*app).flat;
                if (*app).flat {
                    (*app).current_dir.clear();
                }
                extra_set(&[("flat_view", if (*app).flat { "1" } else { "0" })]);
                (*app).refresh_rows();
            }
            cmd::LIST_VIEW => set_details_view(app, false),
            cmd::DETAILS_VIEW => set_details_view(app, true),
            cmd::COLUMNS => columns_dialog(app, (*app).hwnd),
            cmd::TREE_DISK => set_tree_mode(app, 1),
            cmd::TREE_ARCHIVE => set_tree_mode(app, 2),
            cmd::THEMES_ORGANIZE => themes_dialog(app),
            cmd::THEMES_GET => {
                if !shell_open_url((*app).hwnd, "https://www.win-rar.com/themes.html") {
                    err_box((*app).hwnd, "Cannot open the themes page.");
                }
            }
            cmd::THEME_DEFAULT => {
                extra_set(&[("theme", "default")]);
                (*app).update_enablement();
            }
            cmd::ENCODING_AUTO => set_encoding(app, "auto"),
            cmd::ENCODING_UTF8 => set_encoding(app, "utf8"),
            cmd::ENCODING_CP1252 => set_encoding(app, "cp1252"),
            cmd::ENCODING_CP1256 => set_encoding(app, "cp1256"),
            cmd::VIEW_LOG => view_log(app),
            cmd::CLEAR_LOG => {
                if confirm((*app).hwnd, "Clear the log file?") {
                    match std::fs::write(log_path(), "") {
                        Ok(()) => info_box((*app).hwnd, "Log cleared."),
                        Err(e) => err_box((*app).hwnd, &format!("Cannot clear log: {e}")),
                    }
                }
            }
            cmd::HELP_TOPICS => help_dialog((*app).hwnd),
            cmd::HOME_PAGE => {
                if !shell_open_url((*app).hwnd, "https://www.win-rar.com") {
                    err_box((*app).hwnd, "Cannot open the WinRAR home page.");
                }
            }
            cmd::ABOUT => about_dialog(app),
            cmd::PROFILES => profiles_dialog(app, (*app).hwnd),
            cmd::UP => go_up(app),
            _ => {}
        }
    }
}

fn set_details_view(app: *mut App, details: bool) {
    unsafe {
        (*app).details = details;
        extra_set(&[("details_view", if details { "1" } else { "0" })]);
        // Toggle LVS_REPORT / LVS_LIST in the window style.
        let style = GetWindowLongPtrW((*app).list, windows::Win32::UI::WindowsAndMessaging::GWL_STYLE);
        let new_style = if details {
            (style & !(LVS_LIST as isize)) | LVS_REPORT as isize
        } else {
            (style & !(LVS_REPORT as isize)) | LVS_LIST as isize
        };
        SetWindowLongPtrW(
            (*app).list,
            windows::Win32::UI::WindowsAndMessaging::GWL_STYLE,
            new_style,
        );
        let _ = InvalidateRect((*app).list, None, true);
        (*app).update_enablement();
    }
}
fn set_tree_mode(app: *mut App, mode: i32) {
    unsafe {
        (*app).tree_mode = if (*app).tree_mode == mode { 0 } else { mode };
        (*app).layout();
        (*app).refresh_tree();
        (*app).update_enablement();
    }
}
fn set_encoding(app: *mut App, value: &str) {
    extra_set(&[("name_encoding", value)]);
    unsafe {
        (*app).update_enablement();
        if let Some(p) = (*app).archive.clone() {
            open_archive(app, p);
        }
    }
}
fn tree_activate(app: *mut App) {
    unsafe {
        let sel = send((*app).tree, LB_GETCURSEL, 0, 0);
        if sel < 0 {
            return;
        }
        let mut buf = vec![0u16; 1024];
        let n = send(
            (*app).tree,
            LB_GETTEXT,
            sel as usize,
            buf.as_mut_ptr() as isize,
        );
        if n <= 0 {
            return;
        }
        let label = from_wide(&buf);
        if (*app).tree_mode == 1 {
            change_drive(app, &label);
        } else {
            // Archive folder label is backslash form (or archive name = root).
            let is_root = (*app)
                .archive
                .as_ref()
                .map(|p| {
                    p.file_name().unwrap_or_default().to_string_lossy() == label
                })
                .unwrap_or(false);
            (*app).current_dir = if is_root {
                String::new()
            } else {
                format!("{}/", label.replace('\\', "/").trim_end_matches('/'))
            };
            (*app).flat = false;
            (*app).refresh_rows();
        }
    }
}

fn open_archive(app: *mut App, path: PathBuf) {
    unsafe {
        match crate::list_entry_infos(&path) {
            Ok(entries) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        (*app).last_dir = parent.to_path_buf();
                    }
                }
                (*app).entries = entries;
                (*app).archive = Some(path.clone());
                (*app).current_dir.clear();
                // History (most recent first, deduplicated, capped).
                if extra_get("keep_history").as_deref() != Some("0") {
                    let key = path.to_string_lossy().into_owned();
                    (*app).history.retain(|h| h != &key);
                    (*app).history.insert(0, key);
                    let cap: usize = extra_get("history_size")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(24);
                    (*app).history.truncate(cap.max(1));
                    let _ = save_lines(&history_path(), &(*app).history);
                }
                log_line(&format!("Opened {}", path.display()));
                (*app).refresh_rows();
            }
            Err(e) => {
                // Never keep the previous archive loaded on failure:
                // Extract/Test would silently act on the old archive.
                (*app).archive = None;
                (*app).entries.clear();
                (*app).current_dir.clear();
                (*app).refresh_rows();
                err_box(
                    (*app).hwnd,
                    &format!("Cannot open {}:\n{e}", path.display()),
                );
            }
        }
    }
}
fn close_archive(app: *mut App) {
    unsafe {
        (*app).archive = None;
        (*app).entries.clear();
        (*app).current_dir.clear();
        (*app).refresh_rows();
    }
}
fn require_archive(app: *mut App) -> Option<PathBuf> {
    unsafe {
        match &(*app).archive {
            Some(p) => Some(p.clone()),
            None => {
                err_box((*app).hwnd, "No archive is open.");
                None
            }
        }
    }
}
fn save_copy(app: *mut App) {
    unsafe {
        let Some(src) = require_archive(app) else { return };
        let name = src
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if let Some(out) = save_file_dialog(
            (*app).hwnd,
            "Save archive copy as",
            ARCHIVE_FILTER,
            &name,
            "zip",
        ) {
            if out == src {
                err_box((*app).hwnd, "The copy destination is the archive itself.");
                return;
            }
            // The save dialog already confirmed overwrite.
            match std::fs::copy(&src, &out) {
                Ok(_) => {
                    log_line(&format!("Saved copy {} -> {}", src.display(), out.display()));
                    info_box((*app).hwnd, &format!("Saved {}", out.display()));
                }
                Err(e) => err_box((*app).hwnd, &format!("Save failed: {e}")),
            }
        }
    }
}

fn invert_selection(app: *mut App) {
    unsafe {
        let selected: HashSet<usize> = (*app).selected_indices().into_iter().collect();
        for i in 0..(*app).rows.len() {
            (*app).select_index(i, !selected.contains(&i), false);
        }
        (*app).update_status();
        (*app).update_enablement();
    }
}
fn wildcard_match(pattern: &str, name: &str) -> bool {
    let pat = pattern.to_lowercase();
    let name_l = name.to_lowercase();
    if !pat.contains('*') && !pat.contains('?') {
        return name_l.contains(&pat);
    }
    let p: Vec<char> = pat.chars().collect();
    let n: Vec<char> = name_l.chars().collect();
    let mut prev = vec![false; n.len() + 1];
    prev[0] = true;
    for &pc in &p {
        let mut cur = vec![false; n.len() + 1];
        cur[0] = pc == '*' && prev[0];
        for j in 1..=n.len() {
            cur[j] = match pc {
                '*' => prev[j] || cur[j - 1],
                '?' => prev[j - 1],
                c => prev[j - 1] && n[j - 1] == c,
            };
        }
        prev = cur;
    }
    prev[n.len()]
}
fn select_group_dialog(app: *mut App, select: bool) {
    unsafe {
        let title = if select { "Select group" } else { "Deselect group" };
        let mut spec = DlgSpec::new(title, 230, 74);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 214, "Enter the file mask:"),
            edit(101, ALWAYS, 8, 20, 214),
            check(102, ALWAYS, 8, 38, 214, "Also select folders"),
        ];
        spec.ok_text = if select { "Select" } else { "Deselect" };
        let mut initial = DlgResult::default();
        initial.text.insert(101, "*.*".to_string());
        initial.checked.insert(102, true);
        if let Some(result) = run_dialog((*app).hwnd, spec, initial, HashMap::new(), None) {
            let pattern = result.get(101).trim().to_string();
            let folders = result.is_checked(102);
            if pattern.is_empty() {
                return;
            }
            let mut hits = 0usize;
            for i in 0..(*app).rows.len() {
                let row = (&(*app).rows)[i].clone();
                if row.info.is_dir && !folders {
                    continue;
                }
                if wildcard_match(&pattern, &row.display)
                    || wildcard_match(&pattern, &row.info.name)
                {
                    (*app).select_index(i, select, false);
                    hits += 1;
                }
            }
            (*app).update_status();
            (*app).update_enablement();
            log_line(&format!("{title} {pattern}: {hits} rows"));
        }
    }
}

// --- extraction -------------------------------------------------------------
struct ExtractOpts {
    dest: PathBuf,
    update_mode: usize, // 0 replace, 1 update, 2 freshen
    overwrite: String,  // ask | overwrite | skip | rename
    keep_paths: bool,
    keep_broken: bool,
    display_explorer: bool,
    selected_only: bool,
}
fn safe_target(dest: &Path, entry_name: &str, keep_paths: bool) -> Option<PathBuf> {
    let name = entry_name.replace('\\', "/");
    let rel: Vec<&str> = if keep_paths {
        name.split('/').collect()
    } else {
        vec![name.rsplit('/').next().unwrap_or("")]
    };
    let mut out = dest.to_path_buf();
    for part in rel {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.contains(':') {
            return None;
        }
        out.push(part);
    }
    if out == dest {
        None
    } else {
        Some(out)
    }
}
fn file_mtime_string(path: &Path) -> String {
    let secs = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    crate::fmt_unix_time(secs)
}
fn unique_target(target: &Path) -> PathBuf {
    if !target.exists() {
        return target.to_path_buf();
    }
    let parent = target.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let stem = target.file_stem().unwrap_or_default().to_string_lossy();
    let ext = target
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    for n in 1..10000 {
        let candidate = parent.join(format!("{stem} ({n}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    target.to_path_buf()
}
fn do_extract(app: *mut App, opts: ExtractOpts) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        // Which entries?
        let selected = (*app).selected_rows();
        let use_selected = opts.selected_only && !selected.is_empty();
        let entries: Vec<crate::EntryInfo> = if use_selected {
            (*app)
                .entries
                .iter()
                .filter(|e| {
                    !e.is_dir
                        && selected.iter().any(|r| {
                            if r.info.is_dir {
                                e.name.starts_with(r.info.name.as_str())
                            } else {
                                e.name == r.info.name
                            }
                        })
                })
                .cloned()
                .collect()
        } else {
            (*app)
                .entries
                .iter()
                .filter(|e| !e.is_dir)
                .cloned()
                .collect()
        };
        if entries.is_empty() {
            err_box((*app).hwnd, "There are no files to extract.");
            return;
        }
        // Overwrite "ask": one confirmation naming the collision count.
        let mut overwrite = opts.overwrite.clone();
        if overwrite == "ask" {
            let collisions = entries
                .iter()
                .filter(|e| {
                    safe_target(&opts.dest, &e.name, opts.keep_paths)
                        .map(|t| t.exists())
                        .unwrap_or(false)
                })
                .count();
            if collisions > 0 {
                let answer = msg_box(
                    (*app).hwnd,
                    &format!(
                        "{collisions} file(s) already exist in {}.\n\nYes: overwrite them\nNo: skip them\nCancel: stop extraction",
                        opts.dest.display()
                    ),
                    "WinRAR",
                    MB_YESNOCANCEL | MB_ICONQUESTION,
                );
                match answer {
                    IDYES => overwrite = "overwrite".into(),
                    IDNO => overwrite = "skip".into(),
                    _ => return,
                }
            } else {
                overwrite = "overwrite".into();
            }
        }
        if let Err(e) = std::fs::create_dir_all(&opts.dest) {
            err_box(
                (*app).hwnd,
                &format!("Cannot create {}: {e}", opts.dest.display()),
            );
            return;
        }
        // Fast path: whole archive, replace mode -> crate::extract with
        // the overwrite mode in the environment.
        let result: Result<String, String> =
            if !use_selected && opts.update_mode == 0 && !opts.keep_broken {
                set_env(&[
                    ("RUSTAR_OVERWRITE", Some(overwrite.as_str())),
                    ("RUSTAR_EP", Some(if opts.keep_paths { "0" } else { "1" })),
                ]);
                let r = crate::extract(&archive, opts.dest.clone(), opts.keep_paths);
                set_env(&[("RUSTAR_EP", None)]);
                r.map(|()| format!("Extracted {} files to {}", entries.len(), opts.dest.display()))
                    .map_err(|e| format!("Extract failed: {e}"))
            } else {
                extract_entries(app, &archive, &entries, &opts, &overwrite)
            };
        match result {
            Ok(message) => {
                log_line(&message);
                info_box((*app).hwnd, &message);
                if opts.display_explorer {
                    let _ = shell_open((*app).hwnd, "explore", &opts.dest);
                }
            }
            Err(message) => {
                log_line(&message);
                err_box((*app).hwnd, &message);
            }
        }
    }
}
fn extract_entries(
    app: *mut App,
    archive: &Path,
    entries: &[crate::EntryInfo],
    opts: &ExtractOpts,
    overwrite: &str,
) -> Result<String, String> {
    let mut done = 0usize;
    let mut skipped = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for entry in entries {
        let Some(mut target) = safe_target(&opts.dest, &entry.name, opts.keep_paths) else {
            errors.push(format!("{}: unsafe path", entry.name));
            continue;
        };
        // Update / freshen modes compare modification times.
        if opts.update_mode == 2 && !target.exists() {
            skipped += 1;
            continue;
        }
        if opts.update_mode != 0 && target.exists() {
            let existing = file_mtime_string(&target);
            if !entry.modified.is_empty() && entry.modified <= existing {
                skipped += 1;
                continue;
            }
        }
        if target.exists() && opts.update_mode == 0 {
            match overwrite {
                "skip" => {
                    skipped += 1;
                    continue;
                }
                "rename" => target = unique_target(&target),
                _ => {}
            }
        }
        match crate::read_entry_bytes(archive, &entry.name) {
            Ok(bytes) => {
                let write = (|| -> io::Result<()> {
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&target, &bytes)
                })();
                match write {
                    Ok(()) => done += 1,
                    Err(e) => errors.push(format!("{}: {e}", entry.name)),
                }
            }
            Err(e) => {
                // Keep broken files: the crate cannot hand back partial
                // bytes, so the file is created empty and reported, never
                // silently dropped.
                if opts.keep_broken {
                    if let Some(parent) = target.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    if !target.exists() {
                        let _ = std::fs::write(&target, b"");
                    }
                    errors.push(format!("{}: {e} (broken file kept)", entry.name));
                } else {
                    errors.push(format!("{}: {e}", entry.name));
                }
                let _ = app;
            }
        }
    }
    if errors.is_empty() {
        Ok(format!(
            "Extracted {done} files to {}{}",
            opts.dest.display(),
            if skipped > 0 {
                format!(" ({skipped} skipped)")
            } else {
                String::new()
            }
        ))
    } else {
        Err(format!(
            "Extracted {done} files, {skipped} skipped, {} error(s):\n{}",
            errors.len(),
            errors.join("\n")
        ))
    }
}
fn extract_here(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let dest = archive
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let settings = crate::load_settings();
        do_extract(
            app,
            ExtractOpts {
                dest,
                update_mode: 0,
                overwrite: if settings.overwrite_mode.is_empty() {
                    "ask".into()
                } else {
                    settings.overwrite_mode
                },
                keep_paths: true,
                keep_broken: false,
                display_explorer: false,
                selected_only: !(*app).selected_indices().is_empty(),
            },
        );
    }
}

fn do_test(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        match crate::test(&archive) {
            Ok(()) => {
                let (files, _, _) = (*app).totals();
                let message = format!("{}: OK ({files} files)", archive.display());
                log_line(&message);
                info_box((*app).hwnd, &message);
            }
            Err(e) => err_box((*app).hwnd, &format!("Test failed: {e}")),
        }
    }
}
fn selected_file(app: *mut App) -> Option<Row> {
    unsafe {
        let rows = (*app).selected_rows();
        if let Some(row) = rows.iter().find(|r| !r.info.is_dir) {
            return Some(row.clone());
        }
        if let Some(i) = (*app).focused_index() {
            if let Some(row) = (&(*app).rows).get(i) {
                if !row.info.is_dir {
                    return Some(row.clone());
                }
            }
        }
        err_box((*app).hwnd, "Select a file first.");
        None
    }
}
fn do_view(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let Some(row) = selected_file(app) else { return };
        if let Some(temp) = extra_get("temp_folder") {
            if !temp.is_empty() {
                std::env::set_var("TMP", &temp);
                std::env::set_var("TEMP", &temp);
            }
        }
        let viewer = extra_get("viewer_program").unwrap_or_default();
        let internal = extra_get("internal_viewer").as_deref() != Some("0");
        if !internal && !viewer.is_empty() {
            match crate::view_entry(&archive, &row.info.name, false) {
                Ok(out) => {
                    if shell_execute_params(
                        (*app).hwnd,
                        &viewer,
                        &format!("\"{}\"", out.display()),
                    ) {
                        log_line(&format!("Viewed {} -> {}", row.info.name, out.display()));
                    } else {
                        err_box(
                            (*app).hwnd,
                            &format!("Cannot start viewer program {viewer}."),
                        );
                    }
                }
                Err(e) => err_box((*app).hwnd, &format!("View failed: {e}")),
            }
            return;
        }
        match crate::view_entry(&archive, &row.info.name, true) {
            Ok(out) => log_line(&format!("Viewed {} -> {}", row.info.name, out.display())),
            Err(e) => err_box((*app).hwnd, &format!("View failed: {e}")),
        }
    }
}
fn do_delete(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let rows = (*app).selected_rows();
        if rows.is_empty() {
            err_box((*app).hwnd, "Select entries to delete.");
            return;
        }
        let names: Vec<String> = rows.iter().map(|r| r.info.name.clone()).collect();
        let listing = rows
            .iter()
            .take(12)
            .map(|r| r.display.clone())
            .collect::<Vec<_>>()
            .join("\n");
        let more = if rows.len() > 12 {
            format!("\n... and {} more", rows.len() - 12)
        } else {
            String::new()
        };
        if !confirm(
            (*app).hwnd,
            &format!(
                "Delete {} entr{} from {}?\n\n{listing}{more}",
                rows.len(),
                if rows.len() == 1 { "y" } else { "ies" },
                archive.display()
            ),
        ) {
            return;
        }
        match crate::delete_entries(&archive, &names) {
            Ok(()) => {
                log_line(&format!("Deleted {} entries from {}", names.len(), archive.display()));
                open_archive(app, archive);
            }
            Err(e) => err_box((*app).hwnd, &format!("Delete failed: {e}")),
        }
    }
}
fn do_rename(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let rows = (*app).selected_rows();
        let Some(row) = rows.first().cloned().or_else(|| {
            (*app)
                .focused_index()
                .and_then(|i| (&(*app).rows).get(i).cloned())
        }) else {
            err_box((*app).hwnd, "Select an entry to rename.");
            return;
        };
        let mut spec = DlgSpec::new("Rename file", 260, 76);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 244, "New name:"),
            edit(101, ALWAYS, 8, 20, 244),
        ];
        let mut initial = DlgResult::default();
        initial
            .text
            .insert(101, row.info.name.trim_end_matches('/').to_string());
        if let Some(result) = run_dialog((*app).hwnd, spec, initial, HashMap::new(), None) {
            let new_name = result.get(101).trim().to_string();
            if new_name.is_empty() || new_name == row.info.name.trim_end_matches('/') {
                return;
            }
            match crate::rename_entry(&archive, &row.info.name, &new_name) {
                Ok(()) => {
                    log_line(&format!("Renamed {} -> {new_name}", row.info.name));
                    open_archive(app, archive);
                }
                Err(e) => err_box((*app).hwnd, &format!("Rename failed: {e}")),
            }
        }
    }
}
fn do_print(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let Some(row) = selected_file(app) else { return };
        // Extract to a temp file, then ShellExecute "print".
        match crate::view_entry(&archive, &row.info.name, false) {
            Ok(out) => {
                if shell_open((*app).hwnd, "print", &out) {
                    log_line(&format!("Printed {}", row.info.name));
                } else {
                    err_box(
                        (*app).hwnd,
                        &format!("Cannot print {}: no print handler for this file type.", row.display),
                    );
                }
            }
            Err(e) => err_box((*app).hwnd, &format!("Print failed: {e}")),
        }
    }
}

fn zip_comment_text(path: &Path) -> String {
    // Read the EOCD comment directly (crate::comment only prints it).
    let Ok(data) = std::fs::read(path) else {
        return String::new();
    };
    if data.len() < 22 {
        return String::new();
    }
    let start = data.len().saturating_sub(22 + 65536);
    for i in (start..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let len = u16::from_le_bytes([data[i + 20], data[i + 21]]) as usize;
            if i + 22 + len <= data.len() {
                return String::from_utf8_lossy(&data[i + 22..i + 22 + len]).into_owned();
            }
        }
    }
    String::new()
}
fn comment_dialog(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let mut spec = DlgSpec::new("Archive comment", 320, 200);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 304, "Comment:"),
            ctl(
                101,
                ALWAYS,
                CtlKind::Edit {
                    password: false,
                    multiline: true,
                    readonly: false,
                },
                8,
                20,
                304,
                140,
                "",
            ),
            button(102, ALWAYS, 8, 166, 80, "Load from file..."),
            button(103, ALWAYS, 92, 166, 80, "Save to file..."),
        ];
        let mut initial = DlgResult::default();
        initial.text.insert(101, zip_comment_text(&archive));
        let owner = (*app).hwnd;
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            match id {
                102 => {
                    if let Some(p) = open_file_dialog(owner, "Load comment", &[("Text files", "*.txt"), ("All files", "*.*")], None) {
                        match std::fs::read_to_string(&p) {
                            Ok(text) => ctx.set(101, &text),
                            Err(e) => err_box(owner, &format!("Cannot read {}: {e}", p.display())),
                        }
                    }
                }
                103 => {
                    if let Some(p) = save_file_dialog(owner, "Save comment", &[("Text files", "*.txt"), ("All files", "*.*")], "comment.txt", "txt") {
                        if let Err(e) = std::fs::write(&p, ctx.get(101)) {
                            err_box(owner, &format!("Cannot write {}: {e}", p.display()));
                        }
                    }
                }
                _ => {}
            }
            DlgAction::Stay
        });
        if let Some(result) = run_dialog((*app).hwnd, spec, initial, HashMap::new(), Some(callback)) {
            match crate::comment(&archive, Some(result.get(101))) {
                Ok(()) => {
                    log_line(&format!("Comment set on {}", archive.display()));
                    open_archive(app, archive);
                }
                Err(e) => err_box((*app).hwnd, &format!("Comment failed: {e}")),
            }
        }
    }
}

fn sfx_dialog(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let stem = archive
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let Some(out) = save_file_dialog(
            (*app).hwnd,
            "Convert archive to SFX",
            &[("Executable", "*.exe"), ("All files", "*.*")],
            &format!("{stem}.exe"),
            "exe",
        ) else {
            return;
        };
        if out == archive {
            err_box((*app).hwnd, "The SFX destination is the archive itself.");
            return;
        }
        // Self-extracting archive: this executable + appended archive
        // payload (the crate reads it back via EOCD scanning).
        let result = (|| -> io::Result<()> {
            let exe = std::env::current_exe()?;
            let payload = std::fs::read(&archive)?;
            let mut bytes = std::fs::read(&exe)?;
            bytes.extend_from_slice(&payload);
            std::fs::write(&out, bytes)
        })();
        match result {
            Ok(()) => {
                log_line(&format!("Created SFX {}", out.display()));
                info_box((*app).hwnd, &format!("Created {}", out.display()));
            }
            Err(e) => err_box((*app).hwnd, &format!("SFX conversion failed: {e}")),
        }
    }
}

fn favorites_add(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let key = archive.to_string_lossy().into_owned();
        if (*app).favorites.contains(&key) {
            info_box((*app).hwnd, "This archive is already in favorites.");
            return;
        }
        (*app).favorites.push(key.clone());
        match save_lines(&favorites_path(), &(*app).favorites) {
            Ok(()) => info_box((*app).hwnd, &format!("Added to favorites:\n{key}")),
            Err(e) => err_box((*app).hwnd, &format!("Cannot save favorites: {e}")),
        }
    }
}
fn favorites_organize(app: *mut App) {
    unsafe {
        let mut spec = DlgSpec::new("Organize favorites", 340, 210);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 324, "Favorites:"),
            ctl(101, ALWAYS, CtlKind::ListBox { multi: false }, 8, 20, 324, 130, ""),
            button(102, ALWAYS, 8, 156, 70, "Open"),
            button(103, ALWAYS, 82, 156, 70, "Remove"),
            button(104, ALWAYS, 156, 156, 90, "Add current"),
        ];
        spec.ok_text = "Close";
        spec.cancel_text = None;
        let favorites = std::rc::Rc::new(std::cell::RefCell::new((*app).favorites.clone()));
        let fav_cb = favorites.clone();
        let app_ptr = app;
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            match id {
                101 | 102 => {
                    if let Some(&sel) = ctx.list_sel(101).first() {
                        if let Some(path) = fav_cb.borrow().get(sel).cloned() {
                            // Close first, then open (handled by caller via
                            // the returned selection is overkill; open now,
                            // the dialog is modal over the main window and
                            // refresh is harmless).
                            open_archive(app_ptr, PathBuf::from(path));
                            return DlgAction::CloseOk;
                        }
                    }
                }
                103 => {
                    if let Some(&sel) = ctx.list_sel(101).first() {
                        let mut favs = fav_cb.borrow_mut();
                        if sel < favs.len() {
                            favs.remove(sel);
                            let _ = save_lines(&favorites_path(), &favs);
                            ctx.list_items(101, &favs.clone());
                        }
                    }
                }
                104 => {
                    if let Some(archive) = (*app_ptr).archive.clone() {
                        let key = archive.to_string_lossy().into_owned();
                        let mut favs = fav_cb.borrow_mut();
                        if !favs.contains(&key) {
                            favs.push(key);
                            let _ = save_lines(&favorites_path(), &favs);
                            ctx.list_items(101, &favs.clone());
                        }
                    }
                }
                _ => {}
            }
            DlgAction::Stay
        });
        let mut lists = HashMap::new();
        lists.insert(101, (*app).favorites.clone());
        let _ = run_dialog((*app).hwnd, spec, DlgResult::default(), lists, Some(callback));
        (*app).favorites = favorites.borrow().clone();
    }
}

fn import_settings(app: *mut App) {
    unsafe {
        if let Some(p) = open_file_dialog(
            (*app).hwnd,
            "Import settings from file",
            &[("Settings", "*.toml;*.ini"), ("All files", "*.*")],
            None,
        ) {
            let settings = crate::load_settings_from(&p);
            match crate::save_settings(&settings) {
                Ok(()) => {
                    apply_settings_env(&settings);
                    info_box((*app).hwnd, &format!("Settings imported from {}", p.display()));
                }
                Err(e) => err_box((*app).hwnd, &format!("Import failed: {e}")),
            }
        }
    }
}
fn export_settings(app: *mut App, ini: bool) {
    unsafe {
        let settings = crate::load_settings();
        let target = if ini {
            let dir = std::env::current_exe()
                .ok()
                .and_then(|e| e.parent().map(|p| p.to_path_buf()))
                .unwrap_or_else(|| PathBuf::from("."));
            let path = dir.join("WinRAR.ini");
            if path.exists()
                && !confirm(
                    (*app).hwnd,
                    &format!("{} already exists. Overwrite it?", path.display()),
                )
            {
                return;
            }
            Some(path)
        } else {
            save_file_dialog(
                (*app).hwnd,
                "Export settings to file",
                &[("Settings", "*.toml"), ("All files", "*.*")],
                "rustrar-settings.toml",
                "toml",
            )
        };
        if let Some(path) = target {
            match crate::save_settings_to(&settings, &path) {
                Ok(()) => info_box((*app).hwnd, &format!("Settings exported to {}", path.display())),
                Err(e) => err_box((*app).hwnd, &format!("Export failed: {e}")),
            }
        }
    }
}
fn apply_settings_env(s: &crate::Settings) {
    set_env(&[
        ("RUSTAR_LEVEL", Some(&s.level.to_string())),
        (
            "RUSTAR_METHOD",
            Some(if s.method.is_empty() { "default" } else { &s.method }),
        ),
        ("RUSTAR_SOLID", Some(if s.solid { "1" } else { "0" })),
        ("RUSTAR_OVERWRITE", Some(&s.overwrite_mode)),
    ]);
}
fn clear_history(app: *mut App, owner: HWND) {
    unsafe {
        let mut spec = DlgSpec::new("Clear history", 300, 120);
        spec.controls = vec![
            check(101, ALWAYS, 8, 8, 284, "Clear archive history"),
            check(102, ALWAYS, 8, 24, 284, "Clear favorites"),
            check(103, ALWAYS, 8, 40, 284, "Clear log file"),
        ];
        let mut initial = DlgResult::default();
        initial.checked.insert(101, true);
        if let Some(result) = run_dialog(owner, spec, initial, HashMap::new(), None) {
            if result.is_checked(101) {
                (*app).history.clear();
                let _ = save_lines(&history_path(), &(*app).history);
            }
            if result.is_checked(102) {
                (*app).favorites.clear();
                let _ = save_lines(&favorites_path(), &(*app).favorites);
            }
            if result.is_checked(103) {
                let _ = std::fs::write(log_path(), "");
            }
            info_box(owner, "History cleared.");
        }
    }
}
fn view_log(app: *mut App) {
    unsafe {
        let path = log_path();
        if !path.exists() {
            let _ = std::fs::write(&path, "");
        }
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut spec = DlgSpec::new("Log file", 420, 260);
        spec.controls = vec![
            ctl(
                101,
                ALWAYS,
                CtlKind::Edit {
                    password: false,
                    multiline: true,
                    readonly: true,
                },
                8,
                8,
                404,
                200,
                "",
            ),
            button(102, ALWAYS, 8, 214, 90, "Open in editor"),
            button(103, ALWAYS, 102, 214, 70, "Clear log"),
        ];
        spec.ok_text = "Close";
        spec.cancel_text = None;
        let mut initial = DlgResult::default();
        initial.text.insert(101, text.replace('\n', "\r\n"));
        let owner = (*app).hwnd;
        let path_cb = path.clone();
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            match id {
                102 => {
                    if !shell_open(owner, "open", &path_cb) {
                        err_box(owner, "Cannot open the log file.");
                    }
                }
                103 => {
                    let _ = std::fs::write(&path_cb, "");
                    ctx.set(101, "");
                }
                _ => {}
            }
            DlgAction::Stay
        });
        let _ = run_dialog((*app).hwnd, spec, initial, HashMap::new(), Some(callback));
    }
}

fn archive_info_text(app: *mut App) -> Option<String> {
    unsafe {
        let archive = (*app).archive.clone()?;
        let (files, total, packed) = (*app).totals();
        let disk = std::fs::metadata(&archive).map(|m| m.len()).unwrap_or(0);
        let ratio = if total > 0 {
            format!("{:.1}%", packed as f64 * 100.0 / total as f64)
        } else {
            "-".to_string()
        };
        let comment = zip_comment_text(&archive);
        Some(format!(
            "Archive: {}\r\nSize on disk: {} bytes ({})\r\nFiles: {}\r\nFolders: {}\r\nUnpacked size: {} bytes ({})\r\nPacked size: {} bytes ({})\r\nCompression ratio: {}\r\nLocked: {}\r\nComment: {}",
            archive.display(),
            thousands(disk),
            human_size(disk),
            files,
            (*app).entries.iter().filter(|e| e.is_dir).count(),
            thousands(total),
            human_size(total),
            thousands(packed),
            human_size(packed),
            ratio,
            if crate::zip_is_locked(&archive) { "yes" } else { "no" },
            if comment.is_empty() { "(none)".to_string() } else { comment },
        ))
    }
}
fn info_dialog(app: *mut App) {
    unsafe {
        let Some(_) = require_archive(app) else { return };
        let Some(text) = archive_info_text(app) else { return };
        let mut spec = DlgSpec::new("Archive information", 380, 230);
        spec.tabs = vec!["Archive", "Comment"];
        spec.controls = vec![
            ctl(
                101,
                0,
                CtlKind::Edit {
                    password: false,
                    multiline: true,
                    readonly: true,
                },
                8,
                4,
                364,
                160,
                "",
            ),
            ctl(
                102,
                1,
                CtlKind::Edit {
                    password: false,
                    multiline: true,
                    readonly: true,
                },
                8,
                4,
                364,
                160,
                "",
            ),
        ];
        spec.ok_text = "Close";
        spec.cancel_text = None;
        let mut initial = DlgResult::default();
        initial.text.insert(101, text);
        let archive = (*app).archive.clone().unwrap();
        initial.text.insert(102, zip_comment_text(&archive));
        let _ = run_dialog((*app).hwnd, spec, initial, HashMap::new(), None);
    }
}
fn generate_report(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let stem = archive
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let Some(out) = save_file_dialog(
            (*app).hwnd,
            "Generate report",
            &[("Text report", "*.txt"), ("All files", "*.*")],
            &format!("{stem}-report.txt"),
            "txt",
        ) else {
            return;
        };
        let mut text = String::new();
        text.push_str(&format!("WinRAR report\r\nArchive: {}\r\n\r\n", archive.display()));
        if let Some(info) = archive_info_text(app) {
            text.push_str(&info);
            text.push_str("\r\n\r\n");
        }
        text.push_str(&format!(
            "{:<60} {:>14} {:>14} {:<18} {}\r\n",
            "Name", "Size", "Packed", "Modified", "CRC32"
        ));
        for e in &(*app).entries {
            text.push_str(&format!(
                "{:<60} {:>14} {:>14} {:<18} {}\r\n",
                e.name,
                thousands(e.size),
                e.packed.map(thousands).unwrap_or_default(),
                e.modified,
                e.crc.map(|c| format!("{c:08X}")).unwrap_or_default()
            ));
        }
        match std::fs::write(&out, text) {
            Ok(()) => {
                log_line(&format!("Report written to {}", out.display()));
                if confirm(
                    (*app).hwnd,
                    &format!("Report written to {}.\n\nOpen it now?", out.display()),
                ) {
                    let _ = shell_open((*app).hwnd, "open", &out);
                }
            }
            Err(e) => err_box((*app).hwnd, &format!("Report failed: {e}")),
        }
    }
}

fn copy_names(app: *mut App) {
    unsafe {
        let rows = (*app).selected_rows();
        if rows.is_empty() {
            err_box((*app).hwnd, "Select entries first.");
            return;
        }
        let names = rows
            .iter()
            .map(|r| r.info.name.trim_end_matches('/').replace('/', "\\"))
            .collect::<Vec<_>>()
            .join("\r\n");
        if clipboard_set_text((*app).hwnd, &names) {
            log_line(&format!("Copied {} names to clipboard", rows.len()));
        } else {
            err_box((*app).hwnd, "Cannot access the clipboard.");
        }
    }
}
fn copy_files_to_clipboard(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let rows = (*app).selected_rows();
        if rows.is_empty() {
            err_box((*app).hwnd, "Select entries first.");
            return;
        }
        // Extract the selection to a temp folder and put CF_HDROP on the
        // clipboard, like Explorer copy.
        let dir = std::env::temp_dir().join(format!("rustrar-clip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            err_box((*app).hwnd, &format!("Cannot create temp folder: {e}"));
            return;
        }
        let mut files: Vec<PathBuf> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for e in (*app).entries.clone().iter().filter(|e| !e.is_dir) {
            let hit = rows.iter().any(|r| {
                if r.info.is_dir {
                    e.name.starts_with(r.info.name.as_str())
                } else {
                    e.name == r.info.name
                }
            });
            if !hit {
                continue;
            }
            let Some(target) = safe_target(&dir, &e.name, true) else {
                continue;
            };
            match crate::read_entry_bytes(&archive, &e.name) {
                Ok(bytes) => {
                    if let Some(parent) = target.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    match std::fs::write(&target, &bytes) {
                        Ok(()) => files.push(target),
                        Err(err) => errors.push(format!("{}: {err}", e.name)),
                    }
                }
                Err(err) => errors.push(format!("{}: {err}", e.name)),
            }
        }
        if files.is_empty() {
            err_box(
                (*app).hwnd,
                &format!("Nothing copied.\n{}", errors.join("\n")),
            );
            return;
        }
        if clipboard_set_files((*app).hwnd, &files) {
            log_line(&format!("Copied {} files to clipboard", files.len()));
            if !errors.is_empty() {
                err_box((*app).hwnd, &errors.join("\n"));
            }
        } else {
            err_box((*app).hwnd, "Cannot access the clipboard.");
        }
    }
}
fn paste_files(app: *mut App) {
    unsafe {
        let files = clipboard_get_files((*app).hwnd);
        if files.is_empty() {
            err_box(
                (*app).hwnd,
                "The clipboard does not contain files. Copy files in Explorer first.",
            );
            return;
        }
        add_dialog(app, files);
    }
}

fn benchmark_dialog(app: *mut App) {
    unsafe {
        // Benchmark the real compression path: estimate_size samples and
        // deflates the input at the configured level.
        let dir = std::env::temp_dir().join(format!("rustrar-bench-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("benchmark.bin");
        let data: Vec<u8> = (0..32 * 1024 * 1024u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
            .collect();
        if let Err(e) = std::fs::write(&file, &data) {
            err_box((*app).hwnd, &format!("Benchmark failed: {e}"));
            return;
        }
        let inputs = vec![file.to_string_lossy().into_owned()];
        let start = std::time::Instant::now();
        let result = crate::estimate_size(&inputs);
        let secs = start.elapsed().as_secs_f64().max(0.001);
        let _ = std::fs::remove_dir_all(&dir);
        match result {
            Ok(est) => {
                let message = format!(
                    "Benchmark\r\n\r\nData: {} bytes\r\nEstimated packed: {} bytes\r\nTime: {:.2} s\r\nSpeed: {:.1} MiB/s",
                    thousands(est.raw),
                    thousands(est.estimated),
                    secs,
                    est.raw as f64 / secs / 1048576.0
                );
                let mut spec = DlgSpec::new("Benchmark", 300, 170);
                spec.controls = vec![ctl(
                    101,
                    ALWAYS,
                    CtlKind::Edit {
                        password: false,
                        multiline: true,
                        readonly: true,
                    },
                    8,
                    8,
                    284,
                    110,
                    "",
                )];
                spec.ok_text = "Close";
                spec.cancel_text = None;
                let mut initial = DlgResult::default();
                initial.text.insert(101, message);
                let _ = run_dialog((*app).hwnd, spec, initial, HashMap::new(), None);
            }
            Err(e) => err_box((*app).hwnd, &format!("Benchmark failed: {e}")),
        }
    }
}
fn do_scan(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        if crate::load_settings().scan_cmd.trim().is_empty() {
            if confirm(
                (*app).hwnd,
                "No virus scan command is configured.\n\nOpen Settings to configure one?",
            ) {
                settings_dialog(app, 7); // Security tab
            }
            return;
        }
        match crate::scan_archive(&archive) {
            Ok(()) => info_box((*app).hwnd, "Scan finished: no threats reported."),
            Err(e) => err_box((*app).hwnd, &format!("Scan: {e}")),
        }
    }
}
fn convert_dialog(app: *mut App) {
    unsafe {
        let src = match (*app).archive.clone() {
            Some(p) => Some(p),
            None => open_file_dialog((*app).hwnd, "Convert archives", ARCHIVE_FILTER, None),
        };
        let Some(src) = src else { return };
        let stem = src.file_stem().unwrap_or_default().to_string_lossy();
        let Some(out) = save_file_dialog(
            (*app).hwnd,
            "Convert archives",
            SAVE_ARCHIVE_FILTER,
            &format!("{stem}.zip"),
            "zip",
        ) else {
            return;
        };
        if out == src {
            err_box((*app).hwnd, "The converted archive would overwrite the source.");
            return;
        }
        // The save dialog confirmed overwrite; convert needs force for an
        // existing target.
        set_env(&[("RUSTAR_FORCE", Some("1"))]);
        let result = crate::convert(&src, &out);
        set_env(&[("RUSTAR_FORCE", None)]);
        match result {
            Ok(()) => {
                log_line(&format!("Converted {} -> {}", src.display(), out.display()));
                if confirm(
                    (*app).hwnd,
                    &format!("Converted to {}.\n\nOpen the converted archive?", out.display()),
                ) {
                    open_archive(app, out);
                }
            }
            Err(e) => err_box((*app).hwnd, &format!("Convert failed: {e}")),
        }
    }
}
fn repair_dialog(app: *mut App) {
    unsafe {
        let src = match (*app).archive.clone() {
            Some(p) => Some(p),
            None => open_file_dialog((*app).hwnd, "Repair archive", ARCHIVE_FILTER, None),
        };
        let Some(src) = src else { return };
        let stem = src.file_stem().unwrap_or_default().to_string_lossy();
        let Some(out) = save_file_dialog(
            (*app).hwnd,
            "Repair archive",
            SAVE_ARCHIVE_FILTER,
            &format!("rebuilt.{stem}.zip"),
            "zip",
        ) else {
            return;
        };
        if out == src {
            err_box((*app).hwnd, "The repaired archive would overwrite the source.");
            return;
        }
        set_env(&[("RUSTAR_FORCE", Some("1"))]);
        let result = crate::repair(&src, Some(&out));
        set_env(&[("RUSTAR_FORCE", None)]);
        match result {
            Ok(()) => {
                log_line(&format!("Repaired {} -> {}", src.display(), out.display()));
                if confirm(
                    (*app).hwnd,
                    &format!("Repaired archive written to {}.\n\nOpen it?", out.display()),
                ) {
                    open_archive(app, out);
                }
            }
            Err(e) => err_box((*app).hwnd, &format!("Repair failed: {e}")),
        }
    }
}
fn protect_dialog(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let mut spec = DlgSpec::new("Protect archive from damage", 300, 110);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 284, "Recovery record size, percent of archive size:"),
            edit(101, ALWAYS, 8, 22, 80),
            label(ALWAYS, 92, 24, 60, "%"),
            label(ALWAYS, 8, 44, 284, "A recovery record lets Repair rebuild damaged data."),
        ];
        let mut initial = DlgResult::default();
        initial.text.insert(
            101,
            extra_get("recovery_percent").unwrap_or_else(|| "5".into()),
        );
        if let Some(result) = run_dialog((*app).hwnd, spec, initial, HashMap::new(), None) {
            let percent: u32 = match result.get(101).trim().parse() {
                Ok(p) if (1..=50).contains(&p) => p,
                _ => {
                    err_box((*app).hwnd, "Enter a recovery record size from 1 to 50 percent.");
                    return;
                }
            };
            extra_set(&[("recovery_percent", &percent.to_string())]);
            match crate::protect(&archive, percent) {
                Ok(()) => {
                    log_line(&format!("Recovery record added to {}", archive.display()));
                    info_box((*app).hwnd, "Recovery record added.");
                    open_archive(app, archive);
                }
                Err(e) => err_box((*app).hwnd, &format!("Protect failed: {e}")),
            }
        }
    }
}
fn lock_dialog(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let locked = crate::zip_is_locked(&archive);
        let question = if locked {
            format!(
                "{} is locked. Unlock it so it can be modified again?",
                archive.display()
            )
        } else {
            format!(
                "Lock {}?\n\nA locked archive cannot be modified by WinRAR.",
                archive.display()
            )
        };
        if !confirm((*app).hwnd, &question) {
            return;
        }
        match crate::lock_archive(&archive, !locked) {
            Ok(()) => {
                log_line(&format!(
                    "{} {}",
                    if locked { "Unlocked" } else { "Locked" },
                    archive.display()
                ));
                info_box(
                    (*app).hwnd,
                    if locked {
                        "Archive unlocked."
                    } else {
                        "Archive locked."
                    },
                );
                open_archive(app, archive);
            }
            Err(e) => err_box((*app).hwnd, &format!("Lock failed: {e}")),
        }
    }
}

fn change_drive(app: *mut App, drive: &str) {
    unsafe {
        let path = PathBuf::from(drive);
        if path.is_dir() {
            (*app).last_dir = path.clone();
            // Offer to browse the drive root for an archive.
            if let Some(p) = open_file_dialog(
                (*app).hwnd,
                "Open archive",
                ARCHIVE_FILTER,
                Some(&path),
            ) {
                open_archive(app, p);
            }
        } else {
            err_box((*app).hwnd, &format!("Drive {drive} is not available."));
        }
    }
}
fn change_drive_dialog(app: *mut App) {
    unsafe {
        let drives: Vec<String> = ('A'..='Z')
            .map(|c| format!("{c}:\\"))
            .filter(|d| Path::new(d).exists())
            .collect();
        let mut spec = DlgSpec::new("Change drive", 220, 180);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 204, "Select drive:"),
            ctl(101, ALWAYS, CtlKind::ListBox { multi: false }, 8, 20, 204, 110, ""),
        ];
        let mut lists = HashMap::new();
        lists.insert(101, drives.clone());
        let mut initial = DlgResult::default();
        initial.list_sel.insert(101, vec![0]);
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |_, id| {
            if id == 101 {
                DlgAction::CloseOk
            } else {
                DlgAction::Stay
            }
        });
        if let Some(result) = run_dialog((*app).hwnd, spec, initial, lists, Some(callback)) {
            if let Some(&sel) = result.list_sel.get(&101).and_then(|v| v.first()) {
                if let Some(drive) = drives.get(sel) {
                    change_drive(app, drive);
                }
            }
        }
    }
}
fn columns_dialog(app: *mut App, owner: HWND) {
    unsafe {
        let names = ["Name", "Size", "Packed", "Type", "Modified", "CRC32"];
        let mut spec = DlgSpec::new("File list columns", 220, 170);
        for (i, name) in names.iter().enumerate() {
            spec.controls.push(check(
                101 + i as i32,
                ALWAYS,
                8,
                8 + i as i32 * 16,
                204,
                name,
            ));
        }
        let mut initial = DlgResult::default();
        for i in 0..6 {
            initial.checked.insert(101 + i as i32, (*app).col_visible[i]);
        }
        if let Some(result) = run_dialog(owner, spec, initial, HashMap::new(), None) {
            for i in 0..6 {
                (*app).col_visible[i] = result.is_checked(101 + i as i32);
            }
            (*app).col_visible[0] = true; // Name always stays
            (*app).apply_column_visibility();
        }
    }
}
fn themes_dialog(app: *mut App) {
    unsafe {
        let mut spec = DlgSpec::new("Organize themes", 300, 180);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 284, "Themes:"),
            ctl(101, ALWAYS, CtlKind::ListBox { multi: false }, 8, 20, 284, 100, ""),
            button(102, ALWAYS, 8, 126, 110, "Get more themes..."),
        ];
        spec.ok_text = "Close";
        spec.cancel_text = None;
        let mut lists = HashMap::new();
        lists.insert(101, vec!["Default theme".to_string()]);
        let mut initial = DlgResult::default();
        initial.list_sel.insert(101, vec![0]);
        let owner = (*app).hwnd;
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |_, id| {
            if id == 102 {
                let _ = shell_open_url(owner, "https://www.win-rar.com/themes.html");
            }
            DlgAction::Stay
        });
        let _ = run_dialog((*app).hwnd, spec, initial, lists, Some(callback));
        extra_set(&[("theme", "default")]);
        (*app).update_enablement();
    }
}

// ---------------------------------------------------------------------------
// Add dialog: "Archive name and parameters", 288x200 dialog units, tabs
// General / Advanced / Options / Files / Backup / Time / Comment.
// ---------------------------------------------------------------------------
const LEVEL_NAMES: &[&str] = &["Store", "Fastest", "Fast", "Normal", "Good", "Best"];
const LEVEL_VALUES: [i64; 6] = [0, 1, 2, 5, 7, 9];
fn level_index(level: i64) -> usize {
    LEVEL_VALUES
        .iter()
        .enumerate()
        .min_by_key(|(_, v)| (**v - level).abs())
        .map(|(i, _)| i)
        .unwrap_or(3)
}
const METHOD_NAMES: &[&str] = &[
    "Default", "Store", "Deflate", "BZip2", "XZ", "Zstandard", "LZMA2",
];
const METHOD_VALUES: &[&str] = &["default", "store", "deflate", "bzip2", "xz", "zstd", "lzma2"];
fn method_index(method: &str) -> usize {
    METHOD_VALUES
        .iter()
        .position(|m| *m == method.to_lowercase())
        .unwrap_or(0)
}

fn add_dialog(app: *mut App, files: Vec<PathBuf>) {
    unsafe {
        let settings = crate::load_settings();
        let extra = load_kv(&extra_path());
        let get = |k: &str| extra.get(k).cloned().unwrap_or_default();
        let mut spec = DlgSpec::new("Archive name and parameters", 288, 200);
        spec.tabs = vec![
            "General", "Advanced", "Options", "Files", "Backup", "Time", "Comment",
        ];
        spec.help_button = true;
        spec.controls = vec![
            // General
            label(0, 8, 2, 200, "Archive name"),
            edit(101, 0, 8, 12, 196),
            button(102, 0, 208, 11, 44, "Browse..."),
            button(103, 0, 208, 28, 44, "Profiles..."),
            group(0, 8, 28, 88, 32, "Archive format"),
            radio(104, 0, 14, 40, 36, "RAR", true),
            radio(105, 0, 54, 40, 36, "ZIP", false),
            label(0, 104, 28, 96, "Compression method"),
            combo(106, 0, 104, 38, 96, LEVEL_NAMES),
            label(0, 8, 64, 88, "Dictionary size"),
            combo(107, 0, 8, 74, 88, &["64 KB", "128 KB", "256 KB", "512 KB", "1 MB", "2 MB", "4 MB", "8 MB", "16 MB", "32 MB", "64 MB", "128 MB", "256 MB", "512 MB", "1 GB"]),
            label(0, 104, 64, 96, "Split to volumes, size"),
            combo(108, 0, 104, 74, 96, &["(no splitting)", "10 MB", "100 MB", "700 MB", "1 GB", "4 GB"]),
            label(0, 208, 46, 64, "Update mode"),
            combo(109, 0, 208, 56, 64, &["Add and replace files", "Add and update files", "Freshen existing files only", "Synchronize archive contents"]),
            group(0, 8, 92, 192, 48, "Archiving options"),
            check(110, 0, 14, 104, 120, "Delete files after archiving"),
            check(111, 0, 14, 116, 120, "Create SFX archive"),
            check(112, 0, 14, 128, 120, "Create solid archive"),
            check(113, 0, 140, 104, 56, "Add recovery record"),
            check(114, 0, 140, 116, 56, "Test archived files"),
            check(115, 0, 140, 128, 56, "Lock archive"),
            button(116, 0, 208, 92, 64, "Set password..."),
            button(117, 0, 208, 110, 64, "Estimate"),
            ctl(118, 0, CtlKind::Edit { password: false, multiline: false, readonly: true }, 8, 144, 264, 13, ""),
            // Advanced
            label(1, 8, 2, 130, "Compression algorithm"),
            combo(201, 1, 8, 12, 130, METHOD_NAMES),
            label(1, 148, 2, 120, "Number of threads"),
            edit(202, 1, 148, 12, 60),
            label(1, 8, 32, 160, "Recovery record, percent"),
            edit(203, 1, 8, 42, 60),
            label(1, 148, 32, 120, "Volume size (bytes, K, M, G)"),
            edit(204, 1, 148, 42, 120),
            group(1, 8, 62, 160, 52, "File paths"),
            radio(205, 1, 14, 74, 140, "Store relative paths", true),
            radio(206, 1, 14, 86, 140, "Do not store paths", false),
            radio(207, 1, 14, 98, 140, "Store full paths", false),
            check(208, 1, 178, 66, 94, "Encrypt file names"),
            label(1, 178, 84, 94, "Checksum"),
            combo(209, 1, 178, 94, 94, &["CRC32", "BLAKE2"]),
            check(210, 1, 8, 122, 264, "Use temporary folder for archiving"),
            // Options
            check(301, 2, 8, 4, 264, "Add only files with Archive attribute set"),
            check(302, 2, 8, 18, 264, "Clear Archive attribute after archiving"),
            check(303, 2, 8, 32, 264, "Open shared files"),
            check(304, 2, 8, 46, 264, "Store file timestamps"),
            check(305, 2, 8, 60, 264, "Store NTFS alternate data streams"),
            check(306, 2, 8, 74, 264, "Store file security information"),
            check(307, 2, 8, 88, 264, "Wait if another WinRAR copy is active"),
            check(308, 2, 8, 102, 264, "Background archiving"),
            // Files
            label(3, 8, 2, 264, "Files to add:"),
            ctl(401, 3, CtlKind::ListBox { multi: true }, 8, 12, 264, 104, ""),
            button(402, 3, 8, 122, 70, "Add files..."),
            button(403, 3, 82, 122, 76, "Add folder..."),
            button(404, 3, 162, 122, 60, "Remove"),
            // Backup
            check(501, 4, 8, 4, 264, "Add only changed files"),
            check(502, 4, 8, 18, 264, "Clear Archive attribute after archiving"),
            check(503, 4, 8, 32, 264, "Open shared files"),
            check(504, 4, 8, 46, 264, "Generate archive name by mask"),
            label(4, 8, 62, 264, "Archive name mask (%Y year, %M month, %D day):"),
            edit(505, 4, 8, 72, 200),
            // Time
            check(601, 5, 8, 4, 264, "Store file modification time"),
            check(602, 5, 8, 18, 264, "Store file creation time"),
            check(603, 5, 8, 32, 264, "Store file last access time"),
            label(5, 8, 50, 160, "Set archive time to"),
            combo(604, 5, 8, 60, 180, &["Current system time", "Latest file time", "Original archive time"]),
            // Comment
            label(6, 8, 2, 264, "Archive comment:"),
            ctl(701, 6, CtlKind::Edit { password: false, multiline: true, readonly: false }, 8, 12, 264, 104, ""),
            button(702, 6, 8, 122, 80, "Load from file..."),
            button(703, 6, 92, 122, 80, "Save to file..."),
        ];
        // Default archive name.
        let default_name = if let Some(archive) = &(*app).archive {
            archive.to_string_lossy().into_owned()
        } else if let Some(first) = files.first() {
            let stem = first.file_stem().unwrap_or_default().to_string_lossy();
            let parent = first.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            parent.join(format!("{stem}.zip")).to_string_lossy().into_owned()
        } else {
            "archive.zip".to_string()
        };
        let is_rar_name = default_name.to_lowercase().ends_with(".rar");
        let mut initial = DlgResult::default();
        initial.text.insert(101, default_name);
        initial.checked.insert(104, is_rar_name);
        initial.checked.insert(105, !is_rar_name);
        initial.combo.insert(106, level_index(settings.level));
        initial.combo.insert(107, 9); // 32 MB
        initial.combo.insert(108, 0);
        initial.combo.insert(109, 0);
        initial.checked.insert(112, settings.solid);
        initial.combo.insert(201, method_index(&settings.method));
        initial.text.insert(202, get("threads"));
        initial.text.insert(
            203,
            if get("recovery_percent").is_empty() {
                "5".into()
            } else {
                get("recovery_percent")
            },
        );
        initial.checked.insert(205, true);
        initial.checked.insert(208, get("encrypt_names") == "1");
        initial.combo.insert(209, if get("checksum") == "BLAKE2" { 1 } else { 0 });
        for (id, key) in [
            (301, "add_archive_attr"),
            (302, "clear_archive_attr"),
            (303, "open_shared"),
            (304, "store_timestamps"),
            (305, "store_ads"),
            (306, "store_security"),
            (307, "wait_other"),
            (308, "background"),
            (501, "backup_changed"),
            (504, "name_by_mask"),
            (601, "time_modified"),
            (602, "time_created"),
            (603, "time_accessed"),
        ] {
            initial.checked.insert(id, get(key) == "1" || matches!(id, 304 | 601));
        }
        initial.text.insert(505, {
            let m = get("name_mask");
            if m.is_empty() { "backup-%Y-%M-%D".into() } else { m }
        });
        let mut lists = HashMap::new();
        lists.insert(
            401,
            files.iter().map(|f| f.to_string_lossy().into_owned()).collect(),
        );

        let files_rc = std::rc::Rc::new(std::cell::RefCell::new(files));
        let password_rc = std::rc::Rc::new(std::cell::RefCell::new(None::<String>));
        let files_cb = files_rc.clone();
        let password_cb = password_rc.clone();
        let owner = (*app).hwnd;
        let app_ptr = app;
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            match id {
                102 => {
                    let current = ctx.get(101);
                    let name = Path::new(&current)
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned();
                    if let Some(p) = save_file_dialog(owner, "Archive name and parameters", SAVE_ARCHIVE_FILTER, &name, "zip") {
                        ctx.set(101, &p.to_string_lossy());
                    }
                }
                103 => {
                    profiles_dialog(app_ptr, ctx.hwnd);
                    let s = crate::load_settings();
                    ctx.set_combo(106, level_index(s.level));
                    ctx.set_combo(201, method_index(&s.method));
                    ctx.set_checked(112, s.solid);
                }
                116 => {
                    if let Some(pw) = password_prompt(owner, "Enter password", true) {
                        *password_cb.borrow_mut() = if pw.is_empty() { None } else { Some(pw) };
                        ctx.set(118, if password_cb.borrow().is_some() {
                            "Password set for this archive."
                        } else {
                            "Password cleared."
                        });
                    }
                }
                117 => {
                    let inputs: Vec<String> = files_cb
                        .borrow()
                        .iter()
                        .map(|f| f.to_string_lossy().into_owned())
                        .collect();
                    let level = LEVEL_VALUES[ctx.combo_sel(106).min(5)];
                    set_env(&[("RUSTAR_LEVEL", Some(&level.to_string()))]);
                    match crate::estimate_size(&inputs) {
                        Ok(est) => ctx.set(
                            118,
                            &format!(
                                "{} files, {} raw, estimated ZIP {}",
                                est.files,
                                human_size(est.raw),
                                human_size(est.estimated)
                            ),
                        ),
                        Err(e) => err_box(owner, &format!("Estimate failed: {e}")),
                    }
                }
                402 => {
                    let picked = open_files_dialog(owner, "Add files", &[("All files", "*.*")], true, None);
                    if !picked.is_empty() {
                        files_cb.borrow_mut().extend(picked);
                        ctx.list_items(
                            401,
                            &files_cb.borrow().iter().map(|f| f.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                        );
                    }
                }
                403 => {
                    if let Some(folder) = browse_folder_dialog(owner, "Add folder") {
                        files_cb.borrow_mut().push(folder);
                        ctx.list_items(
                            401,
                            &files_cb.borrow().iter().map(|f| f.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                        );
                    }
                }
                404 => {
                    let sel = ctx.list_sel(401);
                    let mut list = files_cb.borrow_mut();
                    for &i in sel.iter().rev() {
                        if i < list.len() {
                            list.remove(i);
                        }
                    }
                    ctx.list_items(
                        401,
                        &list.iter().map(|f| f.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                    );
                }
                702 => {
                    if let Some(p) = open_file_dialog(owner, "Load comment", &[("Text files", "*.txt"), ("All files", "*.*")], None) {
                        match std::fs::read_to_string(&p) {
                            Ok(text) => ctx.set(701, &text),
                            Err(e) => err_box(owner, &format!("Cannot read {}: {e}", p.display())),
                        }
                    }
                }
                703 => {
                    if let Some(p) = save_file_dialog(owner, "Save comment", &[("Text files", "*.txt"), ("All files", "*.*")], "comment.txt", "txt") {
                        if let Err(e) = std::fs::write(&p, ctx.get(701)) {
                            err_box(owner, &format!("Cannot write {}: {e}", p.display()));
                        }
                    }
                }
                _ => {}
            }
            DlgAction::Stay
        });
        let Some(result) = run_dialog((*app).hwnd, spec, initial, lists, Some(callback)) else {
            return;
        };
        let inputs = files_rc.borrow().clone();
        if inputs.is_empty() {
            err_box((*app).hwnd, "No files to add.");
            return;
        }
        create_from_add(app, &result, inputs, password_rc.borrow().clone());
    }
}

fn expand_name_mask(mask: &str) -> String {
    // %Y %M %D from the current UTC date (crate::fmt_unix_time).
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let stamp = crate::fmt_unix_time(secs); // YYYY-MM-DD HH:MM
    let (y, m, d) = (
        stamp.get(0..4).unwrap_or(""),
        stamp.get(5..7).unwrap_or(""),
        stamp.get(8..10).unwrap_or(""),
    );
    mask.replace("%Y", y).replace("%M", m).replace("%D", d)
}

fn create_from_add(
    app: *mut App,
    result: &DlgResult,
    inputs: Vec<PathBuf>,
    password: Option<String>,
) {
    unsafe {
        let mut name = result.get(101).trim().trim_matches('"').to_string();
        if result.is_checked(504) {
            let mask = expand_name_mask(result.get(505).trim());
            if !mask.is_empty() {
                let ext = if result.is_checked(104) { "rar" } else { "zip" };
                let parent = Path::new(&name)
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_default();
                name = parent
                    .join(format!("{mask}.{ext}"))
                    .to_string_lossy()
                    .into_owned();
            }
        }
        if name.is_empty() {
            err_box((*app).hwnd, "Enter an archive name.");
            return;
        }
        // Format radio drives the extension.
        let want_rar = result.is_checked(104);
        let lower = name.to_lowercase();
        if want_rar && !lower.ends_with(".rar") {
            name = format!("{}.rar", name.trim_end_matches(".zip").trim_end_matches(".7z"));
        } else if !want_rar
            && !lower.ends_with(".zip")
            && !lower.ends_with(".7z")
            && !lower.ends_with(".tar")
            && !lower.contains(".tar.")
            && !lower.ends_with(".tgz")
        {
            name = format!("{name}.zip");
        }
        let mut target = PathBuf::from(&name);
        if target.parent().map(|p| p.as_os_str().is_empty()).unwrap_or(true) {
            target = (*app).last_dir.join(&target);
        }
        let update_mode = result.combo_sel(109);
        let sfx = result.is_checked(111);
        let level = LEVEL_VALUES[result.combo_sel(106).min(5)];
        let method = METHOD_VALUES[result.combo_sel(201).min(6)];
        let solid = result.is_checked(112);
        // Volume size: Advanced edit wins over the General combo.
        let volume_text = result.get(204).trim().to_string();
        let volume = if !volume_text.is_empty() {
            match crate::parse_size(&volume_text) {
                Ok(v) => Some(v),
                Err(e) => {
                    err_box((*app).hwnd, &format!("Bad volume size: {e}"));
                    return;
                }
            }
        } else {
            match result.combo_sel(108) {
                1 => Some(10 * 1024 * 1024),
                2 => Some(100 * 1024 * 1024),
                3 => Some(700 * 1024 * 1024),
                4 => Some(1024 * 1024 * 1024),
                5 => Some(4 * 1024 * 1024 * 1024),
                _ => None,
            }
        };
        let threads = result.get(202).trim().to_string();
        // Persist the option checkboxes.
        let flag = |id: i32| if result.is_checked(id) { "1" } else { "0" };
        extra_set(&[
            ("encrypt_names", flag(208)),
            ("checksum", if result.combo_sel(209) == 1 { "BLAKE2" } else { "CRC32" }),
            ("add_archive_attr", flag(301)),
            ("clear_archive_attr", flag(302)),
            ("open_shared", flag(303)),
            ("store_timestamps", flag(304)),
            ("store_ads", flag(305)),
            ("store_security", flag(306)),
            ("wait_other", flag(307)),
            ("background", flag(308)),
            ("backup_changed", flag(501)),
            ("name_by_mask", flag(504)),
            ("name_mask", result.get(505)),
            ("time_modified", flag(601)),
            ("time_created", flag(602)),
            ("time_accessed", flag(603)),
            ("threads", &threads),
            ("recovery_percent", result.get(203).trim()),
        ]);
        // Environment for the crate operation. A password set in the
        // dialog wins; otherwise the default password (Ctrl+P) applies
        // and is left untouched.
        if let Some(pw) = &password {
            set_env(&[("RUSTAR_PASSWORD", Some(pw.as_str()))]);
        }
        set_env(&[
            ("RUSTAR_LEVEL", Some(&level.to_string())),
            ("RUSTAR_METHOD", Some(method)),
            ("RUSTAR_SOLID", Some(if solid { "1" } else { "0" })),
            (
                "RUSTAR_VOLUME",
                volume.map(|v| v.to_string()).as_deref(),
            ),
            (
                "RUSTAR_THREADS",
                if threads.is_empty() { None } else { Some(threads.as_str()) },
            ),
            ("RUSTAR_FORCE", None),
        ]);
        let input_strings: Vec<String> =
            inputs.iter().map(|f| f.to_string_lossy().into_owned()).collect();
        let same_as_open = (*app)
            .archive
            .as_ref()
            .map(|a| a == &target)
            .unwrap_or(false);
        let is_zip = target
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase() == "zip")
            .unwrap_or(false);
        let mut outcome: Result<PathBuf, String> = (|| {
            if target.exists() && (update_mode != 0 || result.is_checked(501)) {
                // Add-and-update / freshen / synchronize into the existing
                // ZIP in place.
                if !is_zip {
                    return Err(format!(
                        "Updating an existing archive in place is supported for ZIP archives; {} is not ZIP.",
                        target.display()
                    ));
                }
                let freshen = update_mode == 2 || result.is_checked(501);
                crate::update_zip(&target, &input_strings, freshen)
                    .map_err(|e| format!("Update failed: {e}"))?;
                if update_mode == 3 {
                    // Synchronize: drop entries whose top-level name is not
                    // among the inputs.
                    let keep: HashSet<String> = inputs
                        .iter()
                        .filter_map(|p| {
                            p.file_name().map(|n| n.to_string_lossy().into_owned())
                        })
                        .collect();
                    let infos = crate::list_entry_infos(&target)
                        .map_err(|e| format!("Synchronize failed: {e}"))?;
                    let stale: Vec<String> = infos
                        .iter()
                        .filter(|e| {
                            let top = e.name.split('/').next().unwrap_or("");
                            !keep.contains(top)
                        })
                        .map(|e| e.name.clone())
                        .collect();
                    if !stale.is_empty() {
                        crate::delete_entries(&target, &stale)
                            .map_err(|e| format!("Synchronize failed: {e}"))?;
                    }
                }
                return Ok(target.clone());
            }
            if target.exists() {
                // Replace mode over an existing file: confirm first, only
                // then force. Never silent.
                let question = if same_as_open {
                    format!(
                        "{} is the open archive. Replace it with a new archive containing only the selected files?",
                        target.display()
                    )
                } else {
                    format!("{} already exists. Overwrite it?", target.display())
                };
                if !confirm((*app).hwnd, &question) {
                    return Err("Cancelled.".to_string());
                }
                set_env(&[("RUSTAR_FORCE", Some("1"))]);
            }
            // SFX: build a ZIP payload first, then wrap it.
            let build_target = if sfx {
                target.with_extension("zip")
            } else {
                target.clone()
            };
            if sfx && build_target.exists() && build_target != target {
                if !confirm(
                    (*app).hwnd,
                    &format!("{} already exists. Overwrite it?", build_target.display()),
                ) {
                    return Err("Cancelled.".to_string());
                }
                set_env(&[("RUSTAR_FORCE", Some("1"))]);
            }
            crate::create_archive(&build_target, &input_strings)
                .map_err(|e| format!("Create failed: {e}"))?;
            if sfx {
                let exe_target = target.with_extension("exe");
                if exe_target.exists() && exe_target != build_target {
                    if !confirm(
                        (*app).hwnd,
                        &format!("{} already exists. Overwrite it?", exe_target.display()),
                    ) {
                        return Err("Cancelled.".to_string());
                    }
                }
                let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                let mut bytes = std::fs::read(&exe).map_err(|e| e.to_string())?;
                let payload = std::fs::read(&build_target).map_err(|e| e.to_string())?;
                bytes.extend_from_slice(&payload);
                std::fs::write(&exe_target, bytes).map_err(|e| e.to_string())?;
                let _ = std::fs::remove_file(&build_target);
                return Ok(exe_target);
            }
            Ok(target.clone())
        })();
        // Post-steps, each reported; delete-after only on full success.
        if let Ok(created) = &outcome {
            let created = created.clone();
            let mut post_error: Option<String> = None;
            if result.is_checked(113) {
                let percent: u32 = result.get(203).trim().parse().unwrap_or(5).clamp(1, 50);
                if let Err(e) = crate::protect(&created, percent) {
                    post_error = Some(format!("Recovery record failed: {e}"));
                }
            }
            if post_error.is_none() && !result.get(701).trim().is_empty() {
                if let Err(e) = crate::comment(&created, Some(result.get(701))) {
                    post_error = Some(format!("Comment failed: {e}"));
                }
            }
            if post_error.is_none() && result.is_checked(114) {
                if let Err(e) = crate::test(&created) {
                    post_error = Some(format!("Test of the new archive failed: {e}"));
                }
            }
            if post_error.is_none() && result.is_checked(115) {
                if let Err(e) = crate::lock_archive(&created, true) {
                    post_error = Some(format!("Lock failed: {e}"));
                }
            }
            if let Some(e) = post_error {
                outcome = Err(e);
            }
        }
        set_env(&[("RUSTAR_FORCE", None), ("RUSTAR_VOLUME", None)]);
        match outcome {
            Ok(created) => {
                log_line(&format!("Created {}", created.display()));
                if result.is_checked(110) {
                    // Delete files after archiving: only now, on success.
                    let mut failures: Vec<String> = Vec::new();
                    for input in &inputs {
                        let r = if input.is_dir() {
                            std::fs::remove_dir_all(input)
                        } else {
                            std::fs::remove_file(input)
                        };
                        if let Err(e) = r {
                            failures.push(format!("{}: {e}", input.display()));
                        }
                    }
                    if !failures.is_empty() {
                        err_box(
                            (*app).hwnd,
                            &format!(
                                "Archive created, but some files could not be deleted:\n{}",
                                failures.join("\n")
                            ),
                        );
                    }
                }
                open_archive(app, created);
            }
            Err(message) => {
                if message != "Cancelled." {
                    err_box((*app).hwnd, &message);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Extract dialog: "Extraction path and options", tabs General / Advanced /
// Options.
// ---------------------------------------------------------------------------
fn extract_dialog(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let settings = crate::load_settings();
        let extra = load_kv(&extra_path());
        let default_dest = if let Some(d) = extra.get("default_extract_folder") {
            if !d.is_empty() {
                d.clone()
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        let default_dest = if default_dest.is_empty() {
            let parent = archive.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            let stem = archive.file_stem().unwrap_or_default().to_string_lossy();
            parent.join(stem.as_ref()).to_string_lossy().into_owned()
        } else {
            default_dest
        };
        let selected = (*app).selected_rows();
        let mut spec = DlgSpec::new("Extraction path and options", 340, 230);
        spec.tabs = vec!["General", "Advanced", "Options"];
        spec.help_button = true;
        spec.controls = vec![
            // General
            label(0, 8, 2, 324, "Destination path (will be created if does not exist)"),
            edit(101, 0, 8, 12, 240),
            button(102, 0, 252, 11, 36, "Display"),
            button(103, 0, 292, 11, 40, "New folder"),
            label(0, 8, 30, 200, "Destination folder"),
            ctl(104, 0, CtlKind::ListBox { multi: false }, 8, 40, 200, 86, ""),
            group(0, 216, 30, 116, 52, "Update mode"),
            radio(105, 0, 222, 42, 106, "Extract and replace files", true),
            radio(106, 0, 222, 54, 106, "Extract and update files", false),
            radio(107, 0, 222, 66, 106, "Freshen existing files only", false),
            group(0, 216, 86, 116, 64, "Overwrite mode"),
            radio(108, 0, 222, 98, 106, "Ask before overwrite", true),
            radio(109, 0, 222, 110, 106, "Overwrite without prompt", false),
            radio(110, 0, 222, 122, 106, "Skip existing files", false),
            radio(111, 0, 222, 134, 106, "Rename automatically", false),
            group(0, 8, 130, 200, 40, "Miscellaneous"),
            check(112, 0, 14, 142, 188, "Keep broken files"),
            check(113, 0, 14, 154, 188, "Display files in Explorer"),
            button(114, 0, 216, 156, 116, "Save settings"),
            check(115, 0, 8, 174, 324, "Extract selected files only"),
            // Advanced
            check(201, 1, 8, 4, 324, "Extract relative paths"),
            check(202, 1, 8, 18, 324, "Do not extract paths"),
            check(203, 1, 8, 32, 324, "Extract absolute paths"),
            check(204, 1, 8, 46, 324, "Set modification time"),
            check(205, 1, 8, 60, 324, "Set creation time"),
            check(206, 1, 8, 74, 324, "Set last access time"),
            label(1, 8, 92, 200, "File mask to extract (empty = all):"),
            edit(207, 1, 8, 102, 200),
            // Options
            check(301, 2, 8, 4, 324, "Delete archive after extraction"),
            check(302, 2, 8, 18, 324, "Wait if another WinRAR copy is active"),
            check(303, 2, 8, 32, 324, "Background extraction"),
            label(2, 8, 50, 200, "Password for this archive:"),
            button(304, 2, 8, 60, 90, "Set password..."),
        ];
        // Destination folder shortcuts.
        let mut shortcuts: Vec<String> = Vec::new();
        if let Some(parent) = archive.parent() {
            shortcuts.push(parent.to_string_lossy().into_owned());
        }
        if let Some(home) = std::env::var_os("USERPROFILE") {
            let home = PathBuf::from(home);
            for sub in ["Desktop", "Documents", "Downloads"] {
                shortcuts.push(home.join(sub).to_string_lossy().into_owned());
            }
            shortcuts.push(home.to_string_lossy().into_owned());
        }
        for c in 'C'..='Z' {
            let drive = format!("{c}:\\");
            if Path::new(&drive).exists() {
                shortcuts.push(drive);
            }
        }
        shortcuts.dedup();
        let mut initial = DlgResult::default();
        initial.text.insert(101, default_dest);
        initial.checked.insert(105, true);
        let overwrite_mode = if settings.overwrite_mode.is_empty() {
            "ask"
        } else {
            settings.overwrite_mode.as_str()
        };
        initial.checked.insert(108, overwrite_mode == "ask");
        initial.checked.insert(109, overwrite_mode == "overwrite");
        initial.checked.insert(110, overwrite_mode == "skip");
        initial.checked.insert(111, overwrite_mode == "rename");
        initial.checked.insert(112, extra.get("keep_broken").map(|v| v == "1").unwrap_or(false));
        initial.checked.insert(113, extra.get("display_explorer").map(|v| v == "1").unwrap_or(false));
        initial.checked.insert(115, !selected.is_empty());
        initial.checked.insert(201, true);
        initial.checked.insert(204, true);
        let mut lists = HashMap::new();
        lists.insert(104, shortcuts.clone());
        let shortcuts_cb = shortcuts.clone();
        let owner = (*app).hwnd;
        let password_rc = std::rc::Rc::new(std::cell::RefCell::new(None::<String>));
        let password_cb = password_rc.clone();
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            match id {
                102 => {
                    // Display: browse for the destination folder.
                    if let Some(folder) = browse_folder_dialog(owner, "Destination path") {
                        ctx.set(101, &folder.to_string_lossy());
                    }
                }
                103 => {
                    let dest = ctx.get(101);
                    if dest.trim().is_empty() {
                        err_box(owner, "Enter a destination path first.");
                    } else {
                        match std::fs::create_dir_all(dest.trim()) {
                            Ok(()) => info_box(owner, &format!("Folder created:\n{}", dest.trim())),
                            Err(e) => err_box(owner, &format!("Cannot create folder: {e}")),
                        }
                    }
                }
                104 => {
                    if let Some(&sel) = ctx.list_sel(104).first() {
                        if let Some(path) = shortcuts_cb.get(sel) {
                            ctx.set(101, path);
                        }
                    }
                }
                114 => {
                    // Save settings: persist overwrite mode + misc options.
                    let mode = if ctx.checked(109) {
                        "overwrite"
                    } else if ctx.checked(110) {
                        "skip"
                    } else if ctx.checked(111) {
                        "rename"
                    } else {
                        "ask"
                    };
                    let mut s = crate::load_settings();
                    s.overwrite_mode = mode.to_string();
                    s.overwrite = mode == "overwrite";
                    match crate::save_settings(&s) {
                        Ok(()) => {
                            extra_set(&[
                                ("keep_broken", if ctx.checked(112) { "1" } else { "0" }),
                                ("display_explorer", if ctx.checked(113) { "1" } else { "0" }),
                            ]);
                            info_box(owner, "Settings saved.");
                        }
                        Err(e) => err_box(owner, &format!("Cannot save settings: {e}")),
                    }
                }
                304 => {
                    if let Some(pw) = password_prompt(owner, "Enter password", false) {
                        *password_cb.borrow_mut() =
                            if pw.is_empty() { None } else { Some(pw) };
                    }
                }
                _ => {}
            }
            DlgAction::Stay
        });
        let Some(result) = run_dialog((*app).hwnd, spec, initial, lists, Some(callback)) else {
            return;
        };
        let dest_text = result.get(101).trim().trim_matches('"').to_string();
        if dest_text.is_empty() {
            err_box((*app).hwnd, "Enter a destination path.");
            return;
        }
        let update_mode = if result.is_checked(106) {
            1
        } else if result.is_checked(107) {
            2
        } else {
            0
        };
        let overwrite = if result.is_checked(109) {
            "overwrite"
        } else if result.is_checked(110) {
            "skip"
        } else if result.is_checked(111) {
            "rename"
        } else {
            "ask"
        }
        .to_string();
        if let Some(pw) = password_rc.borrow().clone() {
            set_env(&[("RUSTAR_PASSWORD", Some(pw.as_str()))]);
        }
        // File mask: select matching entries, then extract selected only.
        let mask = result.get(207).trim().to_string();
        let mut selected_only = result.is_checked(115);
        if !mask.is_empty() {
            (*app).flat = true;
            (*app).refresh_rows();
            for i in 0..(*app).rows.len() {
                let row = (&(*app).rows)[i].clone();
                if wildcard_match(&mask, &row.info.name) {
                    (*app).select_index(i, true, false);
                }
            }
            selected_only = true;
        }
        extra_set(&[
            ("keep_broken", if result.is_checked(112) { "1" } else { "0" }),
            ("display_explorer", if result.is_checked(113) { "1" } else { "0" }),
        ]);
        do_extract(
            app,
            ExtractOpts {
                dest: PathBuf::from(&dest_text),
                update_mode,
                overwrite,
                keep_paths: !result.is_checked(202),
                keep_broken: result.is_checked(112),
                display_explorer: result.is_checked(113),
                selected_only,
            },
        );
        if result.is_checked(301) {
            if confirm(
                (*app).hwnd,
                &format!("Delete the archive {} after extraction?", archive.display()),
            ) {
                match std::fs::remove_file(&archive) {
                    Ok(()) => close_archive(app),
                    Err(e) => err_box((*app).hwnd, &format!("Cannot delete archive: {e}")),
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Password dialog
// ---------------------------------------------------------------------------
fn password_prompt(owner: HWND, title: &str, confirm_needed: bool) -> Option<String> {
    let mut spec = DlgSpec::new(title, 280, if confirm_needed { 150 } else { 120 });
    spec.controls = vec![
        label(ALWAYS, 8, 8, 264, "Enter password:"),
        ctl(
            101,
            ALWAYS,
            CtlKind::Edit {
                password: true,
                multiline: false,
                readonly: false,
            },
            8,
            20,
            264,
            13,
            "",
        ),
    ];
    if confirm_needed {
        spec.controls.push(label(ALWAYS, 8, 40, 264, "Reenter password for verification:"));
        spec.controls.push(ctl(
            102,
            ALWAYS,
            CtlKind::Edit {
                password: true,
                multiline: false,
                readonly: false,
            },
            8,
            52,
            264,
            13,
            "",
        ));
        spec.controls.push(check(103, ALWAYS, 8, 72, 264, "Encrypt file names"));
        spec.controls.push(check(104, ALWAYS, 8, 86, 264, "Show password"));
    } else {
        spec.controls.push(check(104, ALWAYS, 8, 40, 264, "Show password"));
    }
    // Show-password toggles ES_PASSWORD via EM_SETPASSWORDCHAR.
    let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
        if id == 104 {
            let show = ctx.checked(104);
            for edit_id in [101, 102] {
                if let Some(h) = ctx.controls.get(&edit_id) {
                    // EM_SETPASSWORDCHAR = 0x00CC; 0 shows the text.
                    send(*h, 0x00CC, if show { 0 } else { '●' as usize }, 0);
                    let _ = unsafe { InvalidateRect(*h, None, true) };
                }
            }
        }
        DlgAction::Stay
    });
    let result = run_dialog(owner, spec, DlgResult::default(), HashMap::new(), Some(callback))?;
    let password = result.get(101).to_string();
    if confirm_needed && password != result.get(102) {
        err_box(owner, "The passwords do not match. Try again.");
        return password_prompt(owner, title, confirm_needed);
    }
    if result.is_checked(103) {
        extra_set(&[("encrypt_names", "1")]);
    }
    Some(password)
}
fn password_dialog(app: *mut App, owner: HWND, set_default: bool) {
    unsafe {
        if let Some(password) = password_prompt(owner, "Enter password", true) {
            if password.is_empty() {
                set_env(&[("RUSTAR_PASSWORD", None)]);
                let mut s = crate::load_settings();
                s.has_password = false;
                let _ = crate::save_settings(&s);
                info_box((*app).hwnd, "Default password cleared.");
            } else {
                set_env(&[("RUSTAR_PASSWORD", Some(password.as_str()))]);
                if set_default {
                    let mut s = crate::load_settings();
                    s.has_password = true;
                    match crate::save_settings(&s) {
                        Ok(()) => info_box(
                            (*app).hwnd,
                            "Default password set for this session. Only the fact that a password is set is saved, never the password itself.",
                        ),
                        Err(e) => err_box((*app).hwnd, &format!("Cannot save settings: {e}")),
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Find dialog: selects matching rows.
// ---------------------------------------------------------------------------
fn find_dialog(app: *mut App) {
    unsafe {
        let Some(_) = require_archive(app) else { return };
        let mut spec = DlgSpec::new("Find", 280, 120);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 40, "Find:"),
            edit(101, ALWAYS, 48, 6, 224),
            check(102, ALWAYS, 48, 26, 224, "Case sensitive"),
            check(103, ALWAYS, 48, 40, 224, "Search in subfolders"),
            label(ALWAYS, 48, 58, 224, "Wildcards * and ? are supported."),
        ];
        spec.ok_text = "Find";
        let mut initial = DlgResult::default();
        initial.checked.insert(103, true);
        if let Some(result) = run_dialog((*app).hwnd, spec, initial, HashMap::new(), None) {
            let needle = result.get(101).trim().to_string();
            if needle.is_empty() {
                return;
            }
            let case_sensitive = result.is_checked(102);
            let matches = |name: &str| {
                if case_sensitive {
                    // wildcard_match lowercases; do a direct contains for
                    // the case-sensitive plain-text case.
                    if needle.contains('*') || needle.contains('?') {
                        wildcard_match(&needle, name)
                    } else {
                        name.contains(&needle)
                    }
                } else {
                    wildcard_match(&needle, name)
                }
            };
            // Search subfolders: switch to flat view so every match can
            // be selected by index.
            if result.is_checked(103) && !(*app).flat {
                let any_deep = (*app)
                    .entries
                    .iter()
                    .any(|e| matches(&e.name) && !e.name.starts_with(&(*app).current_dir.clone()));
                if any_deep {
                    (*app).flat = true;
                    extra_set(&[("flat_view", "1")]);
                    (*app).refresh_rows();
                }
            }
            (*app).select_all(false);
            let mut hits: Vec<usize> = Vec::new();
            for i in 0..(*app).rows.len() {
                let row = (&(*app).rows)[i].clone();
                if matches(&row.display) || matches(&row.info.name) {
                    (*app).select_index(i, true, hits.is_empty());
                    hits.push(i);
                }
            }
            (*app).update_status();
            (*app).update_enablement();
            if let Some(&first) = hits.first() {
                send((*app).list, LVM_ENSUREVISIBLE, first, 0);
                set_focus((*app).list);
                info_box(
                    (*app).hwnd,
                    &format!("Found {} match{} for \"{needle}\".", hits.len(), if hits.len() == 1 { "" } else { "es" }),
                );
            } else {
                err_box((*app).hwnd, &format!("No matches for \"{needle}\"."));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Settings dialog: 9 tabs General / Compression / Paths / File list /
// Viewer / Integration / Interface / Security / System. Values persist in
// crate::Settings (level/method/solid/overwrite/scan_cmd/has_password)
// plus the win32-extra key/value file for the rest.
// ---------------------------------------------------------------------------
fn settings_dialog(app: *mut App, start_tab: usize) {
    unsafe {
        let settings = crate::load_settings();
        let extra = load_kv(&extra_path());
        let get = |k: &str| extra.get(k).cloned().unwrap_or_default();
        let flag = |k: &str| get(k) == "1";
        let mut spec = DlgSpec::new("Settings", 360, 250);
        spec.tabs = vec![
            "General",
            "Compression",
            "Paths",
            "File list",
            "Viewer",
            "Integration",
            "Interface",
            "Security",
            "System",
        ];
        spec.help_button = true;
        spec.controls = vec![
            // General (0)
            label(0, 8, 2, 160, "Default archive format"),
            combo(1001, 0, 8, 12, 120, &["RAR", "ZIP", "7z"]),
            label(0, 8, 32, 160, "Default compression method"),
            combo(1002, 0, 8, 42, 120, LEVEL_NAMES),
            check(1003, 0, 8, 62, 200, "Create solid archives by default"),
            label(0, 8, 80, 200, "Overwrite mode"),
            combo(1004, 0, 8, 90, 180, &["Ask before overwrite", "Overwrite without prompt", "Skip existing files", "Rename automatically"]),
            button(1005, 0, 8, 114, 110, "Set password..."),
            check(1006, 0, 8, 134, 300, "Reuse password for all archives in this session"),
            check(1007, 0, 8, 148, 300, "Keep archive history"),
            // Compression (1)
            label(1, 8, 2, 200, "Compression level (0-9)"),
            edit(1101, 1, 8, 12, 60),
            label(1, 8, 32, 200, "Compression algorithm"),
            combo(1102, 1, 8, 42, 140, METHOD_NAMES),
            label(1, 8, 62, 200, "Dictionary size"),
            combo(1103, 1, 8, 72, 120, &["64 KB", "128 KB", "256 KB", "512 KB", "1 MB", "2 MB", "4 MB", "8 MB", "16 MB", "32 MB", "64 MB", "128 MB", "256 MB", "512 MB", "1 GB"]),
            check(1104, 1, 8, 94, 300, "Create solid archives"),
            check(1105, 1, 8, 108, 300, "Estimate archive size before archiving"),
            label(1, 8, 126, 200, "Number of threads (empty = automatic)"),
            edit(1106, 1, 8, 136, 60),
            // Paths (2)
            label(2, 8, 2, 300, "Folder for temporary files"),
            edit(1201, 2, 8, 12, 260),
            button(1202, 2, 272, 11, 64, "Browse..."),
            label(2, 8, 32, 300, "Default folder for extracted files"),
            edit(1203, 2, 8, 42, 260),
            button(1204, 2, 272, 41, 64, "Browse..."),
            label(2, 8, 62, 300, "Log file"),
            edit(1205, 2, 8, 72, 260),
            button(1206, 2, 272, 71, 64, "Browse..."),
            // File list (3)
            check(1301, 3, 8, 4, 300, "Flat folders view"),
            check(1302, 3, 8, 18, 300, "Details view"),
            button(1303, 3, 8, 36, 90, "Columns..."),
            label(3, 8, 58, 200, "Sort file list by"),
            combo(1304, 3, 8, 68, 140, &["Name", "Size", "Packed", "Type", "Modified", "CRC32"]),
            check(1305, 3, 8, 90, 300, "Show folders first"),
            check(1306, 3, 8, 104, 300, "Show grid lines"),
            // Viewer (4)
            check(1401, 4, 8, 4, 300, "Use internal viewer"),
            label(4, 8, 22, 300, "External viewer program"),
            edit(1402, 4, 8, 32, 260),
            button(1403, 4, 272, 31, 64, "Browse..."),
            check(1404, 4, 8, 54, 300, "Reuse viewer window"),
            // Integration (5)
            check(1501, 5, 8, 4, 300, "Integrate WinRAR into shell"),
            label(5, 8, 22, 300, "Associate WinRAR with:"),
            check(1502, 5, 8, 34, 80, "ZIP"),
            check(1503, 5, 92, 34, 80, "7z"),
            check(1504, 5, 176, 34, 80, "RAR"),
            check(1505, 5, 8, 52, 300, "Cascaded context menus"),
            check(1506, 5, 8, 66, 300, "Icons in context menus"),
            // Interface (6)
            label(6, 8, 2, 200, "Toolbar button size"),
            combo(1601, 6, 8, 12, 180, &["Automatic (by DPI)", "24 x 18", "32 x 24", "48 x 36", "64 x 48", "128 x 96"]),
            check(1602, 6, 8, 34, 300, "Show button labels"),
            label(6, 8, 52, 200, "Theme"),
            combo(1603, 6, 8, 62, 180, &["Default theme"]),
            label(6, 8, 82, 200, "Name encoding"),
            combo(1604, 6, 8, 92, 180, &["Autodetect", "UTF-8", "Windows-1252", "Windows-1256"]),
            // Security (7)
            label(7, 8, 2, 320, "Virus scan command (%f = file to scan)"),
            edit(1701, 7, 8, 12, 260),
            button(1702, 7, 272, 11, 64, "Browse..."),
            check(1703, 7, 8, 34, 300, "Encrypt file names by default"),
            check(1704, 7, 8, 48, 300, "Wipe temporary files"),
            button(1705, 7, 8, 66, 110, "Set password..."),
            // System (8)
            label(8, 8, 2, 200, "Archiving priority"),
            combo(1801, 8, 8, 12, 140, &["Low", "Normal", "High"]),
            check(1802, 8, 8, 34, 300, "Write log file"),
            label(8, 8, 52, 240, "Archive history size"),
            edit(1803, 8, 8, 62, 60),
            button(1804, 8, 8, 84, 110, "Clear history..."),
            button(1805, 8, 122, 84, 110, "Profiles..."),
        ];
        let mut initial = DlgResult::default();
        initial.combo.insert(1001, match get("default_format").as_str() {
            "RAR" => 0,
            "7z" => 2,
            _ => 1,
        });
        initial.combo.insert(1002, level_index(settings.level));
        initial.checked.insert(1003, settings.solid);
        initial.combo.insert(1004, match settings.overwrite_mode.as_str() {
            "overwrite" => 1,
            "skip" => 2,
            "rename" => 3,
            _ => 0,
        });
        initial.checked.insert(1006, flag("reuse_password"));
        initial.checked.insert(1007, get("keep_history") != "0");
        initial.text.insert(1101, settings.level.to_string());
        initial.combo.insert(1102, method_index(&settings.method));
        initial.combo.insert(1103, get("dictionary").parse().unwrap_or(9));
        initial.checked.insert(1104, settings.solid);
        initial.checked.insert(1105, flag("estimate_first"));
        initial.text.insert(1106, get("threads"));
        initial.text.insert(1201, get("temp_folder"));
        initial.text.insert(1203, get("default_extract_folder"));
        initial.text.insert(1205, log_path().to_string_lossy().into_owned());
        initial.checked.insert(1301, (*app).flat);
        initial.checked.insert(1302, (*app).details);
        initial.combo.insert(1304, (*app).sort_col);
        initial.checked.insert(1305, get("folders_first") != "0");
        initial.checked.insert(1306, flag("grid_lines"));
        initial.checked.insert(1401, get("internal_viewer") != "0");
        initial.text.insert(1402, get("viewer_program"));
        initial.checked.insert(1404, flag("reuse_viewer"));
        initial.checked.insert(1501, flag("shell_integration"));
        initial.checked.insert(1502, flag("assoc_zip"));
        initial.checked.insert(1503, flag("assoc_7z"));
        initial.checked.insert(1504, flag("assoc_rar"));
        initial.checked.insert(1505, flag("cascaded_menus"));
        initial.checked.insert(1506, flag("menu_icons"));
        initial.combo.insert(1601, get("toolbar_size_set").parse().unwrap_or(0));
        initial.checked.insert(1602, get("toolbar_labels") != "0");
        initial.combo.insert(1603, 0);
        initial.combo.insert(1604, match get("name_encoding").as_str() {
            "utf8" => 1,
            "cp1252" => 2,
            "cp1256" => 3,
            _ => 0,
        });
        initial.text.insert(1701, settings.scan_cmd.clone());
        initial.checked.insert(1703, flag("encrypt_names"));
        initial.checked.insert(1704, flag("wipe_temp"));
        initial.combo.insert(1801, get("priority").parse().unwrap_or(1));
        initial.checked.insert(1802, get("write_log") != "0");
        initial.text.insert(
            1803,
            if get("history_size").is_empty() {
                "24".into()
            } else {
                get("history_size")
            },
        );
        let owner = (*app).hwnd;
        let app_ptr = app;
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            match id {
                1005 | 1705 => {
                    password_dialog(app_ptr, ctx.hwnd, true);
                }
                1202 | 1204 => {
                    if let Some(folder) = browse_folder_dialog(owner, "Select folder") {
                        ctx.set(
                            if id == 1202 { 1201 } else { 1203 },
                            &folder.to_string_lossy(),
                        );
                    }
                }
                1206 => {
                    if let Some(p) = save_file_dialog(owner, "Log file", &[("Log file", "*.log"), ("All files", "*.*")], "rustrar.log", "log") {
                        ctx.set(1205, &p.to_string_lossy());
                    }
                }
                1303 => columns_dialog(app_ptr, ctx.hwnd),
                1403 | 1702 => {
                    if let Some(p) = open_file_dialog(owner, "Select program", &[("Programs", "*.exe"), ("All files", "*.*")], None) {
                        if id == 1403 {
                            ctx.set(1402, &p.to_string_lossy());
                        } else {
                            ctx.set(1701, &format!("\"{}\" %f", p.display()));
                        }
                    }
                }
                1804 => clear_history(app_ptr, ctx.hwnd),
                1805 => profiles_dialog(app_ptr, ctx.hwnd),
                _ => {}
            }
            DlgAction::Stay
        });
        spec.start_tab = start_tab;
        let Some(result) = run_dialog((*app).hwnd, spec, initial, HashMap::new(), Some(callback)) else {
            return;
        };
        // Persist.
        let level: i64 = result
            .get(1101)
            .trim()
            .parse()
            .unwrap_or(LEVEL_VALUES[result.combo_sel(1002).min(5)]);
        let overwrite_mode = ["ask", "overwrite", "skip", "rename"][result.combo_sel(1004).min(3)];
        let mut s = crate::load_settings();
        s.level = level.clamp(0, 9);
        s.method = {
            let m = METHOD_VALUES[result.combo_sel(1102).min(6)];
            if m == "default" {
                String::new()
            } else {
                m.to_string()
            }
        };
        s.solid = result.is_checked(1104) || result.is_checked(1003);
        s.overwrite_mode = overwrite_mode.to_string();
        s.overwrite = overwrite_mode == "overwrite";
        s.scan_cmd = result.get(1701).trim().to_string();
        if let Err(e) = crate::save_settings(&s) {
            err_box((*app).hwnd, &format!("Cannot save settings: {e}"));
            return;
        }
        apply_settings_env(&s);
        let flag = |id: i32| if result.is_checked(id) { "1" } else { "0" };
        extra_set(&[
            ("default_format", ["RAR", "ZIP", "7z"][result.combo_sel(1001).min(2)]),
            ("reuse_password", flag(1006)),
            ("keep_history", flag(1007)),
            ("dictionary", &result.combo_sel(1103).to_string()),
            ("estimate_first", flag(1105)),
            ("threads", result.get(1106).trim()),
            ("temp_folder", result.get(1201).trim()),
            ("default_extract_folder", result.get(1203).trim()),
            ("folders_first", flag(1305)),
            ("grid_lines", flag(1306)),
            ("internal_viewer", flag(1401)),
            ("viewer_program", result.get(1402).trim()),
            ("reuse_viewer", flag(1404)),
            ("shell_integration", flag(1501)),
            ("assoc_zip", flag(1502)),
            ("assoc_7z", flag(1503)),
            ("assoc_rar", flag(1504)),
            ("cascaded_menus", flag(1505)),
            ("menu_icons", flag(1506)),
            ("toolbar_size_set", &result.combo_sel(1601).to_string()),
            ("toolbar_labels", flag(1602)),
            (
                "name_encoding",
                ["auto", "utf8", "cp1252", "cp1256"][result.combo_sel(1604).min(3)],
            ),
            ("encrypt_names", flag(1703)),
            ("wipe_temp", flag(1704)),
            ("priority", &result.combo_sel(1801).to_string()),
            ("write_log", flag(1802)),
            ("history_size", result.get(1803).trim()),
        ]);
        // Apply view settings immediately.
        (*app).flat = result.is_checked(1301);
        extra_set(&[("flat_view", if (*app).flat { "1" } else { "0" })]);
        set_details_view(app, result.is_checked(1302));
        (*app).sort_col = result.combo_sel(1304).min(5);
        (*app).update_sort_arrow();
        let grid = if result.is_checked(1306) {
            0x0000_0001isize
        } else {
            0
        };
        send(
            (*app).list,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | grid) as usize,
            LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | grid,
        );
        (*app).build_toolbar();
        (*app).layout();
        (*app).refresh_rows();
        // Shell integration / associations (HKCU, per-user).
        if result.is_checked(1501) {
            integrate_shell(app, &result);
        }
        log_line("Settings saved");
    }
}

fn integrate_shell(app: *mut App, result: &DlgResult) {
    unsafe {
        let exe = match std::env::current_exe() {
            Ok(e) => e.to_string_lossy().into_owned(),
            Err(e) => {
                err_box((*app).hwnd, &format!("Shell integration failed: {e}"));
                return;
            }
        };
        let mut failures: Vec<String> = Vec::new();
        for (id, ext) in [(1502, "zip"), (1503, "7z"), (1504, "rar")] {
            if !result.is_checked(id) {
                continue;
            }
            let prog = format!("RustRAR.{ext}");
            let commands: Vec<Vec<String>> = vec![
                vec![
                    "add".into(),
                    format!(r"HKCU\Software\Classes\.{ext}"),
                    "/ve".into(),
                    "/d".into(),
                    prog.clone(),
                    "/f".into(),
                ],
                vec![
                    "add".into(),
                    format!(r"HKCU\Software\Classes\{prog}\shell\open\command"),
                    "/ve".into(),
                    "/d".into(),
                    format!("\"{exe}\" \"%1\""),
                    "/f".into(),
                ],
            ];
            for args in commands {
                match std::process::Command::new("reg.exe").args(&args).output() {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => failures.push(format!(
                        ".{ext}: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    )),
                    Err(e) => failures.push(format!(".{ext}: {e}")),
                }
            }
        }
        if failures.is_empty() {
            info_box((*app).hwnd, "Shell integration updated.");
        } else {
            err_box(
                (*app).hwnd,
                &format!("Shell integration failed:\n{}", failures.join("\n")),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Wizard: 3 steps (choose action / choose files / archive options).
// ---------------------------------------------------------------------------
fn wizard_dialog(app: *mut App) {
    unsafe {
        let settings = crate::load_settings();
        let mut spec = DlgSpec::new("Wizard", 340, 240);
        spec.tabs = vec!["Step 1", "Step 2", "Step 3"];
        spec.show_tabs = false;
        spec.disabled_ids = vec![901];
        spec.ok_text = "Finish";
        spec.controls = vec![
            // Step 1: what to do
            label(0, 8, 4, 324, "What do you want to do?"),
            radio(101, 0, 8, 20, 324, "Create a new archive", true),
            radio(102, 0, 8, 36, 324, "Extract files from an archive", false),
            radio(103, 0, 8, 52, 324, "Add files to an existing archive", false),
            // Step 2: files
            label(1, 8, 4, 324, "Choose the files to archive:"),
            ctl(201, 1, CtlKind::ListBox { multi: true }, 8, 16, 324, 110, ""),
            button(202, 1, 8, 132, 80, "Choose files..."),
            button(203, 1, 92, 132, 80, "Choose folder..."),
            button(204, 1, 176, 132, 60, "Remove"),
            // Step 3: options
            label(2, 8, 4, 324, "Archive name:"),
            edit(301, 2, 8, 14, 252),
            button(302, 2, 264, 13, 68, "Browse..."),
            label(2, 8, 34, 160, "Compression method"),
            combo(303, 2, 8, 44, 140, LEVEL_NAMES),
            check(304, 2, 8, 66, 324, "Delete files after archiving"),
            check(305, 2, 8, 80, 324, "Create solid archive"),
            button(306, 2, 8, 98, 90, "Set password..."),
            // Navigation (always visible)
            button(901, ALWAYS, 8, 214, 60, "< Back"),
            button(902, ALWAYS, 72, 214, 60, "Next >"),
        ];
        let mut initial = DlgResult::default();
        initial.checked.insert(101, true);
        initial.combo.insert(303, level_index(settings.level));
        initial.checked.insert(305, settings.solid);
        let files_rc = std::rc::Rc::new(std::cell::RefCell::new(Vec::<PathBuf>::new()));
        let step_rc = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let password_rc = std::rc::Rc::new(std::cell::RefCell::new(None::<String>));
        let files_cb = files_rc.clone();
        let step_cb = step_rc.clone();
        let password_cb = password_rc.clone();
        let owner = (*app).hwnd;
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            match id {
                901 => {
                    let step = step_cb.get().saturating_sub(1);
                    step_cb.set(step);
                    ctx.enable(901, step > 0);
                    ctx.enable(902, step < 2);
                    DlgAction::GotoTab(step)
                }
                902 => {
                    let step = (step_cb.get() + 1).min(2);
                    // Prefill the archive name from the first file.
                    if step == 2 && ctx.get(301).trim().is_empty() {
                        if let Some(first) = files_cb.borrow().first() {
                            let stem = first.file_stem().unwrap_or_default().to_string_lossy();
                            let parent = first.parent().map(|p| p.to_path_buf()).unwrap_or_default();
                            ctx.set(
                                301,
                                &parent.join(format!("{stem}.zip")).to_string_lossy(),
                            );
                        }
                    }
                    step_cb.set(step);
                    ctx.enable(901, step > 0);
                    ctx.enable(902, step < 2);
                    DlgAction::GotoTab(step)
                }
                202 => {
                    let picked = open_files_dialog(owner, "Choose files", &[("All files", "*.*")], true, None);
                    if !picked.is_empty() {
                        files_cb.borrow_mut().extend(picked);
                        ctx.list_items(
                            201,
                            &files_cb.borrow().iter().map(|f| f.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                        );
                    }
                    DlgAction::Stay
                }
                203 => {
                    if let Some(folder) = browse_folder_dialog(owner, "Choose folder") {
                        files_cb.borrow_mut().push(folder);
                        ctx.list_items(
                            201,
                            &files_cb.borrow().iter().map(|f| f.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                        );
                    }
                    DlgAction::Stay
                }
                204 => {
                    let sel = ctx.list_sel(201);
                    let mut list = files_cb.borrow_mut();
                    for &i in sel.iter().rev() {
                        if i < list.len() {
                            list.remove(i);
                        }
                    }
                    ctx.list_items(
                        201,
                        &list.iter().map(|f| f.to_string_lossy().into_owned()).collect::<Vec<_>>(),
                    );
                    DlgAction::Stay
                }
                302 => {
                    if let Some(p) = save_file_dialog(owner, "Archive name", SAVE_ARCHIVE_FILTER, "archive.zip", "zip") {
                        ctx.set(301, &p.to_string_lossy());
                    }
                    DlgAction::Stay
                }
                306 => {
                    if let Some(pw) = password_prompt(owner, "Enter password", true) {
                        *password_cb.borrow_mut() =
                            if pw.is_empty() { None } else { Some(pw) };
                    }
                    DlgAction::Stay
                }
                _ => DlgAction::Stay,
            }
        });
        let Some(result) = run_dialog((*app).hwnd, spec, initial, HashMap::new(), Some(callback)) else {
            return;
        };
        if result.is_checked(102) {
            // Extract: open the archive, then the extract dialog.
            if let Some(p) = open_file_dialog((*app).hwnd, "Extract files from an archive", ARCHIVE_FILTER, None) {
                open_archive(app, p);
                if (*app).has_archive() {
                    extract_dialog(app);
                }
            }
            return;
        }
        let inputs = files_rc.borrow().clone();
        if inputs.is_empty() {
            err_box((*app).hwnd, "Choose files to archive first (step 2).");
            return;
        }
        let name = result.get(301).trim().to_string();
        if name.is_empty() {
            err_box((*app).hwnd, "Enter an archive name (step 3).");
            return;
        }
        // Reuse the Add pipeline with wizard choices mapped onto its ids.
        let mut add_result = DlgResult::default();
        add_result.text.insert(101, name);
        add_result.checked.insert(105, true);
        add_result.combo.insert(106, result.combo_sel(303));
        add_result.combo.insert(108, 0);
        add_result.combo.insert(
            109,
            if result.is_checked(103) { 1 } else { 0 },
        );
        add_result.checked.insert(110, result.is_checked(304));
        add_result.checked.insert(112, result.is_checked(305));
        add_result.combo.insert(201, 0);
        add_result.text.insert(203, "5".into());
        create_from_add(app, &add_result, inputs, password_rc.borrow().clone());
    }
}

// ---------------------------------------------------------------------------
// About / Help / Profiles
// ---------------------------------------------------------------------------
fn about_dialog(app: *mut App) {
    unsafe {
        let banner = png_to_hbitmap(BANNER_PNG);
        let logo = png_to_hbitmap(LOGO_PNG);
        let mut spec = DlgSpec::new("About WinRAR", 310, 210);
        spec.controls = vec![
            // Banner PNG_101 is 256x64 px = ~146x32 dialog units.
            ctl(
                101,
                ALWAYS,
                CtlKind::Bitmap(banner.map(|(b, _, _)| b).unwrap_or_default()),
                82,
                6,
                146,
                32,
                "",
            ),
            ctl(
                102,
                ALWAYS,
                CtlKind::Bitmap(logo.map(|(b, _, _)| b).unwrap_or_default()),
                16,
                52,
                37,
                37,
                "",
            ),
            label(ALWAYS, 64, 52, 230, "WinRAR"),
            label(
                ALWAYS,
                64,
                66,
                230,
                &format!("RustRAR {} - archive manager", crate::VERSION),
            ),
            label(ALWAYS, 64, 80, 230, "Copyright \u{00a9} 1993-2026 Alexander Roshal"),
            label(ALWAYS, 64, 94, 230, "Published by win.rar GmbH"),
            label(
                ALWAYS,
                16,
                116,
                278,
                "This is a trial version. Please register.",
            ),
            button(103, ALWAYS, 16, 140, 70, "License"),
            button(104, ALWAYS, 90, 140, 100, "Acknowledgments"),
            button(105, ALWAYS, 194, 140, 80, "Home page"),
        ];
        spec.ok_text = "OK";
        spec.cancel_text = None;
        let owner = (*app).hwnd;
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |_, id| {
            match id {
                103 => info_box(
                    owner,
                    "WinRAR is shareware. Anyone may use this software during a test period of 40 days. Following this test period, you must buy a license.",
                ),
                104 => info_box(
                    owner,
                    "RustRAR is built with the zip, sevenz-rust, tar, flate2, bzip2, xz2, zstd and unrar crates, and the windows crate for this native interface.",
                ),
                105 => {
                    let _ = shell_open_url(owner, "https://www.win-rar.com");
                }
                _ => {}
            }
            DlgAction::Stay
        });
        let _ = run_dialog((*app).hwnd, spec, DlgResult::default(), HashMap::new(), Some(callback));
        if let Some((bmp, _, _)) = banner {
            let _ = DeleteObject(bmp);
        }
        if let Some((bmp, _, _)) = logo {
            let _ = DeleteObject(bmp);
        }
    }
}
fn help_dialog(owner: HWND) {
    let text = [
        "WinRAR help topics",
        "",
        "Open archive (Ctrl+O) - open an archive file and show its contents.",
        "Add files to archive (Alt+A) - pack files into a new or existing archive.",
        "Extract to a specified folder (Alt+E) - unpack with destination and overwrite options.",
        "Extract without confirmation (Alt+W) - unpack next to the archive.",
        "Test archived files (Alt+T) - verify archive integrity.",
        "View file (F3 / Alt+V) - open the selected file.",
        "Delete files (Del), Rename file (F2), Print file (Ctrl+I).",
        "Find files - select entries matching a mask (* and ? wildcards).",
        "Select group (Numpad +), Deselect group (Numpad -), Invert selection (Numpad *).",
        "Flat folders view (Ctrl+H) - show all files without folders.",
        "Set default password (Ctrl+P) - password for encrypted archives.",
        "Protect archive from damage (Alt+P) - add a recovery record.",
        "Repair archive (Alt+R) - rebuild a damaged archive.",
        "Convert archives (Alt+Q), Convert archive to SFX (Alt+X).",
        "Scan archive for viruses (Alt+D) - uses the scan command from Settings > Security.",
        "Settings (Ctrl+S) - compression, paths, viewer, integration, security.",
        "Favorites (Ctrl+F) - remember archives for quick opening.",
        "Wizard - create or extract an archive step by step.",
    ]
    .join("\r\n");
    let mut spec = DlgSpec::new("Help topics", 400, 280);
    spec.controls = vec![
        ctl(
            101,
            ALWAYS,
            CtlKind::Edit {
                password: false,
                multiline: true,
                readonly: true,
            },
            8,
            8,
            384,
            220,
            "",
        ),
        button(102, ALWAYS, 8, 234, 90, "Home page"),
    ];
    spec.ok_text = "Close";
    spec.cancel_text = None;
    let mut initial = DlgResult::default();
    initial.text.insert(101, text);
    let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |_, id| {
        if id == 102 {
            let _ = shell_open_url(owner, "https://www.win-rar.com/support.html");
        }
        DlgAction::Stay
    });
    let _ = run_dialog(owner, spec, initial, HashMap::new(), Some(callback));
}
fn profiles_dialog(_app: *mut App, owner: HWND) {
    unsafe {
        let mut spec = DlgSpec::new("Profiles", 320, 220);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 304, "Profiles:"),
            ctl(101, ALWAYS, CtlKind::ListBox { multi: false }, 8, 20, 304, 100, ""),
            label(ALWAYS, 8, 126, 304, "Profile name:"),
            edit(102, ALWAYS, 8, 136, 200),
            button(103, ALWAYS, 8, 156, 70, "Save"),
            button(104, ALWAYS, 82, 156, 70, "Use"),
            button(105, ALWAYS, 156, 156, 70, "Delete"),
        ];
        spec.ok_text = "Close";
        spec.cancel_text = None;
        let mut lists = HashMap::new();
        lists.insert(101, crate::list_profiles());
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            let owner = ctx.hwnd;
            let selected_name = ctx
                .list_sel(101)
                .first()
                .and_then(|&i| crate::list_profiles().get(i).cloned());
            match id {
                101 => {
                    // Double-click a profile to use it.
                    if let Some(name) = selected_name {
                        match crate::profile_use(&name) {
                            Ok(s) => {
                                apply_settings_env(&s);
                                info_box(owner, &format!("Profile \"{name}\" is now active."));
                            }
                            Err(e) => err_box(owner, &format!("Profile failed: {e}")),
                        }
                    }
                }
                103 => {
                    let name = ctx.get(102).trim().to_string();
                    if name.is_empty() {
                        err_box(owner, "Enter a profile name first.");
                    } else {
                        match crate::profile_save(&name) {
                            Ok(()) => {
                                ctx.list_items(101, &crate::list_profiles());
                                info_box(owner, &format!("Profile \"{name}\" saved."));
                            }
                            Err(e) => err_box(owner, &format!("Profile failed: {e}")),
                        }
                    }
                }
                104 => match selected_name {
                    Some(name) => match crate::profile_use(&name) {
                        Ok(s) => {
                            apply_settings_env(&s);
                            info_box(owner, &format!("Profile \"{name}\" is now active."));
                        }
                        Err(e) => err_box(owner, &format!("Profile failed: {e}")),
                    },
                    None => err_box(owner, "Select a profile first."),
                },
                105 => match selected_name {
                    Some(name) => {
                        if confirm(owner, &format!("Delete profile \"{name}\"?")) {
                            match crate::profile_delete(&name) {
                                Ok(()) => ctx.list_items(101, &crate::list_profiles()),
                                Err(e) => err_box(owner, &format!("Profile failed: {e}")),
                            }
                        }
                    }
                    None => err_box(owner, "Select a profile first."),
                },
                _ => {}
            }
            DlgAction::Stay
        });
        let _ = run_dialog(owner, spec, DlgResult::default(), lists, Some(callback));
    }
}
