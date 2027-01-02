//! Native Win32 GUI for RustRAR (Windows only).
//!
//! A real Win32 window (window class, menu bar, ToolbarWindow32 with
//! the original PNG artwork, address bar, report ListView with shell icons and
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
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    GlobalFree, COLORREF, HANDLE, HGLOBAL, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    AlphaBlend, BeginPaint, CreateCompatibleDC, CreateDIBSection, CreateFontW, CreateSolidBrush,
    DeleteDC, DeleteObject, EndPaint, FillRect, GetDC, GetSysColor, InvalidateRect, ReleaseDC,
    ScreenToClient, SelectObject, SetBkColor, SetBkMode, SetStretchBltMode, SetTextColor,
    UpdateWindow, BITMAPINFO, BITMAPINFOHEADER, BLENDFUNCTION, COLOR_BTNFACE, COLOR_GRAYTEXT,
    COLOR_WINDOWTEXT,
    DIB_RGB_COLORS, HALFTONE, HBITMAP, HBRUSH, HDC, HFONT, HGDIOBJ, HPEN, PAINTSTRUCT, TRANSPARENT,
};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
use windows::Win32::System::Com::{
    CoCreateInstance, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, SetPriorityClass, BELOW_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS,
    NORMAL_PRIORITY_CLASS,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT};
use windows::Win32::System::Ole::OleInitialize;
use windows::Win32::UI::Controls::Dialogs::{
    CommDlgExtendedError, GetOpenFileNameW, GetSaveFileNameW, OPENFILENAMEW,
    OFN_ALLOWMULTISELECT, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR,
    OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST,
};
use windows::Win32::UI::Controls::{
    CheckDlgButton, ImageList_Add, ImageList_Create, ImageList_Destroy, ImageList_ReplaceIcon,
    InitCommonControlsEx, IsDlgButtonChecked, BST_CHECKED, BST_UNCHECKED, HDI_FORMAT, HDF_LEFT,
    HDF_RIGHT, HDF_SORTDOWN, HDF_SORTUP, HDITEMW, HEADER_CONTROL_FORMAT_FLAGS, HIMAGELIST,
    ICC_BAR_CLASSES, ICC_LISTVIEW_CLASSES, ICC_STANDARD_CLASSES, ICC_TAB_CLASSES, ICC_UPDOWN_CLASS,
    ILC_COLOR32,
    ILC_MASK, INITCOMMONCONTROLSEX, LIST_VIEW_ITEM_STATE_FLAGS, LVCOLUMNW, LVCFMT_LEFT,
    LVCFMT_RIGHT, LVCF_FMT, LVCF_SUBITEM, LVCF_TEXT, LVCF_WIDTH, LVHITTESTINFO, LVIF_IMAGE,
    LVIF_STATE, LVIF_TEXT, LVIS_FOCUSED, LVIS_SELECTED,
    LVITEMW, NMHDR, NMITEMACTIVATE, NMLISTVIEW, STATUSCLASSNAMEW, TBBUTTON, TCIF_TEXT, TCITEMW,
    TOOLBARCLASSNAMEW, WC_LISTVIEWW, WC_TABCONTROLW,
};
use windows::Win32::UI::HiDpi::{
    GetDpiForWindow, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetFocus, GetKeyState, IsWindowEnabled, SetFocus,
};
use windows::Win32::UI::Shell::{
    DragAcceptFiles, DragFinish, DragQueryFileW, FileOpenDialog, IFileOpenDialog,
    ITaskbarList3, SHBrowseForFolderW, SHGetFileInfoW, SHGetPathFromIDListW, ShellExecuteW,
    TaskbarList, BROWSEINFOW, DROPFILES, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR,
    FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, HDROP, SHFILEINFOW, SHGFI_ICON, SHGFI_SMALLICON,
    SHGFI_TYPENAME, SHGFI_USEFILEATTRIBUTES, SIGDN_FILESYSPATH, TBPF_INDETERMINATE,
    TBPF_NOPROGRESS, TBPF_NORMAL,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CallWindowProcW, CheckMenuItem, CreateIconIndirect, CreateMenu, CreatePopupMenu,
    CreateWindowExW, DefWindowProcW, DeleteMenu, DestroyIcon, DestroyMenu, DestroyWindow,
    DispatchMessageW,
    DrawMenuBar, EnableMenuItem, GetAncestor, GetClientRect, GetCursorPos, GetDlgItem, GetMenu,
    GetMenuItemCount, GetMessageW, GetSubMenu, GetWindowLongPtrW, GetWindowRect,
    GetWindowTextLengthW, GetWindowTextW, IsDialogMessageW, IsWindow, IsWindowVisible,
    IsIconic, LoadCursorW, MessageBoxW, MoveWindow, PostMessageW, PostQuitMessage, RegisterClassExW,
    SendMessageW, SetForegroundWindow, SetMenu, SetWindowLongPtrW, SetWindowPos, SetWindowTextW,
    ShowWindow, TrackPopupMenu, UnregisterClassW,
    TranslateMessage, CS_HREDRAW, CS_VREDRAW, GA_ROOT, GWL_STYLE, GWLP_USERDATA, GWLP_WNDPROC,
    HICON, HMENU,
    ICONINFO,
    IDC_ARROW, MESSAGEBOX_STYLE, MENU_ITEM_FLAGS, MF_BYCOMMAND, MF_BYPOSITION, MF_CHECKED,
    MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, SET_WINDOW_POS_FLAGS,
    SHOW_WINDOW_CMD, SWP_NOACTIVATE, SWP_NOZORDER, SW_HIDE, SW_MINIMIZE, SW_SHOWNORMAL, SW_SHOW,
    TRACK_POPUP_MENU_FLAGS,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY, WM_DPICHANGED,
    WM_DROPFILES, WM_ERASEBKGND, WM_INITMENUPOPUP, WM_KEYDOWN, WM_NOTIFY, WM_PAINT, WM_SETFONT,
    WM_SIZE, WNDPROC,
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
const WM_SETTINGCHANGE: u32 = 0x001A;
const WM_SYSCOLORCHANGE: u32 = 0x0015;
const WM_THEMECHANGED: u32 = 0x031A;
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
const WM_CTLCOLOREDIT: u32 = 0x0133;
const WM_CTLCOLORLISTBOX: u32 = 0x0134;
const WM_CTLCOLORSCROLLBAR: u32 = 0x0137;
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
const LB_GETTEXTLEN: u32 = 0x018A;
/// Posted by a worker thread to its progress dialog when it finishes.
const WM_APP_WORKER_DONE: u32 = 0x8000 + 7; // WM_APP + 7
const LBN_DBLCLK: u32 = 2;
const EN_CHANGE: u32 = 0x0300;
const WM_MENUSELECT: u32 = 0x011F;
const WM_MOUSEWHEEL: u32 = 0x020A;
const MF_HILITE: u32 = 0x0080;
const MF_POPUP_FLAG: u32 = 0x0010;
// ComboBox (address bar)
const CBS_DROPDOWN: u32 = 0x0002;
const CBS_AUTOHSCROLL: u32 = 0x0040;
const CB_INSERTSTRING: u32 = 0x014A;
const CB_DELETESTRING: u32 = 0x0144;
const CB_GETCOUNT: u32 = 0x0146;
const CB_SETEDITSEL: u32 = 0x0142;
const CBN_CLOSEUP: u32 = 8;
// TreeView (folder tree)
const TVS_HASBUTTONS: u32 = 0x0001;
const TVS_HASLINES: u32 = 0x0002;
const TVS_LINESATROOT: u32 = 0x0004;
const TVS_SHOWSELALWAYS: u32 = 0x0020;
const TVM_INSERTITEMW: u32 = 0x1100 + 50;
const TVM_DELETEITEM: u32 = 0x1100 + 1;
const TVM_EXPAND: u32 = 0x1100 + 2;
const TVM_SELECTITEM: u32 = 0x1100 + 11;
const TVM_SETIMAGELIST: u32 = 0x1100 + 9;
const TVM_GETNEXTITEM: u32 = 0x1100 + 10;
const TVE_EXPAND: usize = 0x0002;
const TVGN_CARET: usize = 0x0009;
const TVIF_TEXT: u32 = 0x0001;
const TVIF_IMAGE: u32 = 0x0002;
const TVIF_SELECTEDIMAGE: u32 = 0x0020;
const TVIF_PARAM: u32 = 0x0004;
const TVIF_CHILDREN: u32 = 0x0040;
const TVM_SETITEMW: u32 = 0x1100 + 63;
const TVN_SELCHANGEDW: u32 = 0xFFFF_FE3D; // -451 (TVN_FIRST-51)
const TVN_ITEMEXPANDINGW: u32 = 0xFFFF_FE3A; // -454 (TVN_FIRST-54)
#[repr(C)]
struct TvInsertStructW {
    h_parent: isize,
    h_insert_after: isize,
    item: TvItemW,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct TvItemW {
    mask: u32,
    h_item: isize,
    state: u32,
    state_mask: u32,
    psz_text: PWSTR,
    cch_text_max: i32,
    i_image: i32,
    i_selected_image: i32,
    c_children: i32,
    l_param: isize,
}
impl Default for TvItemW {
    fn default() -> Self {
        TvItemW {
            mask: 0,
            h_item: 0,
            state: 0,
            state_mask: 0,
            psz_text: PWSTR::null(),
            cch_text_max: 0,
            i_image: 0,
            i_selected_image: 0,
            c_children: 0,
            l_param: 0,
        }
    }
}
#[repr(C)]
struct NmTreeViewW {
    hdr: NMHDR,
    action: u32,
    item_old: TvItemW,
    item_new: TvItemW,
    pt_drag: POINT,
}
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
const LVM_GETCOLUMNWIDTH: u32 = LVM_FIRST + 29;
const LVM_GETTOPINDEX: u32 = LVM_FIRST + 39;
const LVM_GETCOUNTPERPAGE: u32 = LVM_FIRST + 40;
const LVM_GETCOLUMNORDERARRAY: u32 = LVM_FIRST + 59;
const LVM_SETCOLUMNORDERARRAY: u32 = LVM_FIRST + 58;
const LVS_EX_HEADERDRAGDROP: isize = 0x10;
const HDN_FIRST: u32 = 0xFFFF_FED4; // -300
const HDN_ENDTRACKW: u32 = HDN_FIRST - 7;
const HDN_ENDDRAG: u32 = HDN_FIRST - 11;
const LVM_SETBKCOLOR: u32 = LVM_FIRST + 1;
const LVM_SETTEXTCOLOR: u32 = LVM_FIRST + 36;
const LVM_SETTEXTBKCOLOR: u32 = LVM_FIRST + 38;
const CBN_SELCHANGE: u32 = 1;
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
// Header custom draw: the stock unthemed header paints every column as a
// raised classic button (beveled edges, grey face), which is the ugly
// mixed-edge look. We paint it flat ourselves instead.
const NM_CUSTOMDRAW: u32 = 0xFFFF_FFF4; // -12
const CDDS_PREPAINT: u32 = 0x0000_0001;
const CDDS_ITEMPREPAINT: u32 = 0x0001_0001;
const CDDS_ITEMPOSTPAINT: u32 = 0x0001_0002;
const CDDS_SUBITEM: u32 = 0x0002_0000;
const CDRF_DODEFAULT: isize = 0x0000_0000;
const CDRF_NEWFONT: isize = 0x0000_0002;
const CDRF_NOTIFYITEMDRAW: isize = 0x0000_0020;
const CDRF_NOTIFYPOSTPAINT: isize = 0x0000_0010;
const CDRF_SKIPDEFAULT: isize = 0x0000_0004;
const CDIS_HOT: u32 = 0x0000_0040;
const CDIS_SELECTED: u32 = 0x0000_0001;
#[repr(C)]
struct NmCustomDraw {
    hdr: NMHDR,
    draw_stage: u32,
    hdc: HDC,
    rc: RECT,
    item_spec: usize,
    item_state: u32,
    item_lparam: isize,
}
// Tab control
const TCM_FIRST: u32 = 0x1300;
const TCM_INSERTITEMW: u32 = TCM_FIRST + 62;
const TCM_GETCURSEL: u32 = TCM_FIRST + 11;
const TCM_SETCURSEL: u32 = TCM_FIRST + 12;
const TCM_ADJUSTRECT: u32 = TCM_FIRST + 40;
const TCN_SELCHANGE: u32 = 0xFFFF_FDD9; // -551 (TCN_FIRST-1); -525 never fires
const TCS_OWNERDRAWFIXED: u32 = 0x2000;
const WM_DRAWITEM: u32 = 0x002B;
const CDIS_DISABLED: u32 = 0x0000_0004;
// Undocumented menu-bar painting (Explorer dark menu bar).
const WM_UAHDRAWMENU: u32 = 0x0091;
const WM_UAHDRAWMENUITEM: u32 = 0x0092;
#[repr(C)]
struct DrawItemStruct {
    ctl_type: u32,
    ctl_id: u32,
    item_id: u32,
    item_action: u32,
    item_state: u32,
    hwnd_item: HWND,
    hdc: HDC,
    rc_item: RECT,
    item_data: usize,
}
#[repr(C)]
struct UahMenu {
    hmenu: HMENU,
    hdc: HDC,
    dw_flags: u32,
}
#[repr(C)]
struct UahDrawMenuItem {
    dis: DrawItemStruct,
    um: UahMenu,
    // UAHMENUITEM: iPosition + metrics; only dis/um are read.
    umi: [u32; 12],
}
const MENU_BAR_CAPTIONS: [&str; 6] =
    ["&File", "&Commands", "Tool&s", "Fav&orites", "Optio&ns", "&Help"];
#[repr(C)]
struct MenuItemInfoW {
    cb_size: u32,
    f_mask: u32,
    f_type: u32,
    f_state: u32,
    w_id: u32,
    h_sub_menu: HMENU,
    hbmp_checked: isize,
    hbmp_unchecked: isize,
    dw_item_data: usize,
    dw_type_data: *mut u16,
    cch: u32,
    hbmp_item: isize,
}
#[repr(C)]
struct MenuInfo {
    cb_size: u32,
    f_mask: u32,
    dw_style: u32,
    cy_max: u32,
    hbr_back: isize,
    dw_context_help_id: u32,
    dw_menu_data: usize,
}
#[repr(C)]
struct MeasureItemStruct {
    ctl_type: u32,
    ctl_id: u32,
    item_id: u32,
    item_width: u32,
    item_height: u32,
    item_data: usize,
}
// Toolbar
const TB_BUTTONSTRUCTSIZE: u32 = WM_USER + 30;
const TB_ADDBUTTONSW: u32 = WM_USER + 68;
const TB_SETBITMAPSIZE: u32 = WM_USER + 32;
const TB_SETBUTTONSIZE: u32 = WM_USER + 31;
const TB_SETIMAGELIST: u32 = WM_USER + 48;
const TB_SETDISABLEDIMAGELIST: u32 = WM_USER + 54;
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
const LVN_BEGINDRAG: u32 = LVN_FIRST - 9;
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
const SS_ICON: u32 = 0x0003;
const SS_REALSIZECONTROL: u32 = 0x0040;
const SS_CENTERIMAGE: u32 = 0x0200;
// Tooltips: TTN_FIRST = -520, TTN_GETDISPINFOW = TTN_FIRST - 10.
const TTN_GETDISPINFOW: u32 = 0xFFFF_FDEE; // -530
const TTM_ADDTOOLW: u32 = WM_USER + 50;
const TTF_IDISHWND: u32 = 0x0001;
const TTF_SUBCLASS: u32 = 0x0010;
const TTS_ALWAYSTIP: u32 = 0x0001;
const TTS_NOPREFIX: u32 = 0x0002;
#[repr(C)]
struct NmTtDispInfoW {
    hdr: NMHDR,
    lpsz_text: PWSTR,
    sz_text: [u16; 80],
    hinst: HINSTANCE,
    u_flags: u32,
    l_param: isize,
}
#[repr(C)]
struct ToolInfoW {
    cb_size: u32,
    u_flags: u32,
    hwnd: HWND,
    u_id: usize,
    rect: RECT,
    hinst: HINSTANCE,
    lpsz_text: PWSTR,
    l_param: isize,
    lp_reserved: *mut c_void,
}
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
/// WM_COPYDATA dwData tag for reuse-window path forwarding.
const REUSE_WINDOW_MAGIC: usize = 0x5252_5757; // "RRWW"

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
    pub const REQUEST_ADMIN: i32 = 1049;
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
    pub const THEME_DARK: i32 = 1096;
    pub const THEMES_MORE: i32 = 1098;
    pub const PASSWORDS: i32 = 1097;
    // Dynamic menu ids live in bounded ranges so a long favorites list
    // can never collide with drive/recent ids (or command ids above).
    pub const FAV_BASE: i32 = 3000; // + index, max 100
    pub const DRIVE_BASE: i32 = 3200; // + index, max 26
    pub const RECENT_BASE: i32 = 3400; // + index, max 12
    pub const COL_MENU_BASE: i32 = 3600; // + column id, max 10; +10 = Columns...
}

/// Map a Win32 command id to the platform-independent command used
/// for enablement and menu-hover hints.
fn mainui_cmd(id: i32) -> Option<crate::mainui::Cmd> {
    use crate::mainui::Cmd::*;
    Some(match id {
        cmd::SAVE_COPY => SaveCopy,
        cmd::CLOSE => Close,
        cmd::COPY_FILES => CopyFiles,
        cmd::PASTE_FILES => PasteFiles,
        cmd::COPY_NAMES => CopyNames,
        cmd::SELECT_ALL => SelectAll,
        cmd::SELECT_GROUP => SelectGroup,
        cmd::DESELECT_GROUP => DeselectGroup,
        cmd::INVERT_SELECTION => InvertSelection,
        cmd::ADD => Add,
        cmd::EXTRACT_TO | cmd::EXTRACT_SELECTED => ExtractTo,
        cmd::TEST => Test,
        cmd::VIEW => View,
        cmd::DELETE => Delete,
        cmd::RENAME => Rename,
        cmd::PRINT => Print,
        cmd::EXTRACT_HERE => ExtractHere,
        cmd::COMMENT => Comment,
        cmd::PROTECT => Protect,
        cmd::LOCK => Lock,
        cmd::WIZARD => Wizard,
        cmd::SCAN => Scan,
        cmd::CONVERT => Convert,
        cmd::REPAIR => Repair,
        cmd::SFX => Sfx,
        cmd::FIND => Find,
        cmd::INFO => Info,
        cmd::REPORT => Report,
        cmd::BENCHMARK => Benchmark,
        cmd::FAV_ADD => FavAdd,
        _ => return None,
    })
}
fn cmd_id(c: crate::mainui::Cmd) -> i32 {
    use crate::mainui::Cmd::*;
    match c {
        SaveCopy => cmd::SAVE_COPY,
        Close => cmd::CLOSE,
        CopyFiles => cmd::COPY_FILES,
        PasteFiles => cmd::PASTE_FILES,
        CopyNames => cmd::COPY_NAMES,
        SelectAll => cmd::SELECT_ALL,
        SelectGroup => cmd::SELECT_GROUP,
        DeselectGroup => cmd::DESELECT_GROUP,
        InvertSelection => cmd::INVERT_SELECTION,
        Add => cmd::ADD,
        ExtractTo => cmd::EXTRACT_TO,
        Test => cmd::TEST,
        View => cmd::VIEW,
        Delete => cmd::DELETE,
        Rename => cmd::RENAME,
        Print => cmd::PRINT,
        ExtractHere => cmd::EXTRACT_HERE,
        Comment => cmd::COMMENT,
        Protect => cmd::PROTECT,
        Lock => cmd::LOCK,
        Wizard => cmd::WIZARD,
        Scan => cmd::SCAN,
        Convert => cmd::CONVERT,
        Repair => cmd::REPAIR,
        Sfx => cmd::SFX,
        Find => cmd::FIND,
        Info => cmd::INFO,
        Report => cmd::REPORT,
        Benchmark => cmd::BENCHMARK,
        FavAdd => cmd::FAV_ADD,
    }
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
/// Lossless path <-> UTF-16. `to_string_lossy` would silently rewrite a
/// filename containing unpaired surrogates to a different file.
fn wide_os(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}
fn path_wide(p: &Path) -> Vec<u16> {
    wide_os(p.as_os_str())
}
fn path_from_wide(v: &[u16]) -> PathBuf {
    use std::os::windows::ffi::OsStringExt;
    let end = v.iter().position(|&c| c == 0).unwrap_or(v.len());
    PathBuf::from(std::ffi::OsString::from_wide(&v[..end]))
}
/// Persist a path in a text file without losing unpaired surrogates:
/// plain UTF-8 when possible, otherwise hex-encoded UTF-16 units.
fn path_to_storage(p: &Path) -> String {
    if let Some(s) = p.to_str() {
        if !s.starts_with("utf16:") {
            return s.to_string();
        }
    }
    use std::os::windows::ffi::OsStrExt;
    let mut out = String::from("utf16:");
    for unit in p.as_os_str().encode_wide() {
        out.push_str(&format!("{unit:04x}"));
    }
    out
}
fn path_from_storage(s: &str) -> PathBuf {
    if let Some(hex) = s.strip_prefix("utf16:") {
        // Strict: a malformed stored value (truncated or non-hex)
        // must not silently decode to a different, shorter path
        // by dropping the bad units. Fall back to the literal
        // text, which names no real file and fails closed.
        if !hex.is_empty() && hex.len() % 4 == 0 {
            let units: Option<Vec<u16>> = (0..hex.len())
                .step_by(4)
                .map(|i| u16::from_str_radix(&hex[i..i + 4], 16).ok())
                .collect();
            if let Some(units) = units {
                return path_from_wide(&units);
            }
        }
    }
    PathBuf::from(s)
}
/// Same file, through `..`, case differences, and symlinks/junctions
/// when both exist. Plain `==` misses all of those aliases.
fn same_file(a: &Path, b: &Path) -> bool {
    fn norm(p: &Path) -> PathBuf {
        if let Ok(c) = std::fs::canonicalize(p) {
            return c;
        }
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(p)
        };
        let mut out = PathBuf::new();
        for c in abs.components() {
            match c {
                std::path::Component::ParentDir => {
                    out.pop();
                }
                std::path::Component::CurDir => {}
                other => out.push(other.as_os_str()),
            }
        }
        out
    }
    // A hard-link alias is the same file under another
    // name, which path comparison cannot see.
    if let (Some(x), Some(y)) = (
        crate::stable_file_identity(a),
        crate::stable_file_identity(b),
    ) {
        if x == y {
            return true;
        }
    }
    let (a, b) = (norm(a), norm(b));
    a == b
        || a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}
fn path_is_within(path: &Path, ancestor: &Path) -> bool {
    // Component-wise prefix (Path::starts_with), never string prefix.
    let canon = |p: &Path| {
        std::fs::canonicalize(p).unwrap_or_else(|_| {
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                std::env::current_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(p)
            }
        })
    };
    canon(path).starts_with(canon(ancestor))
}
/// Crate inputs are Strings: refuse non-UTF-8 paths instead of
/// lossily archiving a different file.
fn inputs_to_strings(files: &[PathBuf]) -> Result<Vec<String>, String> {
    files
        .iter()
        .map(|f| {
            f.to_str()
                .map(|s| s.to_string())
                .ok_or_else(|| format!("path is not valid UTF-8: {}", f.display()))
        })
        .collect()
}
/// Directory prefix with a guaranteed trailing slash, so folder "a"
/// never prefix-matches "abc/...".
fn dir_prefix(name: &str) -> String {
    if name.ends_with('/') {
        name.to_string()
    } else {
        format!("{name}/")
    }
}
fn entry_matches_row(entry: &crate::EntryInfo, row_name: &str, row_is_dir: bool) -> bool {
    if row_is_dir {
        entry.name.starts_with(&dir_prefix(row_name))
    } else {
        entry.name == row_name
    }
}
/// True for symlinks and junctions (any reparse point).
fn is_reparse_point(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            md.file_type().is_symlink()
                || md.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
        }
        Err(_) => false,
    }
}
/// Unique, unpredictable temp directory, created with create_dir
/// (fails if it already exists) so a pre-planted symlink at a
/// predictable path is never followed or recursively deleted.
/// Whether the currently open archive sits on a removable disk,
/// for Settings > Paths "Use only for removable disks". An atomic
/// because temp dirs are created on worker threads.
static ARCHIVE_ON_REMOVABLE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
fn drive_is_removable(path: &Path) -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDriveTypeW(root: *const u16) -> u32;
    }
    let text = path.to_string_lossy();
    let mut chars = text.chars();
    let root = match (chars.next(), chars.next()) {
        (Some(drive), Some(':')) if drive.is_ascii_alphabetic() => {
            format!("{drive}:\\")
        }
        _ => return false,
    };
    let root_w = wide(&root);
    // DRIVE_REMOVABLE = 2.
    unsafe { GetDriveTypeW(root_w.as_ptr()) == 2 }
}
fn unique_temp_dir(prefix: &str) -> io::Result<PathBuf> {
    // Settings > Paths temp folder; with "Use only for removable
    // disks" it applies only while the open archive is removable.
    // Both keys come from one extra snapshot.
    let extra = extra_snapshot();
    let custom_applies = crate::wizard_settings::temp_folder_applies(
        extra.get("temp_removable_only").map(|v| v.as_str()) == Some("1"),
        ARCHIVE_ON_REMOVABLE.load(std::sync::atomic::Ordering::Relaxed),
    );
    let base = if custom_applies {
        extra
            .get("temp_folder")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir)
    } else {
        std::env::temp_dir()
    };
    // Create inside the canonical base and prove it is
    // still that folder afterwards: a base swapped for a
    // link between the check and the create would place
    // staged plaintext in the link target instead.
    let base = std::fs::canonicalize(&base).unwrap_or(base);
    let base_identity = crate::stable_file_identity(&base);
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    for _ in 0..100 {
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = base.join(format!(
            "rustrar-{prefix}-{}-{n}-{:x}",
            std::process::id(),
            nanos ^ ((n as u128) << 64)
        ));
        match std::fs::create_dir(&dir) {
            Ok(()) => {
                if base_identity.is_some() && crate::stable_file_identity(&base) != base_identity {
                    let _ = std::fs::remove_dir(&dir);
                    return Err(io::Error::other(
                        "the temp folder changed while creating a temporary folder",
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                }
                return Ok(dir);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("cannot create a unique temp folder"))
}
/// Unique sibling temp file path (not created) for atomic replace:
/// write here, then rename over the destination, so a failure or
/// cancel never destroys the existing destination.
fn unique_sibling_temp(target: &Path, tag: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let parent = target
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    parent.join(format!(
        ".rustrar-{tag}-{}-{n}-{:x}.tmp",
        std::process::id(),
        nanos
    ))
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
/// metrics these dialog layouts are authored against).
fn du_x(v: i32, dpi: u32) -> i32 {
    (v * 7 * dpi as i32) / (4 * 96)
}
fn du_y(v: i32, dpi: u32) -> i32 {
    (v * 2 * dpi as i32) / 96
}
fn make_font(dpi: u32) -> HFONT {
    // Segoe UI 9pt = MS Shell Dlg 2 8pt metrics the layouts use.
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
        // The text can grow between the length query and the copy;
        // retry with a bigger buffer instead of returning a truncation.
        let mut cap = 256usize;
        for _ in 0..8 {
            let len = GetWindowTextLengthW(hwnd);
            if len <= 0 {
                return String::new();
            }
            cap = cap.max(len as usize + 1).min(1_000_001);
            let mut buf = vec![0u16; cap];
            let n = GetWindowTextW(hwnd, &mut buf);
            if n <= 0 {
                return String::new();
            }
            if (n as usize) < cap - 1 || cap >= 1_000_001 {
                return from_wide(&buf[..n as usize]);
            }
            cap = (cap * 2).min(1_000_001);
        }
        String::new()
    }
}
/// Owner that is safe to pass to a modal API: the given window if it
/// still exists, else the main window, else none. A stale HWND can be
/// recycled by an unrelated window.
fn valid_owner(owner: HWND) -> HWND {
    unsafe {
        // A hidden owner (dialog-only shell actions keep the
        // main window hidden) makes owned dialogs/message
        // boxes invisible or fail outright, so OK looked like
        // it did nothing. Only visible windows may own.
        if !owner.is_invalid()
            && IsWindow(owner).as_bool()
            && IsWindowVisible(owner).as_bool()
        {
            return owner;
        }
        let app = main_app();
        if !app.is_null()
            && !(*app).hwnd.is_invalid()
            && IsWindow((*app).hwnd).as_bool()
            && IsWindowVisible((*app).hwnd).as_bool()
        {
            return (*app).hwnd;
        }
        HWND::default()
    }
}
fn set_text(hwnd: HWND, s: &str) {
    let w = wide(s);
    unsafe {
        let _ = SetWindowTextW(hwnd, pcw(&w));
    }
}
/// A comment file read within the comment budget: an
/// oversized or non-regular file refuses instead of
/// loading without bound into a dialog.
fn read_comment_file(
    path: &std::path::Path,
) -> std::io::Result<String> {
    let raw = crate::read_capped_path(path, 16 * 1024 * 1024)?;
    if raw.len() > 16 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "comment file is too large",
        ));
    }
    Ok(crate::decode_config_text(&raw))
}

fn msg_box(owner: HWND, text: &str, caption: &str, style: u32) -> i32 {
    // An error box can carry an archive, path, or entry
    // name that embeds a held credential or a credential
    // assignment; mask it exactly as the command line
    // masks its errors. Confirmations keep their text.
    let masked;
    let text = if style & MB_ICONERROR != 0 {
        masked = crate::mask_secret_text(text);
        &masked
    } else {
        text
    };
    // Native MessageBoxW always renders light, even with dark
    // chrome allowed for the app (verified live: Test result in
    // dark mode). In dark theme use our own dialog, which follows
    // the theme; light theme keeps the native box like the
    // original.
    if dark_theme() {
        if let Some(r) = dark_msg_box(owner, text, caption, style) {
            return r;
        }
    }
    let t = wide(text);
    let c = wide(caption);
    unsafe { MessageBoxW(valid_owner(owner), pcw(&t), pcw(&c), MESSAGEBOX_STYLE(style)).0 }
}

/// Dark-theme message box on the dialog framework. Returns None
/// for styles we do not model, so the caller falls back native.
/// Esc/close maps like native: OK box -> IDOK, Yes/No -> IDNO,
/// Yes/No/Cancel -> IDCANCEL.
fn dark_msg_box(owner: HWND, text: &str, caption: &str, style: u32) -> Option<i32> {
    let buttons: &[(i32, &str)] = match style & 0xF {
        0 => &[(IDOK, "&OK")],
        4 => &[(IDYES, "&Yes"), (IDNO, "&No")],
        3 => &[(IDYES, "&Yes"), (IDNO, "&No"), (IDCANCEL, "Cancel")],
        _ => return None,
    };
    let esc_result = match style & 0xF {
        0 => IDOK,
        4 => IDNO,
        _ => IDCANCEL,
    };
    // Height from wrapped lines at ~52 chars per line in
    // 210 DU. A text past the height cap falls back to
    // the native box, which grows: clipping the tail of
    // a long error hides the part that matters.
    if !crate::mainui::dark_msg_box_fits_captioned(caption, text) {
        return None;
    }
    let lines: usize = crate::mainui::msg_box_wrapped_lines(text).clamp(1, 18);
    let text_h = (lines as i32) * 9 + 4;
    let mut spec = DlgSpec::new(caption, 226, text_h + 34);
    spec.no_buttons = true;
    spec.controls.push(ctl(
        0,
        ALWAYS,
        CtlKind::WrapLabel,
        8,
        8,
        210,
        text_h,
        text,
    ));
    let bw = 50;
    let total = buttons.len() as i32 * bw + (buttons.len() as i32 - 1) * 6;
    let mut x = 226 - 8 - total;
    for (i, (id, label_text)) in buttons.iter().enumerate() {
        // Custom ids: IDOK/IDCANCEL are intercepted by dlg_command
        // before the callback, so offset and map back.
        spec.controls.push(button(
            9201 + i as i32,
            ALWAYS,
            x,
            text_h + 16,
            bw,
            label_text,
        ));
        let _ = id;
        x += bw + 6;
    }
    // Sentinel, not esc_result: an explicit No/Cancel click sets
    // choice to IDNO/IDCANCEL, which must not be mistaken below
    // for "callback never ran" (that rewrote No/Cancel to Yes).
    let choice = std::rc::Rc::new(std::cell::Cell::new(i32::MIN));
    let choice_cb = choice.clone();
    let ids: Vec<i32> = buttons.iter().map(|(id, _)| *id).collect();
    let result = run_dialog(
        owner,
        spec,
        DlgResult::default(),
        HashMap::new(),
        Some(Box::new(move |_ctx, id| {
            if (9201..9201 + ids.len() as i32).contains(&id) {
                choice_cb.set(ids[(id - 9201) as usize]);
                DlgAction::CloseOk
            } else {
                DlgAction::Stay
            }
        })),
    );
    // Enter reaches dlg_command as IDOK and closes with a result
    // without touching the callback: that is the default button
    // (first), like native. Esc/close yields no result and maps
    // to esc_result. An explicit click already set choice.
    if choice.get() == i32::MIN {
        choice.set(if result.is_some() {
            buttons[0].0
        } else {
            esc_result
        });
    }
    Some(choice.get())
}
/// Arguments for an elevation relaunch. The recorded shell
/// action is only replayed while it still names the archive
/// on screen; once the user has moved to a different archive,
/// replaying the launch action would reopen (and redo) the
/// old one elevated, so the current archive wins. With no
/// archive open (add-style actions) the recorded action is
/// the only description of the work and is kept.
fn elevation_args_choice(
    recorded: Option<Vec<String>>,
    current_archive: Option<&str>,
    argv: Vec<String>,
) -> Vec<String> {
    if let Some(current) = current_archive {
        if let Some(recorded) = recorded {
            // Archive-opening actions name their archive as
            // the first file: replay only when that exact
            // slot still is the archive on screen. The
            // current archive appearing later in the list
            // (a second selected archive) does not make the
            // recorded action about it.
            let archive_opening = matches!(
                recorded.first().map(String::as_str),
                Some(
                    "gui-extract"
                        | "gui-extract-here"
                        | "gui-extract-to"
                        | "gui-extract-each"
                        | "gui-convert"
                        | "gui-test"
                )
            );
            let still_current = if archive_opening {
                recorded.get(1).is_some_and(|a| a == current)
            } else {
                recorded.iter().skip(1).any(|a| a == current)
            };
            if still_current {
                return recorded;
            }
        }
        return vec![current.to_string()];
    }
    recorded.unwrap_or(argv)
}
/// Modal dialogs and operation workers alive anywhere in
/// the process. Process-global, not read from the main
/// window state: an error shown from another thread, or
/// before the main window exists, must still see a running
/// worker, and a worker can outlive its progress dialog
/// (the dialog loop ends on a quit message while the
/// worker is still writing), so the two counts are tracked
/// separately.
static MODAL_DEPTH_GLOBAL: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static WORKER_ACTIVE_GLOBAL: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
/// An elevation offer or manual relaunch is between its
/// check and its exit. A second offer re-entered through
/// the confirm dialog's message pump must not race it.
static ELEVATION_EXIT_IN_PROGRESS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn modal_or_worker_active() -> bool {
    MODAL_DEPTH_GLOBAL.load(std::sync::atomic::Ordering::SeqCst) > 0
        || WORKER_ACTIVE_GLOBAL.load(std::sync::atomic::Ordering::SeqCst)
            > 0
}

/// Whether an error may offer the elevation relaunch.
/// Never while a modal dialog or its worker is running:
/// accepting exits this copy, which would kill the worker
/// mid-write and strand its staged files; the plain error
/// shows instead and the operation finishes or cancels
/// normally. Never while closing either.
fn elevation_offer_allowed(
    should_offer: bool,
    spaced: bool,
    modal_depth: usize,
    worker_active: usize,
    closing: bool,
) -> bool {
    should_offer
        && spaced
        && modal_depth == 0
        && worker_active == 0
        && !closing
}

fn err_box(owner: HWND, text: &str) {
    log_line(&format!("Error: {text}"));
    // A privileged target folder asks for elevation instead of
    // failing, like the original: relaunch the same command
    // elevated (the dialog reopens there) and close this copy.
    // Declining shows the error. Offers are spaced, not
    // once-per-process: a batch must not re-prompt for every
    // remaining archive, but a later, separate operation in
    // the same window must be offered again.
    static ELEVATION_OFFERED_AT: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let last_offer = ELEVATION_OFFERED_AT.load(std::sync::atomic::Ordering::SeqCst);
    let app_state = main_app();
    let closing = !app_state.is_null() && unsafe { (*app_state).closing };
    // Claim the offer before showing the confirm: its
    // message pump can dispatch another error, and two
    // offers must not both reach the relaunch-and-exit.
    let claimed = elevation_offer_allowed(
        crate::gui_should_offer_elevation(text),
        now_ms.saturating_sub(last_offer) > 60_000,
        MODAL_DEPTH_GLOBAL.load(std::sync::atomic::Ordering::SeqCst),
        WORKER_ACTIVE_GLOBAL.load(std::sync::atomic::Ordering::SeqCst),
        closing,
    ) && !ELEVATION_EXIT_IN_PROGRESS
        .swap(true, std::sync::atomic::Ordering::SeqCst);
    if claimed {
        ELEVATION_OFFERED_AT.store(now_ms, std::sync::atomic::Ordering::SeqCst);
        // The state checked above can change while the
        // confirm is up: its pump dispatches posted
        // commands, which can start a modal operation and
        // its worker. Re-check after the answer, before
        // any relaunch, and fall back to the plain error
        // instead of exiting over that worker.
        let accepted = confirm(
            owner,
            "Access to the destination folder was denied. It needs administrator rights.\n\nRestart RustRAR as administrator and try again?",
        );
        let app_now = main_app();
        let closing_now =
            !app_now.is_null() && unsafe { (*app_now).closing };
        if !accepted || closing_now || modal_or_worker_active() {
            ELEVATION_EXIT_IN_PROGRESS
                .store(false, std::sync::atomic::Ordering::SeqCst);
            // Declining is remembered briefly (see above): a
            // batch must not re-prompt for every remaining
            // archive.
        } else {
            let recorded = crate::LAST_GUI_ACTION
                .lock()
                .ok()
                .and_then(|slot| slot.clone());
            let app = main_app();
            // Only a UTF-8 archive name can travel in the
            // relaunch arguments; a lossy rendering would make
            // the elevated copy open a different file, so a
            // non-UTF-8 archive falls back to the recorded
            // action / original argv instead.
            let current_archive = if app.is_null() {
                None
            } else {
                unsafe { (*app).archive.as_ref() }
                    .and_then(|p| p.to_str().map(str::to_string))
            };
            let argv: Vec<String> = std::env::args_os()
                .skip(1)
                .map(|a| crate::decode_raw_name(&crate::os_bytes(&a)))
                .collect();
            let mut args = elevation_args_choice(
                recorded,
                current_archive.as_deref(),
                argv,
            );
            crate::strip_elevation_prefix(&mut args);
            // Wait for the elevated copy (hidden meanwhile) so
            // its failure is reported here instead of exiting 0
            // and masking it; its exit code becomes ours. The
            // main window hides, not the error's owner: the
            // owner may be a dialog whose own modal loop is
            // still on the stack, and hiding or reshowing it
            // here would strand that dialog. Its prior
            // visibility is restored exactly on failure.
            let main_hwnd = if !app.is_null()
                && unsafe { !(*app).hwnd.is_invalid() }
            {
                unsafe { (*app).hwnd }
            } else {
                owner
            };
            let was_visible = unsafe {
                !main_hwnd.is_invalid()
                    && IsWindow(main_hwnd).as_bool()
                    && IsWindowVisible(main_hwnd).as_bool()
            };
            // Captured before the hide so the failure path can
            // restore the exact state (maximized stays maximized,
            // minimized stays minimized); SW_SHOWNORMAL would
            // shrink a maximized window to its restored size.
            let was_iconic = was_visible
                && unsafe { IsIconic(main_hwnd).as_bool() };
            if was_visible {
                unsafe {
                    let _ = ShowWindow(main_hwnd, SW_HIDE);
                }
            }
            match crate::relaunch_elevated(&args, true) {
                Ok(code) => {
                    if !app.is_null() {
                        unsafe {
                            // Exiting bypasses the close
                            // handler, so do its cleanup here:
                            // decrypted view temps must not
                            // survive as plaintext, and the
                            // column layout is captured as on
                            // close.
                            (*app).closing = true;
                            (*app).capture_column_layout();
                            (*app).cleanup_view_temps();
                        }
                    }
                    std::process::exit(code as i32);
                }
                Err(e) => {
                    ELEVATION_EXIT_IN_PROGRESS
                        .store(false, std::sync::atomic::Ordering::SeqCst);
                    // The offer stamp above also covers failure:
                    // a batch must not re-prompt per archive.
                    if was_visible {
                        unsafe {
                            let _ = ShowWindow(
                                main_hwnd,
                                SHOW_WINDOW_CMD(
                                    crate::mainui::reshow_command(was_iconic),
                                ),
                            );
                        }
                    }
                    log_line(&format!("Error: {e}"));
                    msg_box(owner, &e.to_string(), "RustRAR", MB_OK | MB_ICONERROR);
                    return;
                }
            }
        }
    }
    msg_box(owner, text, "RustRAR", MB_OK | MB_ICONERROR);
}
/// Manual "Request administrative access": relaunch the same
/// archive/action elevated and close this copy. Declining the
/// consent prompt is quiet; the window simply stays as it is.
fn request_admin_access(app: *mut App) {
    unsafe {
        if crate::is_elevated() {
            info_box(
                (*app).hwnd,
                "RustRAR is already running with administrator rights.",
            );
            return;
        }
        // Never relaunch out from under a modal operation:
        // closing this copy would kill its worker mid-write.
        // The counts are process-global: a worker can
        // outlive its progress dialog, and another elevation
        // exit may already be in progress.
        if (*app).closing
            || modal_or_worker_active()
            || ELEVATION_EXIT_IN_PROGRESS
                .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            info_box(
                (*app).hwnd,
                "Another operation is running; wait for it to finish before requesting administrative access.",
            );
            return;
        }
        let recorded = crate::LAST_GUI_ACTION
            .lock()
            .ok()
            .and_then(|slot| slot.clone());
        // As in the error path: never carry a lossy archive
        // name into the elevated copy.
        let current_archive = (*app)
            .archive
            .as_ref()
            .and_then(|p| p.to_str().map(str::to_string));
        let argv: Vec<String> = std::env::args_os()
            .skip(1)
            .map(|a| crate::decode_raw_name(&crate::os_bytes(&a)))
            .collect();
        let mut args =
            elevation_args_choice(recorded, current_archive.as_deref(), argv);
        crate::strip_elevation_prefix(&mut args);
        match crate::relaunch_elevated(&args, false) {
            Ok(_) => {
                // Re-check before closing: messages pumped
                // during the consent prompt can have started
                // a modal operation, and destroying the main
                // window would kill its worker. The elevated
                // copy is already running either way; this
                // copy stays open to finish its operation.
                if modal_or_worker_active() {
                    ELEVATION_EXIT_IN_PROGRESS
                        .store(false, std::sync::atomic::Ordering::SeqCst);
                    info_box(
                        (*app).hwnd,
                        "RustRAR was restarted as administrator, and this copy stays open until its running operation finishes.",
                    );
                    return;
                }
                // DestroyWindow bypasses the close handler,
                // so do its cleanup here: decrypted view
                // temps must not survive as plaintext, and
                // the column layout is captured as on close.
                // Only after the elevated copy started, so a
                // declined prompt keeps the viewer files.
                (*app).closing = true;
                (*app).capture_column_layout();
                (*app).cleanup_view_temps();
                let _ = DestroyWindow((*app).hwnd);
            }
            Err(e) if crate::elevation_was_declined(&e) => {
                ELEVATION_EXIT_IN_PROGRESS
                    .store(false, std::sync::atomic::Ordering::SeqCst);
            }
            Err(e) => {
                ELEVATION_EXIT_IN_PROGRESS
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                msg_box((*app).hwnd, &e.to_string(), "RustRAR", MB_OK | MB_ICONERROR);
            }
        }
    }
}
fn info_box(owner: HWND, text: &str) {
    msg_box(owner, text, "RustRAR", MB_OK | MB_ICONINFORMATION);
}
fn confirm(owner: HWND, text: &str) -> bool {
    msg_box(owner, text, "RustRAR", MB_YESNO | MB_ICONQUESTION) == IDYES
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
fn address_history_path() -> PathBuf {
    config_dir().join("address-history.txt")
}
fn log_path() -> PathBuf {
    // Settings > Paths log file, persisted in win32-extra.
    if let Some(p) = extra_get("log_file").filter(|s| !s.trim().is_empty()) {
        return PathBuf::from(p);
    }
    config_dir().join("rustrar.log")
}
fn load_kv(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    // Legacy decode: one non-UTF-8 value must not drop
    // every saved setting to defaults.
    if let Some(raw) = crate::read_small_config(path) {
        let text = crate::decode_config_text(&raw);
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(
                    k.trim().to_string(),
                    crate::batch2::line_value_decode(v),
                );
            }
        }
    }
    map
}
fn save_kv(path: &Path, map: &HashMap<String, String>) -> io::Result<()> {
    // Bound to the file present as the save began: a
    // swap during the save refuses instead of being
    // overwritten unseen.
    let expected = crate::expected_target_state(path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    let mut text = String::new();
    for k in keys {
        text.push_str(&format!(
            "{k}={}\n",
            crate::batch2::line_value_encode(&map[k])
        ));
    }
    if text.len() > 16 * 1024 * 1024 {
        return Err(io::Error::other(
            "dialog settings file is too large to save",
        ));
    }
    // Judged whole, as in the merge update: a held or
    // secret-shaped value never persists in plain form.
    if crate::config_text_carries_secret_or_held(&text) {
        return Err(io::Error::other(
            "the dialog settings carry a secret; remove it before saving them",
        ));
    }
    crate::atomic_write_expected(path, text.as_bytes(), expected)
}
fn load_lines(path: &Path) -> Vec<String> {
    crate::read_small_config(path)
        .map(|raw| {
            crate::decode_config_text(&raw)
                .lines()
                .map(crate::batch2::line_value_decode)
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
}
fn save_lines(path: &Path, lines: &[String]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Atomic, like the extra file: a plain write follows
    // a planted symlink at the favorites/history path
    // and truncates whatever it points at.
    let text = lines
        .iter()
        .map(|l| crate::batch2::line_value_encode(l))
        .collect::<Vec<_>>()
        .join("\n");
    if text.len() > 16 * 1024 * 1024 {
        return Err(io::Error::other(
            "dialog settings file is too large to save",
        ));
    }
    crate::atomic_write(path, text.as_bytes())
}
fn log_line(text: &str) {
    // One extra snapshot decides whether, where, and how
    // much to log: rereading each key by path could pair
    // one version's log file with another's limit.
    let extra = extra_snapshot();
    if extra.get("write_log").map(|v| v.as_str()) == Some("0") {
        return;
    }
    let path = match extra.get("log_file").filter(|s| !s.trim().is_empty()) {
        Some(p) => PathBuf::from(p),
        None => config_dir().join("rustrar.log"),
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    use std::io::{Read, Seek, SeekFrom,Write};
    // Append and limit through the one opened file: a
    // path swapped after the open is never the file
    // truncated, and the tail read is the file appended.
    let Ok(mut f) = std::fs::OpenOptions::new().read(true)
        .create(true).append(true).open(&path)
    else {
        return;
    };
        let _ = writeln!(f, "{text}");
    
    // Settings > System "Limit log file size": keep the newest
    // whole lines within the configured KiB budget.
    if extra.get("limit_log_size").map(|v| v.as_str()) == Some("1") {
        let limit_kb: usize = extra
            .get("log_limit_kb")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(100)
            .clamp(1, 100_000);
        // Read only a bounded tail: the limit exists to
        // keep the file small, so enforcing it must not
        // load an unbounded file whole first.
        let budget = limit_kb * 1024;
        let size = f.metadata()
            .map(|m| m.len())
            .unwrap_or(0);
        if size > budget as u64 {
            
            let tail_text = (|| -> io::Result<String> {
                    f.seek(SeekFrom::End(
                        -(budget as i64 + 1),
                    ))?;
                    let mut raw = Vec::new();
                    (&f).take(budget as u64 + 1)
                        .read_to_end(&mut raw)?;
                    Ok(crate::decode_config_text(&raw))
                }
            )();
            if let Ok(current) = tail_text {
                let tail =
                    crate::wizard_settings::truncate_log_tail(
                        &current, budget,
                    );
                if f.set_len(0).is_ok() && f.seek(SeekFrom::Start(0)).is_ok() {
                let _ = f.write_all( tail.as_bytes());
            }
        }
    }
}
}
/// Identity of the file a log path currently names, by
/// handle, so a later clear can prove it is clearing
/// the file that was shown or confirmed.
fn log_file_identity(path: &Path) -> Option<(u64, u64)> {
    crate::stable_file_identity(path)
}
fn clear_log_at(path: &Path, expected: Option<(u64, u64)>) -> io::Result<()> {
    if let Some(expected) = expected {
        if crate::stable_file_identity(path) != Some(expected) {
            return Err(io::Error::other(
                "the log file changed; refusing to clear a different file",
            ));
        }
    }
    // Atomic replace, never a truncating write through a
    // link at the log path.
    crate::atomic_write(path, b"")
}
fn extra_get(key: &str) -> Option<String> {
    load_kv(&extra_path()).get(key).cloned()
}
/// One read of the dialog settings file. Consumers that
/// decide from several keys (viewer, Setup, temp, log)
/// take this snapshot instead of rereading the file per
/// key, so a swap mid-decision cannot mix two versions.
fn extra_snapshot() -> HashMap<String, String> {
    load_kv(&extra_path())
}
fn extra_set(pairs: &[(&str, &str)]) {
    let _ = extra_set_result(pairs);
}
fn extra_set_result(pairs: &[(&str, &str)]) -> io::Result<()> {
    // Merge over the current file with a change check,
    // so a concurrent dialog update is not clobbered by
    // a stale map.
    crate::update_kv_file(&extra_path(), pairs)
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

/// The cleared operation set is defined once in the core
/// (crate::CANONICAL_OP_ENV, with the shared exclusions and
/// settings projection) and shared by both front ends.
/// Persisted settings are re-applied on top of the cleared
/// state (so the large-memory-pages setting still works, from
/// the settings file rather than ambient env), then the
/// dialog's own values. A neutral guard clears the settings
/// projection without reapplying it.
use crate::{CANONICAL_OP_ENV, SETTINGS_ENV_PROJECTION};

/// Process-global env is shared by every worker: one operation
/// at a time may hold it, under the shared environment lock
/// (crate::env_lock, the same lock launch-time scrubbing
/// takes). A backgrounded operation keeps the lock until it
/// finishes; the next operation's worker waits instead of
/// racing the env (and the password store) under it.
/// Guards alive on any thread; settings env application from
/// another thread defers while this is nonzero.
static ENV_OP_ACTIVE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
/// Settings whose env application was deferred during an
/// operation; applied when the outermost guard drops.
static PENDING_SETTINGS_ENV: std::sync::Mutex<Option<crate::Settings>> =
    std::sync::Mutex::new(None);
thread_local! {
    /// Guards alive on this thread. A nested guard inherits the
    /// outer operation's env instead of re-locking (deadlock)
    /// or re-clearing the outer dialog's values.
    static ENV_GUARD_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn env_op_active() -> bool {
    ENV_OP_ACTIVE.load(std::sync::atomic::Ordering::SeqCst) > 0
}
fn env_guard_depth() -> usize {
    ENV_GUARD_DEPTH.with(|d| d.get())
}

/// RAII env snapshot: values set through the guard are restored to
/// their previous state on drop (including early returns and panics),
/// so a dialog password, FORCE flag, or TMP override for one operation
/// never leaks into the next one or into child processes afterwards.
/// The outermost guard holds the environment lock for the
/// whole operation, clears the canonical operation env, and
/// re-applies persisted settings on top; dialog values layer
/// over that via `set`.
struct EnvGuard {
    saved: Vec<(String, Option<std::ffi::OsString>)>,
    outermost: bool,
    _lock: Option<crate::EnvLockGuard>,
    _message_control: Option<crate::MessageControlGuard>,
}
impl EnvGuard {
    fn new() -> Self {
        Self::with_settings(true)
    }
    /// Guard for operations that must not read dialog
    /// operation options (rename, archive information): the
    /// canonical set is cleared and persisted settings are
    /// not layered back on, so the core falls back to the
    /// saved settings file exactly as in the other front end.
    /// Values the caller sets explicitly through `set` still
    /// apply. Like `new`, only the outermost guard clears.
    fn neutral() -> Self {
        Self::with_settings(false)
    }
    fn with_settings(apply_settings: bool) -> Self {
        let outermost = env_guard_depth() == 0;
        let lock = if outermost {
            Some(crate::env_lock())
        } else {
            None
        };
        ENV_GUARD_DEPTH.with(|d| d.set(d.get() + 1));
        ENV_OP_ACTIVE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut guard = EnvGuard {
            saved: Vec::new(),
            outermost,
            _lock: lock,
            _message_control: None,
        };
        if outermost {
            // Credentials never ride the environment during
            // an operation, as in the other front end, and
            // are not restored afterwards: children must
            // not inherit them. RARINISWITCHES stays, as
            // configuration the operation itself reads.
            for key in crate::CREDENTIAL_ENV_VARS {
                if *key != "RARINISWITCHES" {
                    std::env::remove_var(key);
                }
            }
            let mut clear: Vec<(&str, Option<&str>)> =
                CANONICAL_OP_ENV.iter().map(|k| (*k, None)).collect();
            clear.extend(
                SETTINGS_ENV_PROJECTION
                    .iter()
                    .map(|(_, env_key)| (*env_key, None)),
            );
            guard.set(&clear);
            if apply_settings {
                apply_settings_env(&crate::load_settings());
            }
            // Cached -ierr/-idq state follows the cleared
            // snapshot, not the launch switches.
            guard._message_control =
                Some(crate::MessageControlGuard::from_env());
        }
        guard
    }
    fn set(&mut self, pairs: &[(&str, Option<&str>)]) {
        for (k, v) in pairs {
            if !self.saved.iter().any(|(key, _)| key == k) {
                self.saved.push((k.to_string(), std::env::var_os(k)));
            }
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}
impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, v) in self.saved.drain(..) {
            match v {
                Some(v) => std::env::set_var(&k, v),
                None => std::env::remove_var(&k),
            }
        }
        ENV_GUARD_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
        ENV_OP_ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        if self.outermost {
            // Flush settings env deferred during the operation
            // while still holding the lock, so the next
            // operation cannot start on half-applied settings.
            let pending = PENDING_SETTINGS_ENV
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(settings) = pending {
                // This guard still holds the environment lock here.
                apply_settings_env_locked(&settings);
            }
        }
    }
}

/// Password via the core in-memory store, never the environment.
/// Restores the previous store on drop unless `keep` is set (reuse
/// password + successful operation).
struct PasswordGuard {
    previous: Option<String>,
    previous_env_supplied: bool,
    keep: bool,
}
impl PasswordGuard {
    fn new(password: Option<String>) -> Self {
        // Value and provenance together: an empty or
        // different operation password must not erase the
        // environment mark of the password handed
        // back on drop.
        let (previous, previous_env_supplied) =
            crate::password_with_provenance();
        crate::set_password(password);
        // Scrub inherited credential variables so children
        // cannot inherit them and no fallback resurrects
        // them; the store is authoritative. RARINISWITCHES
        // stays: it is configuration an elevation relaunch
        // still captures, and child launches scrub it.
        let _lock = crate::env_lock();
        for key in crate::CREDENTIAL_ENV_VARS {
            if *key != "RARINISWITCHES" {
                std::env::remove_var(key);
            }
        }
        PasswordGuard {
            previous,
            previous_env_supplied,
            keep: false,
        }
    }
}
impl Drop for PasswordGuard {
    fn drop(&mut self) {
        if !self.keep {
            // Move (not clone) so no unwiped copy is left behind;
            // the restore wipes the replaced store value.
            crate::restore_password_with_provenance(
                self.previous.take(),
                self.previous_env_supplied,
            );
        } else if let Some(mut old) = self.previous.take() {
            crate::wipe_string(&mut old);
        }
    }
}

const DICTIONARY_LABELS: [&str; 21] = [
    "64 KB", "128 KB", "256 KB", "512 KB", "1 MB", "2 MB", "4 MB", "8 MB",
    "16 MB", "32 MB", "64 MB", "128 MB", "256 MB", "512 MB", "1 GB",
    "2 GB", "4 GB", "8 GB", "16 GB", "32 GB", "64 GB",
];
const DICTIONARY_BYTES: [u64; 21] = [
    64 << 10, 128 << 10, 256 << 10, 512 << 10, 1 << 20, 2 << 20, 4 << 20,
    8 << 20, 16 << 20, 32 << 20, 64 << 20, 128 << 20, 256 << 20, 512 << 20,
    1 << 30, 2 << 30, 4 << 30, 8 << 30, 16 << 30, 32 << 30, 64 << 30,
];
fn dictionary_level(index: usize) -> i64 {
    match index {
        0..=1 => 1,
        2..=3 => 2,
        4..=6 => 5,
        7..=9 => 7,
        _ => 9,
    }
}
fn dictionary_index() -> usize {
    extra_get("dictionary")
        .and_then(|v| v.parse().ok())
        .unwrap_or(9usize)
        .min(DICTIONARY_LABELS.len() - 1)
}
fn extra_flag(key: &str) -> bool {
    extra_get(key).as_deref() == Some("1")
}
/// Settings the original enables by default (shell integration,
/// cascaded menus, menu icons): on until explicitly turned off.
fn extra_flag_default_on(key: &str) -> bool {
    extra_get(key).as_deref() != Some("0")
}
/// Persisted Settings flag with its original default when the key
/// was never saved (wizard_settings::settings_default).
fn setting_flag(key: &str) -> bool {
    crate::wizard_settings::flag_or_default(extra_get(key).as_deref(), key)
}
/// Settings > Security "Wipe temporary files" (never / always /
/// encrypted only), with the legacy wipe_temp mirror as fallback.
fn wipe_temp_now(password_involved: bool) -> bool {
    match extra_get("wipe_mode") {
        Some(mode) => {
            crate::wizard_settings::wipe_applies(&mode, password_involved)
        }
        None => extra_flag("wipe_temp"),
    }
}
/// Apply the File list settings (grid lines, full row select,
/// checkboxes, single/double click, underline names) to the list.
/// Double-buffer and header drag-drop are always on and untouched
/// by the mask.
fn apply_list_style(list: HWND) {
    let underline: usize = extra_get("underline_names")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
        .min(2);
    let (mask, value) = crate::wizard_settings::list_style_bits(
        setting_flag("grid_lines"),
        setting_flag("full_row_select"),
        setting_flag("list_checkboxes"),
        setting_flag("single_click"),
        underline,
    );
    send(
        list,
        LVM_SETEXTENDEDLISTVIEWSTYLE,
        (mask | LVS_EX_DOUBLEBUFFER | LVS_EX_HEADERDRAGDROP) as usize,
        value | LVS_EX_DOUBLEBUFFER | LVS_EX_HEADERDRAGDROP,
    );
}
fn high_contrast() -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn SystemParametersInfoW(action: u32, param: u32, pv: *mut u8, winini: u32) -> i32;
    }
    // HIGHCONTRASTW { cbSize, dwFlags, lpszDefaultScheme }
    let mut hc = [0u8; 24];
    hc[0..4].copy_from_slice(&24u32.to_ne_bytes());
    let ok = unsafe { SystemParametersInfoW(0x0042, 24, hc.as_mut_ptr(), 0) };
    ok != 0 && u32::from_ne_bytes(hc[4..8].try_into().unwrap()) & 1 != 0 // HCF_HIGHCONTRASTON
}

/// Keys of the selected installed theme package, if any.
fn installed_theme() -> Option<std::collections::BTreeMap<String, String>> {
    let name = extra_get("theme_package").filter(|s| !s.trim().is_empty())?;
    crate::batch2::theme_load(&config_dir().join("themes"), &name).ok()
}
/// Accent COLORREF from the selected theme package, if it sets one.
/// Paint handlers ask per item/column, so the file read is cached
/// for a second; apply_theme_colors clears the cache on every
/// theme flip, so a change never paints with the stale accent.
/// High Contrast: system colors win, accent stays out entirely.
thread_local! {
    static ACCENT_CACHE: std::cell::RefCell<Option<(std::time::Instant, Option<u32>)>> =
        const { std::cell::RefCell::new(None) };
}
fn theme_accent() -> Option<u32> {
    if high_contrast() {
        return None;
    }
    ACCENT_CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if let Some((at, v)) = *c {
            if at.elapsed() < std::time::Duration::from_secs(1) {
                return v;
            }
        }
        let v = installed_theme()
            .and_then(|kv| kv.get("accent").cloned())
            .and_then(|v| crate::batch2::theme_color(&v));
        *c = Some((std::time::Instant::now(), v));
        v
    })
}
fn accent_cache_clear() {
    ACCENT_CACHE.with(|c| *c.borrow_mut() = None);
    SELECTION_CACHE.with(|c| *c.borrow_mut() = None);
}
thread_local! {
    static SELECTION_CACHE: std::cell::RefCell<
        Option<(std::time::Instant, Option<(crate::batch2::AccentPalette, u32)>)>,
    > = const { std::cell::RefCell::new(None) };
}
/// Palette + text color for list/tree selection, derived from the
/// same package background/foreground apply_theme_colors paints
/// the list with. Cached like theme_accent (per-row paint asks).
fn selection_palette() -> Option<(crate::batch2::AccentPalette, u32)> {
    if high_contrast() {
        return None;
    }
    SELECTION_CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if let Some((at, v)) = *c {
            if at.elapsed() < std::time::Duration::from_secs(1) {
                return v;
            }
        }
        let dark = dark_theme();
        let pkg = installed_theme();
        let pkg_color = |k: &str| {
            pkg.as_ref()
                .and_then(|kv| kv.get(k))
                .and_then(|v| crate::batch2::theme_color(v))
        };
        let bg = pkg_color("background")
            .unwrap_or(if dark { DARK_LIST } else { 0x00FF_FFFF });
        let fg = pkg_color("foreground")
            .unwrap_or(if dark { 0x00F0_F0F0 } else { 0x0000_0000 });
        let v = pkg_color("accent")
            .map(|a| (crate::batch2::accent_palette(a, bg, fg), fg));
        *c = Some((std::time::Instant::now(), v));
        v
    })
}
/// Accent palette for chrome painted on `surface` with `text`
/// foreground, or None when the theme sets no accent (callers
/// then keep their exact pre-accent colors).
fn accent_palette_for(surface: u32, text: u32) -> Option<crate::batch2::AccentPalette> {
    theme_accent().map(|a| crate::batch2::accent_palette(a, surface, text))
}
fn dark_theme() -> bool {
    // High Contrast: system colors must win; custom dark
    // palettes can make text invisible.
    if high_contrast() {
        return false;
    }
    if let Ok(v) = std::env::var("RUSTRAR_THEME") {
        if v == "dark" {
            return true;
        }
        if v == "light" {
            return false;
        }
    }
    // An installed theme package (Organize themes > Install)
    // carries its own light/dark base.
    if let Some(kv) = installed_theme() {
        match kv.get("theme").map(|s| s.as_str()) {
            Some("dark") => return true,
            Some("light") => return false,
            _ => {}
        }
    }
    match extra_get("theme").as_deref() {
        Some("dark") => true,
        Some("light") => false,
        // Default: follow Windows AppsUseLightTheme.
        _ => {
            #[link(name = "advapi32")]
            extern "system" {
                fn RegGetValueW(
                    key: isize,
                    subkey: *const u16,
                    value: *const u16,
                    flags: u32,
                    ty: *mut u32,
                    data: *mut u8,
                    len: *mut u32,
                ) -> i32;
            }
            let sub = wide("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
            let val = wide("AppsUseLightTheme");
            let mut data: u32 = 1;
            let mut len: u32 = 4;
            let rc = unsafe {
                RegGetValueW(
                    0x8000_0001u32 as i32 as isize, // HKEY_CURRENT_USER
                    sub.as_ptr(),
                    val.as_ptr(),
                    0x0000_0010, // RRF_RT_REG_DWORD
                    std::ptr::null_mut(),
                    &mut data as *mut u32 as *mut u8,
                    &mut len,
                )
            };
            rc == 0 && data == 0
        }
    }
}
/// Runtime theme flip: re-theme every descendant control.
/// Creation-time theming alone left buttons/combo/edit in the
/// old mode. Dark subclasses gate on
/// dark_theme() at paint time, so installing them once is
/// enough; light restores the default theme (NULL sub-app).
fn retheme_children(root: HWND) {
    #[link(name = "user32")]
    extern "system" {
        fn EnumChildWindows(
            parent: HWND,
            proc: unsafe extern "system" fn(HWND, LPARAM) -> i32,
            param: LPARAM,
        ) -> i32;
        fn GetClassNameW(hwnd: HWND, buf: *mut u16, max: i32) -> i32;
    }
    #[link(name = "uxtheme")]
    extern "system" {
        fn SetWindowTheme(hwnd: HWND, a: *const u16, b: *const u16) -> i32;
    }
    unsafe extern "system" fn visit(child: HWND, _param: LPARAM) -> i32 {
        let mut buf = [0u16; 64];
        let n = GetClassNameW(child, buf.as_mut_ptr(), 64);
        if n <= 0 {
            return 1;
        }
        let class = String::from_utf16_lossy(&buf[..n as usize]).to_uppercase();
        if dark_theme() {
            if class == "BUTTON" {
                let empty = wide("");
                let _ = SetWindowTheme(child, empty.as_ptr(), empty.as_ptr());
                let style = GetWindowLongPtrW(child, GWL_STYLE) as u32;
                let proc = if style & 0x000F <= 1 {
                    dark_button_proc as *const () as isize
                } else {
                    dark_check_proc as *const () as isize
                };
                let cur = GetWindowLongPtrW(child, GWLP_WNDPROC);
                if cur != proc {
                    let prev = SetWindowLongPtrW(child, GWLP_WNDPROC, proc);
                    if prev != 0 {
                        let store = if style & 0x000F <= 1 {
                            &ORIG_BUTTON_PROC
                        } else {
                            &ORIG_CHECK_PROC
                        };
                        if store.load(std::sync::atomic::Ordering::Relaxed) == 0 {
                            store.store(prev, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
            } else if class == "MSCTLS_UPDOWN32" {
                // DarkMode_CFD has no updown part; spin stayed light
                // square in dark Settings. Explorer sub-app does.
                let theme = wide("DarkMode_Explorer");
                let _ = SetWindowTheme(child, theme.as_ptr(), std::ptr::null());
            } else if matches!(class.as_str(), "EDIT" | "COMBOBOX" | "LISTBOX")
            {
                let theme = wide("DarkMode_CFD");
                let _ = SetWindowTheme(child, theme.as_ptr(), std::ptr::null());
            } else if class == "TOOLBARWINDOW32" {
                let empty = wide("");
                let _ = SetWindowTheme(child, empty.as_ptr(), empty.as_ptr());
            } else if class == "MSCTLS_PROGRESS32" {
                // Native progress, default theme; DarkMode_Explorer
                // makes the fill invisible.
                let _ = SetWindowTheme(child, std::ptr::null(), std::ptr::null());
            } else {
                let theme = wide("DarkMode_Explorer");
                let _ = SetWindowTheme(child, theme.as_ptr(), std::ptr::null());
            }
        } else {
            // Restore default v6 theme; ("","") would leave
            // classic beveled controls in light mode.
            let _ = SetWindowTheme(child, std::ptr::null(), std::ptr::null());
        }
        let _ = InvalidateRect(child, None, true);
        1
    }
    unsafe {
        let _ = EnumChildWindows(root, visit, LPARAM(0));
    }
}

/// Cached solid brush for a COLORREF (0x00BBGGRR).
fn solid_brush(color: u32) -> isize {
    thread_local! {
        static CACHE: std::cell::RefCell<Vec<(u32, isize)>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if let Some((_, b)) = c.iter().find(|(col, _)| *col == color) {
            return *b;
        }
        let b = unsafe { CreateSolidBrush(COLORREF(color)).0 as isize };
        c.push((color, b));
        b
    })
}
/// Dark: dialog #272727, list #202020, control face #333333.
/// Light: system COLOR_BTNFACE dialog, white list/edit.
const DARK_DLG: u32 = 0x0027_2727;
const DARK_LIST: u32 = 0x0020_2020;
const DARK_CTL: u32 = 0x0033_3333;
/// Uniform dialog face. Pixel-sampled dialogs1025: tab page paints
/// #F9F9F9, plain dialog COLOR_BTNFACE #F0F0F0, groupbox interior
/// themed white-ish, and transparent (NULL_BRUSH) labels/checks over
/// WS_CLIPCHILDREN showed stale white/grey bands. One face per dialog
/// kind, returned as a solid brush everywhere, kills every band.
fn dlg_face(tabbed: bool) -> u32 {
    if dark_theme() {
        DARK_DLG
    } else if tabbed {
        0x00F9_F9F9
    } else {
        0x00F0_F0F0
    }
}
/// Dark caption + menus: without these the title bar and menu popups
/// stay light while the client area is dark. DWM immersive dark mode
/// for the caption; uxtheme ordinals for menus/context menus/tooltips.
///
/// The full undocumented sequence matters, and it must run BEFORE
/// windows/menus are created or the popup menus keep the classic
/// light/no-shadow rendering:
///   104 RefreshImmersiveColorPolicyState
///   133 AllowDarkModeForWindow(hwnd, allow)
///   135 SetPreferredAppMode(mode)
///   136 FlushMenuThemes
/// PreferredAppMode: Default=0, AllowDark=1, ForceDark=2,
/// ForceLight=3. With no explicit in-app theme choice we use
/// AllowDark so Windows' own AppsUseLightTheme preference decides
/// (the old code forced ForceLight whenever Windows was light,
/// which then stuck even after the user flipped Windows to dark).
/// Explicit in-app dark/light still forces that mode.
fn apply_dark_chrome(hwnd: HWND) {
    let dark = dark_theme();
    let explicit = matches!(extra_get("theme").as_deref(), Some("dark") | Some("light"))
        || matches!(
            std::env::var("RUSTRAR_THEME").as_deref(),
            Ok("dark") | Ok("light")
        );
    let mode: i32 = if !explicit {
        1 // AllowDark: follow Windows preference
    } else if dark {
        2 // ForceDark
    } else {
        3 // ForceLight
    };
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: HWND,
            attr: u32,
            value: *const c_void,
            size: u32,
        ) -> i32;
    }
    let v: i32 = if dark { 1 } else { 0 };
    unsafe {
        if !hwnd.is_invalid() {
            // 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (19 on older Win10).
            if DwmSetWindowAttribute(hwnd, 20, &v as *const i32 as *const c_void, 4) != 0 {
                let _ = DwmSetWindowAttribute(hwnd, 19, &v as *const i32 as *const c_void, 4);
            }
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn LoadLibraryW(name: *const u16) -> isize;
            fn GetProcAddress(module: isize, name: usize) -> usize;
        }
        // LoadLibrary (not GetModuleHandle): uxtheme may not be
        // loaded yet when this runs before any window exists.
        let name = wide("uxtheme.dll");
        let module = LoadLibraryW(name.as_ptr());
        if module != 0 {
            let refresh = GetProcAddress(module, 104);
            if refresh != 0 {
                let f: unsafe extern "system" fn() = std::mem::transmute(refresh);
                f();
            }
            let set_mode = GetProcAddress(module, 135);
            if set_mode != 0 {
                let f: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(set_mode);
                let _ = f(mode);
            }
            if !hwnd.is_invalid() {
                let allow = GetProcAddress(module, 133);
                if allow != 0 {
                    let f: unsafe extern "system" fn(HWND, i32) -> i32 =
                        std::mem::transmute(allow);
                    // Allow unless the user explicitly forced light.
                    let _ = f(hwnd, if mode == 3 { 0 } else { 1 });
                }
            }
            let flush = GetProcAddress(module, 136);
            if flush != 0 {
                let f: unsafe extern "system" fn() = std::mem::transmute(flush);
                f();
            }
        }
        if !hwnd.is_invalid() {
            let _ = DrawMenuBar(hwnd);
        }
    }
}
/// Display-only encoding transcoding (stored names never change).
fn transcode_display(name: &str, encoding: &str) -> String {
    const PAIRS: &[(char, char)] = &[
        ('\u{201a}', '\u{067e}'), ('\u{201e}', '\u{201a}'),
        ('\u{2026}', '\u{0679}'), ('\u{2020}', '\u{201e}'),
        ('\u{2021}', '\u{2026}'), ('\u{02c6}', '\u{2020}'),
        ('\u{2030}', '\u{2021}'), ('\u{0160}', '\u{067e}'),
        ('\u{2039}', '\u{0686}'), ('\u{0152}', '\u{0698}'),
        ('\u{017d}', '\u{0688}'), ('\u{2018}', '\u{06af}'),
        ('\u{2019}', '\u{200c}'), ('\u{201c}', '\u{200d}'),
        ('\u{201d}', '\u{06ba}'), ('\u{2022}', '\u{00a0}'),
        ('\u{2013}', '\u{060c}'), ('\u{2014}', '\u{00a2}'),
        ('\u{02dc}', '\u{00a3}'), ('\u{2122}', '\u{00a4}'),
        ('\u{0161}', '\u{00a5}'), ('\u{203a}', '\u{00a6}'),
        ('\u{0153}', '\u{00a7}'), ('\u{017e}', '\u{00a8}'),
        ('\u{0178}', '\u{00a9}'),
    ];
    match encoding {
        "cp1252" => name
            .chars()
            .map(|c| {
                PAIRS
                    .iter()
                    .find(|(_, fa)| *fa == c)
                    .map(|(west, _)| *west)
                    .unwrap_or(c)
            })
            .collect(),
        "cp1256" => name
            .chars()
            .map(|c| {
                PAIRS
                    .iter()
                    .find(|(west, _)| *west == c)
                    .map(|(_, fa)| *fa)
                    .unwrap_or(c)
            })
            .collect(),
        _ => name.to_string(),
    }
}
fn unique_suffix() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{n}-{:x}", std::process::id(), nanos)
}
/// Temp-tree removal lives in the core, shared by both
/// front ends: bounded, link-safe, and a file still open in
/// a viewer is marked for deletion instead of surviving as
/// plaintext after this process exits.
fn remove_temp_tree(dir: &Path, wipe: bool) {
    crate::remove_temp_tree(dir, wipe);
}
/// Stream one entry by index to target via sibling temp + rename.
fn stream_entry_to(
    archive: &Path,
    index: usize,
    dest: &Path,
    target: &Path,
    keep_broken: bool,
) -> Result<(), String> {
    ensure_safe_parent(dest, target).map_err(|e| e.to_string())?;
    if let Ok(md) = std::fs::symlink_metadata(target) {
        if is_reparse_point(target) {
            return Err(format!(
                "refusing to write through link {}",
                target.display()
            ));
        }
        if md.is_dir() {
            return Err(format!("{} is a folder", target.display()));
        }
    }
    let tmp = unique_sibling_temp(target, "extract");
    let result = (|| -> Result<(), String> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        let mut out = std::io::BufWriter::new(file);
        match crate::copy_entry_by_index(archive, index, &mut out) {
            Ok(_) => {}
            Err(e) => {
                let _ = out.flush();
                drop(out);
                if keep_broken && !crate::cancel_requested() {
                    if is_reparse_point(target) {
                        let _ = std::fs::remove_file(&tmp);
                    } else {
                        let _ = std::fs::rename(&tmp, target);
                    }
                    return Err(format!("{e} (broken file kept)"));
                }
                let _ = std::fs::remove_file(&tmp);
                return Err(e.to_string());
            }
        }
        out.flush().map_err(|e| e.to_string())?;
        out.get_ref().sync_all().map_err(|e| e.to_string())?;
        drop(out);
        if is_reparse_point(target) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!(
                "refusing to write through link {}",
                target.display()
            ));
        }
        std::fs::rename(&tmp, target).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}
fn move_file(src: &Path, dst: &Path) -> Result<(), String> {
    if std::fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    let tmp = unique_sibling_temp(dst, "move");
    let result = (|| -> Result<(), String> {
        let mut input = std::fs::File::open(src).map_err(|e| e.to_string())?;
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        std::io::copy(&mut input, &mut out).map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
        out.sync_all().map_err(|e| e.to_string())?;
        drop(out);
        std::fs::rename(&tmp, dst).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return result;
    }
    std::fs::remove_file(src).map_err(|e| e.to_string())
}
fn volume_part_files(dir: &Path, file_name: &str) -> Vec<PathBuf> {
    // All volume namings (byte-split .NNN, native .partN.rar,
    // old .rNN, recovery .rev): matching only .NNN made RAR
    // volume creation report "no parts" and left the previous
    // set's parts stale when recreating smaller.
    crate::existing_volume_files(&dir.join(file_name))
}
/// Build in sibling temp (volumes: sibling temp dir), move into
/// place with rollback; cancel/failure preserves existing target
/// and old volumes. Target inside an input folder is moved aside
/// outside the input first; the build temp is excluded by core.
fn create_archive_preserving(
    out: &Path,
    inputs: &[String],
    input_files: &[PathBuf],
    volume: bool,
) -> Result<(), String> {
    let parent = out
        .parent()
        .map(|p| p.to_path_buf())
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."));
    std::fs::create_dir_all(&parent).map_err(|e| e.to_string())?;
    let file_name = out
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive.zip".to_string());
    if volume {
        let tmp_dir = parent.join(format!(".rustrar-vol-{}", unique_suffix()));
        std::fs::create_dir(&tmp_dir).map_err(|e| e.to_string())?;
        let build = tmp_dir.join(&file_name);
        let result = crate::create_archive(&build, inputs)
            .map_err(|e| e.to_string())
            .and_then(|()| {
                if crate::cancel_requested() {
                    return Err("Cancelled.".to_string());
                }
                let new_parts = volume_part_files(&tmp_dir, &file_name);
                if new_parts.is_empty() {
                    return Err("volume creation produced no parts".into());
                }
                let backup_dir =
                    parent.join(format!(".rustrar-backup-{}", unique_suffix()));
                std::fs::create_dir(&backup_dir).map_err(|e| e.to_string())?;
                let mut backed_up: Vec<(PathBuf, PathBuf)> = Vec::new();
                let mut old_files = volume_part_files(&parent, &file_name);
                if std::fs::symlink_metadata(out).is_ok() {
                    old_files.push(out.to_path_buf());
                }
                let mut move_result: Result<(), String> = Ok(());
                for old in &old_files {
                    let name = old.file_name().unwrap_or_default().to_os_string();
                    let dst = backup_dir.join(&name);
                    match move_file(old, &dst) {
                        Ok(()) => backed_up.push((dst, old.clone())),
                        Err(e) => {
                            move_result = Err(e);
                            break;
                        }
                    }
                }
                let mut placed: Vec<PathBuf> = Vec::new();
                if move_result.is_ok() {
                    for part in &new_parts {
                        if crate::cancel_requested() {
                            move_result = Err("Cancelled.".into());
                            break;
                        }
                        let name =
                            part.file_name().unwrap_or_default().to_os_string();
                        let dst = parent.join(&name);
                        match move_file(part, &dst) {
                            Ok(()) => placed.push(dst),
                            Err(e) => {
                                move_result = Err(e);
                                break;
                            }
                        }
                    }
                }
                if let Err(e) = move_result {
                    for p in &placed {
                        let _ = std::fs::remove_file(p);
                    }
                    for (src, dst) in &backed_up {
                        let _ = move_file(src, dst);
                    }
                    remove_temp_tree(&backup_dir, false);
                    return Err(e);
                }
                remove_temp_tree(&backup_dir, false);
                Ok(())
            });
        remove_temp_tree(&tmp_dir, false);
        return result;
    }
    let target_in_input = input_files
        .iter()
        .any(|input| input.is_dir() && path_is_within(out, input));
    let mut backup: Option<(PathBuf, PathBuf)> = None;
    if target_in_input && std::fs::symlink_metadata(out).is_ok() {
        let backup_dir = unique_temp_dir("target-backup").map_err(|e| e.to_string())?;
        let backup_file = backup_dir.join(&file_name);
        move_file(out, &backup_file)?;
        backup = Some((backup_dir, backup_file));
    }
    let build_target = unique_sibling_named(out, "create");
    let result = crate::create_archive(&build_target, inputs)
        .map_err(|e| e.to_string())
        .and_then(|()| {
            if crate::cancel_requested() {
                let _ = std::fs::remove_file(&build_target);
                let _ = std::fs::remove_file(build_target.with_extension("zip"));
                return Err("Cancelled.".to_string());
            }
            move_file(&build_target, out)
        });
    if result.is_err() {
        let _ = std::fs::remove_file(&build_target);
        let _ = std::fs::remove_file(build_target.with_extension("zip"));
        if let Some((backup_dir, backup_file)) = &backup {
            if std::fs::symlink_metadata(out).is_err() {
                let _ = move_file(backup_file, out);
            }
            remove_temp_tree(backup_dir, false);
        }
    } else if let Some((backup_dir, _)) = &backup {
        remove_temp_tree(backup_dir, false);
    }
    result
}
/// Write the shell-integration values the shell extension reads.
fn write_shell_registry_values() -> Result<(), String> {
    // Original defaults: cascaded menus and icons on, legacy off.
    let flag = |k: &str| {
        if crate::wizard_settings::flag_or_default(extra_get(k).as_deref(), k) {
            "1"
        } else {
            "0"
        }
    };
    let item_flag = |k: &str, default_on: bool| match extra_get(k).as_deref() {
        Some("0") => "0",
        Some(_) => "1",
        None => {
            if default_on {
                "1"
            } else {
                "0"
            }
        }
    };
    for (name, value) in [
        ("CascadedMenus", flag("cascaded_menus")),
        ("MenuIcons", flag("menu_icons")),
        ("LegacyContextMenus", flag("legacy_context_menus")),
        ("ShellIntegration", flag("shell_integration")),
        ("ItemExtractFiles", item_flag("ctx_extract_files", true)),
        ("ItemExtractHere", item_flag("ctx_extract_here", true)),
        ("ItemExtractTo", item_flag("ctx_extract_to", true)),
        ("ItemExtractEach", item_flag("ctx_extract_each", true)),
        ("ItemOpen", item_flag("ctx_open", true)),
        ("ItemAddDialog", item_flag("ctx_add", true)),
        ("ItemAddToRar", item_flag("ctx_add_rar", true)),
        ("ItemAddToZip", item_flag("ctx_add_zip", false)),
        ("ItemCompressRarEmail", item_flag("ctx_compress_rar_email", true)),
        ("ItemCompressEmail", item_flag("ctx_compress_email", true)),
        ("ItemTest", item_flag("ctx_test", false)),
        ("ItemConvert", item_flag("ctx_convert", false)),
        ("DragAdd", item_flag("ctx_drag_add", true)),
        ("DragExtract", item_flag("ctx_drag_extract", true)),
        ("SfxCheckLocal", item_flag("ctx_sfx_local", true)),
        ("SfxCheckNetwork", item_flag("ctx_sfx_network", true)),
        ("SfxCheckOther", item_flag("ctx_sfx_other", true)),
        ("SfxCheckCloud", item_flag("ctx_sfx_cloud", false)),
    ] {
        let status = reg_command()
            .args([
                "add",
                r"HKCU\Software\RustRAR\Shell",
                "/v",
                name,
                "/t",
                "REG_DWORD",
                "/d",
                value,
                "/f",
            ])
            .status()
            .map_err(|e| format!("reg.exe failed: {e}"))?;
        if !status.success() {
            return Err(format!("reg.exe failed writing {name}"));
        }
    }
    // "Always display archiving items for" masks (string value).
    let masks = extra_get("ctx_always_archiving").unwrap_or_else(|| "*.iso".into());
    let status = reg_command()
        .args([
            "add",
            r"HKCU\Software\RustRAR\Shell",
            "/v",
            "AlwaysArchivingFor",
            "/t",
            "REG_SZ",
            "/d",
            masks.trim(),
            "/f",
        ])
        .status()
        .map_err(|e| format!("reg.exe failed: {e}"))?;
    if !status.success() {
        return Err("reg.exe failed writing AlwaysArchivingFor".into());
    }
    // No registry shell verbs, like the original: the classic
    // menu is the COM ContextMenuHandler and CascadedMenus
    // only picks submenu vs flat items inside it. Delete any
    // flat-verb keys older builds wrote per-user so they
    // cannot duplicate the handler menu.
    const EXTS: [&str; 26] = ["zip","7z","rar","tar","tgz","gz","bz2","xz","zst",
        "iso","udf","cab","arj","lzh","lha","jar","zipx","z","uue","uu","lz","001","tbz2","tbz","txz","tzst"];
    let mut stale: Vec<String> = Vec::new();
    for ext in EXTS {
        for verb in ["RustRAR","RustRAR.Open","RustRAR.ExtractHere","RustRAR.ExtractTo",
                     "RustRAR.ExtractFiles","RustRAR.Test","RustRAR.Convert"] {
            stale.push(format!(r"HKCU\Software\Classes\SystemFileAssociations\.{ext}\shell\{verb}"));
        }
    }
    for base in ["*", "Directory"] {
        for verb in ["RustRAR", "RustRAR.AddToZip", "RustRAR.AddDialog"] {
            stale.push(format!(r"HKCU\Software\Classes\{base}\shell\{verb}"));
        }
    }
    for key in stale {
        let _ = reg_command()
            .args(["delete", &key, "/f"])
            .output();
    }
    Ok(())
}
fn apply_priority() -> Result<(), String> {
    let priority: usize = extra_get("priority")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
        .min(2);
    let class = match priority {
        0 => BELOW_NORMAL_PRIORITY_CLASS,
        2 => HIGH_PRIORITY_CLASS,
        _ => NORMAL_PRIORITY_CLASS,
    };
    unsafe { SetPriorityClass(GetCurrentProcess(), class) }
        .map_err(|e| format!("SetPriorityClass failed: {e}"))
}

/// Settings > Interface "Always on top".
fn apply_always_on_top(app: *mut App) {
    unsafe {
        if (*app).hwnd.is_invalid() {
            return;
        }
        // HWND_TOPMOST = -1, HWND_NOTOPMOST = -2;
        // SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE.
        let insert_after = if setting_flag("always_on_top") {
            HWND(-1isize as *mut c_void)
        } else {
            HWND(-2isize as *mut c_void)
        };
        let _ = SetWindowPos(
            (*app).hwnd,
            insert_after,
            0,
            0,
            0,
            0,
            SET_WINDOW_POS_FLAGS(0x0001 | 0x0002 | SWP_NOACTIVATE.0),
        );
    }
}

/// Path of the RustRAR shortcut for a known-folder dest type
/// ('D' Desktop, 'S' Start Menu, 'P' Programs), mirroring
/// create_sfx_shortcut's folder resolution.
fn shortcut_link_path(dest_type: char, dest_folder: &str) -> Option<PathBuf> {
    let guid: [u8; 16] = match dest_type {
        'D' => [
            0x3a, 0xcc, 0xbf, 0xb4, 0x2c, 0xdb, 0x4c, 0x42, 0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87,
            0xc6, 0x41,
        ],
        'P' => [
            0x77, 0x5d, 0x7f, 0xa7, 0x2b, 0x2e, 0xc3, 0x44, 0xa6, 0xa2, 0xab, 0xa6, 0x01, 0x05,
            0x4a, 0x51,
        ],
        _ => [
            0xc3, 0x53, 0x5b, 0x62, 0x48, 0xab, 0xc1, 0x4e, 0xba, 0x1f, 0xa1, 0xef, 0x41, 0x46,
            0xfc, 0x19,
        ],
    };
    let base = known_folder(guid)?;
    let folder = if dest_folder.is_empty() {
        base
    } else {
        base.join(dest_folder)
    };
    Some(folder.join("RustRAR.lnk"))
}

/// Settings > Integration shortcut checkboxes: create the .lnk
/// when checked, remove ours when unchecked. Failures are logged,
/// never fatal to saving settings.
fn apply_shortcut_settings() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    for (key, dest_type, dest_folder) in [
        ("desktop_shortcut", 'D', ""),
        ("start_menu_shortcut", 'S', ""),
        ("program_group", 'P', "RustRAR"),
    ] {
        if setting_flag(key) {
            let shortcut = crate::SfxShortcut {
                dest_type,
                src: String::new(),
                dest_folder: dest_folder.to_string(),
                description: "RustRAR archive manager".to_string(),
                name: "RustRAR".to_string(),
                icon: String::new(),
            };
            if let Err(e) = create_sfx_shortcut(&shortcut, &exe, None) {
                log_line(&format!("Shortcut {key} failed: {e}"));
            }
        } else if let Some(path) = shortcut_link_path(dest_type, dest_folder) {
            let _ = std::fs::remove_file(path);
        }
    }
}

// ---------------------------------------------------------------------------
// Original artwork (extracted PNG resources, kept as-is).
// Toolbar button ids:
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
const LOGO_PNG: &[u8] = include_bytes!("../assets/rustrar-logo.png");
/// Simplified flat rendering for tiny sizes (window/taskbar small
/// icon), matching the .ico 16/20/24 entries: the glossy logo
/// scaled to 16px turns to mush.
const LOGO_SMALL_PNG: &[u8] = include_bytes!("../assets/rustrar-logo-small.png");

/// Which artwork size set to use for a DPI. The 48x36 set is the
/// default at 96 dpi; larger sets take over as DPI grows, smaller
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
    png_to_hbitmap_mode(png, false)
}

/// Disabled toolbar artwork: grayscale faded toward the toolbar
/// background, so a disabled button shows a faded icon instead of
/// the solid grey rectangle the toolbar draws when it has no
/// disabled imagelist and grayscales an opaque bitmap.
fn png_to_hbitmap_disabled(png: &[u8]) -> Option<(HBITMAP, i32, i32)> {
    png_to_hbitmap_mode(png, true)
}

fn png_to_hbitmap_mode(png: &[u8], faded: bool) -> Option<(HBITMAP, i32, i32)> {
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
        let bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut bits, HANDLE::default(), 0);
        ReleaseDC(HWND::default(), dc);
        let bmp = bmp.ok()?;
        if bits.is_null() {
            let _ = DeleteObject(bmp);
            return None;
        }
        let dst = std::slice::from_raw_parts_mut(bits as *mut u8, (w * h * 4) as usize);
        // Composite over the toolbar background: transparent artwork
        // pixels carry black RGB and imagelist masking rendered them
        // as black squares. Opaque matching background fixes it.
        let (bg_r, bg_g, bg_b): (u32, u32, u32) = if dark_theme() {
            (0x27, 0x27, 0x27)
        } else {
            (0xF0, 0xF0, 0xF0)
        };
        for (i, px) in rgba.pixels().enumerate() {
            let a = px[3] as u32;
            let o = i * 4;
            let (mut r, mut g, mut b) = (px[0] as u32, px[1] as u32, px[2] as u32);
            if faded {
                // Desaturate, then fade 55% toward the background.
                let gray = (r * 30 + g * 59 + b * 11) / 100;
                r = (gray * 45 + bg_r * 55) / 100;
                g = (gray * 45 + bg_g * 55) / 100;
                b = (gray * 45 + bg_b * 55) / 100;
            }
            dst[o] = ((b * a + bg_b * (255 - a)) / 255) as u8;
            dst[o + 1] = ((g * a + bg_g * (255 - a)) / 255) as u8;
            dst[o + 2] = ((r * a + bg_r * (255 - a)) / 255) as u8;
            dst[o + 3] = 255;
        }
        Some((bmp, w, h))
    }
}

/// App icon from the logo PNG (CreateIconIndirect over the DIB + mask).
fn logo_icon(size: i32) -> HICON {
    let png = if size <= 24 { LOGO_SMALL_PNG } else { LOGO_PNG };
    let Some((bmp, w, h)) = png_to_hbitmap(png) else {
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
        if scaled.is_invalid() || mem_src.is_invalid() || mem_dst.is_invalid() {
            if !mem_src.is_invalid() {
                let _ = DeleteDC(mem_src);
            }
            if !mem_dst.is_invalid() {
                let _ = DeleteDC(mem_dst);
            }
            ReleaseDC(HWND::default(), dc);
            let _ = DeleteObject(bmp);
            if !scaled.is_invalid() {
                let _ = DeleteObject(scaled);
            }
            return HICON::default();
        }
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
        "*.zip;*.7z;*.rar;*.tar;*.gz;*.bz2;*.xz;*.zst;*.tgz;*.tbz2;*.tbz;*.txz;*.tzst;*.cab;*.arj;*.lzh;*.lha;*.lz;*.uue;*.uu;*.z;*.iso;*.img;*.udf;*.exe",
    ),
    ("All files", "*.*"),
];
const SAVE_ARCHIVE_FILTER: &[(&str, &str)] = &[
    ("RAR archive", "*.rar"),
    ("ZIP archive", "*.zip"),
    ("7z archive", "*.7z"),
    ("TAR archive", "*.tar"),
    ("TAR.GZ archive", "*.tar.gz"),
    ("TAR.BZ2 archive", "*.tar.bz2"),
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
    let dir_w = initial_dir.filter(|d| d.is_dir()).map(path_wide);
    let mut buf = vec![0u16; 65536];
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: valid_owner(owner),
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
    // Retry with a bigger buffer when the selection does not fit
    // (FNERR_BUFFERTOOSMALL) instead of silently returning nothing.
    let ok = loop {
        let ok = unsafe { GetOpenFileNameW(&mut ofn) };
        if ok.as_bool() {
            break true;
        }
        let err = unsafe { CommDlgExtendedError() };
        if err.0 == 0x3003 && buf.len() < 1_048_576 {
            buf = vec![0u16; buf.len() * 4];
            ofn.lpstrFile = PWSTR(buf.as_mut_ptr());
            ofn.nMaxFile = buf.len() as u32;
            continue;
        }
        break false;
    };
    if !ok {
        return Vec::new();
    }
    // Multi-select: "dir\0name1\0name2\0\0"; single: full path.
    // Lossless: names may contain unpaired surrogates.
    let mut parts: Vec<PathBuf> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < buf.len() {
        if buf[i] == 0 {
            if i == start {
                break;
            }
            parts.push(path_from_wide(&buf[start..i]));
            start = i + 1;
            if start < buf.len() && buf[start] == 0 {
                break;
            }
        }
        i += 1;
    }
    if parts.len() <= 1 {
        return parts;
    }
    let dir = parts[0].clone();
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
        hwndOwner: valid_owner(owner),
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
        Some(path_from_wide(&buf))
    } else {
        None
    }
}
fn browse_folder_dialog(owner: HWND, title: &str) -> Option<PathBuf> {
    // IFileOpenDialog with FOS_PICKFOLDERS: no 260-char MAX_PATH cap,
    // so folders with paths over 260 chars are returned in full.
    let title_w = wide(title);
    unsafe {
        let dialog: Result<IFileOpenDialog, _> =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER);
        if let Ok(dialog) = dialog {
            let options = dialog.GetOptions().unwrap_or_default();
            if dialog
                .SetOptions(
                    options
                        | FOS_PICKFOLDERS
                        | FOS_FORCEFILESYSTEM
                        | FOS_PATHMUSTEXIST
                        | FOS_NOCHANGEDIR,
                )
                .is_ok()
            {
                let _ = dialog.SetTitle(pcw(&title_w));
                match dialog.Show(valid_owner(owner)) {
                    Ok(()) => {
                        if let Ok(item) = dialog.GetResult() {
                            if let Ok(name) = item.GetDisplayName(SIGDN_FILESYSPATH) {
                                if !name.is_null() {
                                    let mut len = 0usize;
                                    while len < 32768 && *name.0.add(len) != 0 {
                                        len += 1;
                                    }
                                    let slice =
                                        std::slice::from_raw_parts(name.0, len);
                                    let path = path_from_wide(slice);
                                    CoTaskMemFree(Some(name.0 as *const c_void));
                                    if !path.as_os_str().is_empty() {
                                        return Some(path);
                                    }
                                }
                            }
                        }
                        return None;
                    }
                    Err(e) => {
                        // User cancelled: do not fall back.
                        if e.code().0 as u32 == 0x8007_04C7 {
                            return None;
                        }
                    }
                }
            }
        }
    }
    // Fallback: legacy browse with long (32768) buffers.
    let mut display = vec![0u16; 32768];
    let bi = BROWSEINFOW {
        hwndOwner: valid_owner(owner),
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
        let mut path = vec![0u16; 32768];
        // The typed binding only accepts [u16; 260]; the underlying
        // API writes a NUL-terminated path into the buffer given, so
        // hand it the long buffer through the same pointer.
        let ok = SHGetPathFromIDListW(
            pidl,
            &mut *(path.as_mut_ptr() as *mut [u16; 260]),
        );
        CoTaskMemFree(Some(pidl as *const c_void));
        if ok.as_bool() {
            Some(path_from_wide(&path))
        } else {
            None
        }
    }
}
/// Registry helper command with none of this program's
/// environment: a child process must never inherit a
/// password variable or an operation choice.
fn reg_command() -> std::process::Command {
    let mut cmd = std::process::Command::new("reg.exe");
    crate::scrub_external_env(&mut cmd);
    cmd
}
fn shell_open(owner: HWND, verb: &str, file: &Path) -> bool {
    let v = wide(verb);
    let f = path_wide(file);
    // ShellExecute inherits this process's environment, so
    // credential variables are removed for the launch.
    // While an operation worker holds the environment the
    // launch is refused rather than scrubbing under it.
    let r = crate::with_credential_env_scrubbed(|| unsafe {
        ShellExecuteW(
            valid_owner(owner),
            pcw(&v),
            pcw(&f),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    });
    r.is_some_and(|handle| (handle.0 as isize) > 32)
}
fn shell_open_url(owner: HWND, url: &str) -> bool {
    shell_open(owner, "open", Path::new(url))
}
fn shell_execute_params(owner: HWND, program: &str, params: &str) -> bool {
    let verb = wide("open");
    let file = wide(program);
    let params_w = wide(params);
    let r = crate::with_credential_env_scrubbed(|| unsafe {
        ShellExecuteW(
            valid_owner(owner),
            pcw(&verb),
            pcw(&file),
            pcw(&params_w),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    });
    r.is_some_and(|handle| (handle.0 as isize) > 32)
}

// ---------------------------------------------------------------------------
// Clipboard: CF_UNICODETEXT and CF_HDROP
// ---------------------------------------------------------------------------
fn clipboard_set_text(owner: HWND, text: &str) -> bool {
    unsafe {
        // Allocate and fill first: emptying the clipboard before the
        // allocation succeeds would destroy its previous contents on
        // failure, and a failed SetClipboardData must free the block
        // (on success the system owns it).
        let w = wide(text);
        let bytes = match w.len().checked_mul(2) {
            Some(b) if b <= 64 * 1024 * 1024 => b,
            _ => return false,
        };
        let h = match GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes) {
            Ok(h) => h,
            Err(_) => return false,
        };
        let p = GlobalLock(h);
        if p.is_null() {
            let _ = GlobalFree(h);
            return false;
        }
        std::ptr::copy_nonoverlapping(w.as_ptr(), p as *mut u16, w.len());
        let _ = GlobalUnlock(h);
        if OpenClipboard(valid_owner(owner)).is_err() {
            let _ = GlobalFree(h);
            return false;
        }
        let _ = EmptyClipboard();
        let ok = SetClipboardData(CF_UNICODETEXT, HANDLE(h.0)).is_ok();
        if !ok {
            let _ = GlobalFree(h);
        }
        let _ = CloseClipboard();
        ok
    }
}
fn clipboard_set_files(owner: HWND, files: &[PathBuf]) -> bool {
    unsafe {
        let mut payload: Vec<u16> = Vec::new();
        for f in files {
            // Lossless (no trailing NUL from path_wide; add our own).
            let w = path_wide(f);
            payload.extend_from_slice(&w[..w.len().saturating_sub(1)]);
            payload.push(0);
        }
        payload.push(0);
        let header = std::mem::size_of::<DROPFILES>();
        let total = match payload
            .len()
            .checked_mul(2)
            .and_then(|b| b.checked_add(header))
        {
            Some(t) if t <= 64 * 1024 * 1024 => t,
            _ => return false,
        };
        let h = match GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total) {
            Ok(h) => h,
            Err(_) => return false,
        };
        let p = GlobalLock(h) as *mut u8;
        if p.is_null() {
            let _ = GlobalFree(h);
            return false;
        }
        let df = DROPFILES {
            pFiles: header as u32,
            pt: POINT { x: 0, y: 0 },
            fNC: false.into(),
            fWide: true.into(),
        };
        std::ptr::copy_nonoverlapping(&df as *const DROPFILES as *const u8, p, header);
        std::ptr::copy_nonoverlapping(
            payload.as_ptr(),
            p.add(header) as *mut u16,
            payload.len(),
        );
        let _ = GlobalUnlock(h);
        if OpenClipboard(valid_owner(owner)).is_err() {
            let _ = GlobalFree(h);
            return false;
        }
        let _ = EmptyClipboard();
        let ok = SetClipboardData(CF_HDROP, HANDLE(h.0)).is_ok();
        if !ok {
            let _ = GlobalFree(h);
        }
        let _ = CloseClipboard();
        ok
    }
}

// Drag-out to Explorer: IDataObject serving CF_HDROP + IDropSource.
fn hdrop_global(files: &[PathBuf]) -> Option<HGLOBAL> {
    unsafe {
        let mut payload: Vec<u16> = Vec::new();
        for f in files {
            let w = path_wide(f);
            payload.extend_from_slice(&w[..w.len().saturating_sub(1)]);
            payload.push(0);
        }
        payload.push(0);
        let header = std::mem::size_of::<DROPFILES>();
        let total = payload.len().checked_mul(2)?.checked_add(header)?;
        if total > 64 * 1024 * 1024 { return None; }
        let h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total).ok()?;
        let p = GlobalLock(h) as *mut u8;
        if p.is_null() { let _ = GlobalFree(h); return None; }
        let df = DROPFILES { pFiles: header as u32, pt: POINT { x: 0, y: 0 }, fNC: false.into(), fWide: true.into() };
        std::ptr::copy_nonoverlapping(&df as *const DROPFILES as *const u8, p, header);
        std::ptr::copy_nonoverlapping(payload.as_ptr(), p.add(header) as *mut u16, payload.len());
        let _ = GlobalUnlock(h);
        Some(h)
    }
}

use windows::Win32::System::Com::IDataObject_Impl;
use windows::Win32::System::Ole::IDropSource_Impl;
#[windows::core::implement(windows::Win32::System::Com::IDataObject)]
struct DragData { files: Vec<PathBuf> }
impl IDataObject_Impl for DragData_Impl {
    fn GetData(&self, fmt: *const windows::Win32::System::Com::FORMATETC) -> windows::core::Result<windows::Win32::System::Com::STGMEDIUM> {
        unsafe {
            if fmt.is_null() || (*fmt).cfFormat != CF_HDROP as u16 {
                return Err(windows::core::Error::from_hresult(windows::core::HRESULT(0x80040064u32 as i32)));
            }
            let h = hdrop_global(&self.files).ok_or_else(|| windows::core::Error::from_hresult(windows::core::HRESULT(0x8007000Eu32 as i32)))?;
            Ok(windows::Win32::System::Com::STGMEDIUM {
                tymed: 1, // TYMED_HGLOBAL
                u: windows::Win32::System::Com::STGMEDIUM_0 { hGlobal: h },
                pUnkForRelease: std::mem::ManuallyDrop::new(None),
            })
        }
    }
    fn GetDataHere(&self, _f: *const windows::Win32::System::Com::FORMATETC, _m: *mut windows::Win32::System::Com::STGMEDIUM) -> windows::core::Result<()> {
        Err(windows::core::Error::from_hresult(windows::core::HRESULT(0x80040065u32 as i32)))
    }
    fn QueryGetData(&self, fmt: *const windows::Win32::System::Com::FORMATETC) -> windows::core::HRESULT {
        unsafe {
            if !fmt.is_null() && (*fmt).cfFormat == CF_HDROP as u16 && (*fmt).tymed & 1 != 0 {
                windows::core::HRESULT(0)
            } else { windows::core::HRESULT(0x80040064u32 as i32) }
        }
    }
    fn GetCanonicalFormatEtc(&self, _i: *const windows::Win32::System::Com::FORMATETC, _o: *mut windows::Win32::System::Com::FORMATETC) -> windows::core::HRESULT {
        windows::core::HRESULT(0x00040130) // DATA_S_SAMEFORMATETC
    }
    fn SetData(&self, _f: *const windows::Win32::System::Com::FORMATETC, _m: *const windows::Win32::System::Com::STGMEDIUM, _r: windows::Win32::Foundation::BOOL) -> windows::core::Result<()> {
        Err(windows::core::Error::from_hresult(windows::core::HRESULT(0x80040065u32 as i32)))
    }
    fn EnumFormatEtc(&self, _d: u32) -> windows::core::Result<windows::Win32::System::Com::IEnumFORMATETC> {
        Err(windows::core::Error::from_hresult(windows::core::HRESULT(0x80040065u32 as i32)))
    }
    fn DAdvise(&self, _f: *const windows::Win32::System::Com::FORMATETC, _a: u32, _s: Option<&windows::Win32::System::Com::IAdviseSink>) -> windows::core::Result<u32> {
        Err(windows::core::Error::from_hresult(windows::core::HRESULT(0x80040065u32 as i32)))
    }
    fn DUnadvise(&self, _c: u32) -> windows::core::Result<()> {
        Err(windows::core::Error::from_hresult(windows::core::HRESULT(0x80040065u32 as i32)))
    }
    fn EnumDAdvise(&self) -> windows::core::Result<windows::Win32::System::Com::IEnumSTATDATA> {
        Err(windows::core::Error::from_hresult(windows::core::HRESULT(0x80040065u32 as i32)))
    }
}

#[windows::core::implement(windows::Win32::System::Ole::IDropSource)]
struct DragSource;
impl IDropSource_Impl for DragSource_Impl {
    fn QueryContinueDrag(&self, escape: windows::Win32::Foundation::BOOL, keys: windows::Win32::System::SystemServices::MODIFIERKEYS_FLAGS) -> windows::core::HRESULT {
        if escape.as_bool() { return windows::core::HRESULT(0x00040101); } // DRAGDROP_S_CANCEL
        if keys.0 & 1 == 0 { return windows::core::HRESULT(0x00040100); } // MK_LBUTTON up: DRAGDROP_S_DROP
        windows::core::HRESULT(0)
    }
    fn GiveFeedback(&self, _e: windows::Win32::System::Ole::DROPEFFECT) -> windows::core::HRESULT {
        windows::core::HRESULT(0x00040102) // DRAGDROP_S_USEDEFAULTCURSORS
    }
}

/// Extract selection to temp and DoDragDrop CF_HDROP to Explorer.
fn drag_out(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let entries = (*app).selected_entries();
        if entries.is_empty() { return; }
        let Ok(dir) = unique_temp_dir("drag") else { return };
        let mut files = Vec::new();
        for e in &entries {
            let Some(mut target) = safe_target(&dir, &e.name, true) else { continue };
            if std::fs::symlink_metadata(&target).is_ok() { target = unique_target(&target); }
            if stream_entry_to(&archive, e.index, &dir, &target, false).is_ok() {
                files.push(target);
            }
        }
        if files.is_empty() { return; }
        let data: windows::Win32::System::Com::IDataObject = DragData { files }.into();
        let source: windows::Win32::System::Ole::IDropSource = DragSource.into();
        let mut effect = windows::Win32::System::Ole::DROPEFFECT(0);
        let _ = windows::Win32::System::Ole::DoDragDrop(
            &data, &source,
            windows::Win32::System::Ole::DROPEFFECT(1 | 2), // COPY|MOVE
            &mut effect,
        );
    }
}

/// Files from an HDROP, with count/length caps: the counts come from
/// another process and must not drive unbounded allocations.
fn drag_files(hdrop: HDROP) -> Vec<PathBuf> {
    unsafe {
        let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, None).min(4096);
        let mut out = Vec::new();
        for i in 0..count {
            let len = DragQueryFileW(hdrop, i, None);
            if len == 0 || len > 32768 {
                continue;
            }
            let mut buf = vec![0u16; len as usize + 1];
            let n = DragQueryFileW(hdrop, i, Some(&mut buf));
            if n > 0 {
                out.push(path_from_wide(&buf[..(n as usize).min(buf.len())]));
            }
        }
        out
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
        if OpenClipboard(valid_owner(owner)).is_err() {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Ok(handle) = GetClipboardData(CF_HDROP) {
            out = drag_files(HDROP(handle.0));
        }
        let _ = CloseClipboard();
        out
    }
}
fn clipboard_get_text(owner: HWND) -> Option<String> {
    unsafe {
        if OpenClipboard(valid_owner(owner)).is_err() {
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
    /// Synthesized folder row (distinct identity from any explicit
    /// directory entry with the same name).
    synthetic: bool,
    /// DOS attribute bits for disk rows (0 = unknown / archive row).
    dos_attrs: u32,
    /// Exact on-disk path for disk rows. `info.name` is a display
    /// string and lossy for names with unpaired surrogates, so
    /// anything that opens, deletes or archives the row must use
    /// this instead of rebuilding a path from `info.name`.
    /// Archive rows carry `None` (their identity is the entry).
    path: Option<PathBuf>,
}

impl Row {
    fn disk_path(&self) -> PathBuf {
        self.path
            .clone()
            .unwrap_or_else(|| PathBuf::from(&self.info.name))
    }
}

fn is_archive_path(p: &Path) -> bool {
    // Built-in archive types plus Settings > Compression "File
    // types to open as archives first".
    crate::wizard_settings::opens_as_archive(
        &p.to_string_lossy(),
        &extra_get("archive_first_types").unwrap_or_default(),
    )
}
fn disk_rows(dir: &Path, sort_col: usize, asc: bool) -> Vec<Row> {
    let mut rows = Vec::new();
    if let Some(parent) = dir.parent() {
        let mut info = crate::EntryInfo::basic(parent.to_string_lossy().into_owned(), 0, true);
        info.index = usize::MAX;
        rows.push(Row {
            info,
            display: "..".into(),
            synthetic: true,
            dos_attrs: 0x10,
            path: Some(parent.to_path_buf()),
        });
    }
    if let Ok(rd) = std::fs::read_dir(dir) {
        for (i, e) in rd.flatten().enumerate() {
            let Ok(md) = e.metadata() else { continue };
            let is_dir = md.is_dir();
            let mut info = crate::EntryInfo::basic(
                e.path().to_string_lossy().into_owned(),
                if is_dir { 0 } else { md.len() },
                is_dir,
            );
            info.index = i;
            let secs = |t: std::io::Result<std::time::SystemTime>| {
                t.ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0)
            };
            info.mtime = secs(md.modified());
            info.ctime = secs(md.created());
            info.atime = secs(md.accessed());
            info.modified = crate::fmt_unix_time(info.mtime.max(0) as u64);
            use std::os::windows::fs::MetadataExt;
            let dos_attrs = md.file_attributes();
            rows.push(Row {
                display: e.file_name().to_string_lossy().into_owned(),
                info,
                synthetic: false,
                dos_attrs,
                path: Some(e.path()),
            });
        }
    }
    // Settings > File list "Merge volumes contents": a volume
    // set shows as its first volume only.
    if setting_flag("merge_volumes") {
        rows.retain(|r| {
            r.info.is_dir
                || r.display == ".."
                || !crate::wizard_settings::is_nonfirst_volume(&r.display)
        });
    }
    let skip = if rows.first().map(|r| r.display.as_str()) == Some("..") { 1 } else { 0 };
    let (head, tail) = rows.split_at_mut(skip);
    let _ = head;
    let folders_first = setting_flag("folders_first");
    let archives_first = setting_flag("archives_first");
    let archive_types = extra_get("archive_first_types").unwrap_or_default();
    tail.sort_by(|a, b| {
        if sort_col == 0 && folders_first {
            let d = b.info.is_dir.cmp(&a.info.is_dir);
            if d != std::cmp::Ordering::Equal { return d; }
        }
        if sort_col == 0 && !a.info.is_dir && !b.info.is_dir {
            let ra = crate::wizard_settings::archive_first_rank(
                &a.display,
                archives_first,
                &archive_types,
            );
            let rb = crate::wizard_settings::archive_first_rank(
                &b.display,
                archives_first,
                &archive_types,
            );
            if ra != rb { return ra.cmp(&rb); }
        }
        let ord = match sort_col {
            1 => a.info.size.cmp(&b.info.size),
            3 => {
                let ea = a.display.rsplit('.').next().unwrap_or("").to_lowercase();
                let eb = b.display.rsplit('.').next().unwrap_or("").to_lowercase();
                ea.cmp(&eb)
            }
            4 => a.info.mtime.cmp(&b.info.mtime),
            5 => a.info.ctime.cmp(&b.info.ctime),
            6 => a.info.atime.cmp(&b.info.atime),
            7 => a.dos_attrs.cmp(&b.dos_attrs),
            9 => a.info.name.to_lowercase().cmp(&b.info.name.to_lowercase()),
            _ => a.display.to_lowercase().cmp(&b.display.to_lowercase()),
        };
        let ord = ord.then_with(|| {
            a.display.to_lowercase().cmp(&b.display.to_lowercase())
        });
        if asc { ord } else { ord.reverse() }
    });
    rows
}

struct App {
    hwnd: HWND,
    toolbar: HWND,
    address: HWND,
    up_btn: HWND,
    list: HWND,
    tree: HWND,
    status: HWND,
    status_text: String,
    orig_list_proc: isize,
    orig_status_proc: isize,
    orig_up_proc: isize,
    up_hot: bool,
    up_pressed: bool,
    font: HFONT,
    dpi: u32,
    archive: Option<PathBuf>,
    /// Identity of the archive version `entries` came from.
    archive_identity: Option<crate::ArchiveIdentity>,
    entries: Vec<crate::EntryInfo>,
    rows: Vec<Row>,
    current_dir: String, // "" or "a/b/" (forward slashes, trailing slash)
    flat: bool,
    details: bool,
    sort_col: usize,
    sort_asc: bool,
    /// [outside, inside] column sets (10 columns each).
    col_sets: [crate::mainui::ColumnSet; 2],
    /// Which set the list currently shows (archive.is_some()).
    col_inside: bool,
    tree_mode: i32, // 0 hidden, 1 disk folders, 2 archive folders
    tree_width: i32, // unscaled px, splitter-dragged, persisted
    splitter_drag: bool,
    address_icon: HWND,
    address_history: Vec<String>,
    /// Navigation history for Alt+Left/Right: (archive, dir) or
    /// (None, disk folder). nav_pos indexes the current entry.
    nav_history: Vec<(Option<PathBuf>, String)>,
    nav_pos: usize,
    nav_suppress: bool,
    /// Menu-hover hint; when set it replaces the totals in status.
    status_hint: Option<String>,
    favorites: Vec<String>,
    history: Vec<String>,
    drives: Vec<String>,
    fav_menu: HMENU,
    drive_menu: HMENU,
    recent_menu: HMENU,
    toolbar_bitmaps: Vec<HBITMAP>,
    toolbar_imagelist: HIMAGELIST,
    toolbar_disabled_imagelist: HIMAGELIST,
    list_imagelist: HIMAGELIST,
    icon_cache: HashMap<String, i32>,
    type_cache: HashMap<String, String>,
    last_dir: PathBuf,
    /// Raw values behind the tree listbox labels (labels alone do not
    /// round-trip: a folder named like the archive looked like root).
    tree_items: Vec<String>,
    /// Tree item handles parallel to tree_items (for select-sync).
    tree_handles: Vec<isize>,
    /// Disk-tree nodes whose subfolders were lazily populated.
    tree_populated: HashSet<usize>,
    /// Modal dialogs currently up; main window must not close under one.
    modal_depth: usize,
    /// Suppress LVN_ITEMCHANGED handling while we mutate the list
    /// ourselves: SendMessage re-enters the wndproc synchronously and
    /// would otherwise create a second &mut App aliasing the first.
    notify_suppress: usize,
    layout_depth: usize,
    closing: bool,
    view_temp_dirs: Vec<(PathBuf, Option<(u64, u64)>)>,
    last_view_file: Option<PathBuf>,
    password_bound: Option<PathBuf>,
    /// Tooltip control for the Up button (toolbar has its own).
    tooltip: HWND,
    /// Backing buffer for TTN_GETDISPINFOW lpszText; must outlive
    /// the tooltip display, so it lives on the App.
    tooltip_text: Vec<u16>,
    /// Location key of the last refresh_rows; selection/scroll are
    /// preserved only when refreshing the same location (sort, F5,
    /// post-operation), never carried into a different folder.
    last_refresh_key: String,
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
            status_text: String::new(),
            orig_list_proc: 0,
            orig_status_proc: 0,
            orig_up_proc: 0,
            up_hot: false,
            up_pressed: false,
            font: HFONT::default(),
            dpi: 96,
            archive: None,
            archive_identity: None,
            entries: Vec::new(),
            rows: Vec::new(),
            current_dir: String::new(),
            flat: extra_get("flat_view").as_deref() == Some("1"),
            details: extra_get("details_view").as_deref() != Some("0"),
            sort_col: extra_get("sort_col")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0)
                .min(9),
            sort_asc: extra_get("sort_asc").as_deref() != Some("0"),
            col_sets: {
                use crate::mainui::ColumnSet;
                let load = |suffix: &str| {
                    ColumnSet::parse(
                        extra_get(&format!("col_visible_{suffix}")).as_deref(),
                        extra_get(&format!("col_widths_{suffix}")).as_deref(),
                        extra_get(&format!("col_order_{suffix}")).as_deref(),
                    )
                };
                let mut outside = load("out");
                let mut inside = load("in");
                // Migrate the legacy single 6-column visibility.
                if extra_get("col_visible_out").is_none()
                    && extra_get("col_visible_in").is_none()
                {
                    if let Some(legacy) = extra_get("col_visible") {
                        outside = ColumnSet::from_legacy_visible(&legacy);
                        inside = outside.clone();
                    }
                }
                [outside, inside]
            },
            col_inside: false,
            tree_mode: extra_get("tree_mode")
                .and_then(|v| v.parse::<i32>().ok())
                .unwrap_or(0)
                .clamp(0, 2),
            tree_width: extra_get("tree_width")
                .and_then(|v| v.parse::<i32>().ok())
                .unwrap_or(220)
                .clamp(120, 600),
            splitter_drag: false,
            address_icon: HWND::default(),
            address_history: load_lines(&address_history_path()),
            nav_history: Vec::new(),
            nav_pos: 0,
            nav_suppress: false,
            status_hint: None,
            favorites: load_lines(&favorites_path()),
            history: load_lines(&history_path()),
            drives: Vec::new(),
            fav_menu: HMENU::default(),
            drive_menu: HMENU::default(),
            recent_menu: HMENU::default(),
            toolbar_bitmaps: Vec::new(),
            toolbar_imagelist: HIMAGELIST::default(),
            toolbar_disabled_imagelist: HIMAGELIST::default(),
            list_imagelist: HIMAGELIST::default(),
            icon_cache: HashMap::new(),
            type_cache: HashMap::new(),
            last_dir: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            tree_items: Vec::new(),
            tree_handles: Vec::new(),
            tree_populated: HashSet::new(),
            modal_depth: 0,
            notify_suppress: 0,
            layout_depth: 0,
            closing: false,
            view_temp_dirs: Vec::new(),
            last_view_file: None,
            password_bound: None,
            tooltip: HWND::default(),
            tooltip_text: Vec::new(),
            last_refresh_key: String::new(),
        }
    }
    fn has_archive(&self) -> bool {
        self.archive.is_some()
    }
    fn selected_indices(&self) -> Vec<usize> {
        let mut out = Vec::new();
        let mut i = send(self.list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED);
        // Bounded by the row count: a stale list handle must not loop.
        while i >= 0 && out.len() <= self.rows.len() {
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
        self.notify_suppress += 1;
        for i in 0..self.rows.len() {
            self.select_index(i, select, false);
        }
        self.notify_suppress -= 1;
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
    run_action(initial, "", Vec::new())
}

/// Explorer context-menu entry: open GUI then immediately show the
/// named dialog (extract/add/convert/test) seeded with `files`.
pub fn run_action(initial: Option<PathBuf>, action: &str, files: Vec<PathBuf>) -> io::Result<()> {
    // Common-Controls v6 / PerMonitorV2 / longPathAware /
    // supportedOS come from the embedded manifest (build.rs).
    // The old runtime activation-context hack (temp manifest file
    // + leaked cookie) is gone: it only themed controls on this
    // thread and left menus classic. Do not re-add it.
    // Set the preferred app mode BEFORE any window/menu exists;
    // menus created first keep classic light/no-shadow rendering.
    apply_dark_chrome(HWND::default());
    // Settings > Interface "Reuse window": a plain second launch
    // forwards its path to the existing main window (WM_COPYDATA)
    // and exits. Shell dialog actions always run their own
    // dialog and are never forwarded.
    if action.is_empty()
        && setting_flag("reuse_window")
        && std::env::var("RUSTAR_ELEVATED_RETRY").is_err()
    {
        #[link(name = "user32")]
        extern "system" {
            fn FindWindowW(class: *const u16, title: *const u16) -> HWND;
            fn SendMessageW(hwnd: HWND, msg: u32, w: usize, l: isize) -> isize;
            fn AllowSetForegroundWindow(pid: u32) -> i32;
        }
        #[repr(C)]
        struct CopyData {
            data: usize,
            bytes: u32,
            ptr: *const u16,
        }
        let class_w = wide(MAIN_CLASS);
        let existing = unsafe { FindWindowW(class_w.as_ptr(), std::ptr::null()) };
        if !existing.is_invalid() && unsafe { IsWindowVisible(existing) }.as_bool() {
            // Exact UTF-16 units (no terminator; the byte count
            // frames it): a lossy rendering would forward a
            // different path for names with unpaired surrogates.
            let path_w: Vec<u16> = initial
                .as_ref()
                .map(|p| {
                    use std::os::windows::ffi::OsStrExt;
                    p.as_os_str().encode_wide().collect()
                })
                .unwrap_or_default();
            let cds = CopyData {
                data: REUSE_WINDOW_MAGIC,
                bytes: (path_w.len() * 2) as u32,
                ptr: path_w.as_ptr(),
            };
            unsafe {
                let _ = AllowSetForegroundWindow(0xFFFF_FFFF); // ASFW_ANY
                let _ = SetForegroundWindow(existing);
                SendMessageW(
                    existing,
                    0x004A, // WM_COPYDATA
                    0,
                    &cds as *const CopyData as isize,
                );
            }
            return Ok(());
        }
    }
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = OleInitialize(None);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            // 0x0002 = ICC_TREEVIEW_CLASSES (folder tree).
            dwICC: ICC_LISTVIEW_CLASSES
                | ICC_TAB_CLASSES
                | ICC_BAR_CLASSES
                | ICC_STANDARD_CLASSES
                | ICC_UPDOWN_CLASS
                | windows::Win32::UI::Controls::INITCOMMONCONTROLSEX_ICC(0x0002),
        };
        let _ = InitCommonControlsEx(&icc);

        let main_icons = register_class(MAIN_CLASS, Some(main_wndproc));
        let dlg_icons = register_class(DLG_CLASS, Some(dlg_wndproc));

        let app = Box::new(App::new());
        let app_ptr = Box::into_raw(app);
        MAIN.with(|m| m.set(app_ptr));

        // Context-menu actions show only their dialog/progress:
        // the main window is never created visible for them
        // (it used to flash/open in Explorer's cwd, System32,
        // for "Add to archive...").
        let dialog_only = crate::gui_action_dialog_only(action);
        let class_w = wide(MAIN_CLASS);
        let title_w = wide("RustRAR");
        let hwnd = CreateWindowExW(
            // No WS_EX_WINDOWEDGE: raised classic frame edge.
            WS_EX_ACCEPTFILES,
            pcw(&class_w),
            pcw(&title_w),
            WS_OVERLAPPED
                | WS_SYSMENU
                | if dialog_only {
                    WINDOW_STYLE(0)
                } else {
                    WS_VISIBLE
                }
                | WS_CLIPCHILDREN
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
        );
        let hwnd = match hwnd {
            Ok(h) => h,
            Err(e) => {
                // Reclaim the App and clear the thread-local instead of
                // leaking both and leaving a stale MAIN pointer.
                MAIN.with(|m| m.set(std::ptr::null_mut()));
                let _ = Box::from_raw(app_ptr);
                return Err(io::Error::other(format!("CreateWindowExW failed: {e}")));
            }
        };

        (*app_ptr).hwnd = hwnd;
        DragAcceptFiles(hwnd, true);
        // Reuse-window forwarding must reach us even when the
        // second launch runs at a lower integrity level.
        #[link(name = "user32")]
        extern "system" {
            fn ChangeWindowMessageFilterEx(
                hwnd: HWND,
                msg: u32,
                action: u32,
                filter: *mut std::ffi::c_void,
            ) -> i32;
        }
        let _ = ChangeWindowMessageFilterEx(
            hwnd,
            0x004A, // WM_COPYDATA
            1,      // MSGFLT_ALLOW
            std::ptr::null_mut(),
        );
        apply_settings_env(&crate::load_settings());
        if let Err(e) = apply_priority() {
            log_line(&e);
        }
        (*app_ptr).apply_theme_colors();
        apply_always_on_top(app_ptr);
        // Settings > Paths start-up folder / restore last working
        // folder, when nothing was launched explicitly.
        if initial.is_none() && action.is_empty() {
            let startup = extra_get("startup_folder").unwrap_or_default();
            let last = extra_get("last_folder").unwrap_or_default();
            if let Some(dir) = crate::wizard_settings::startup_choice(
                &startup,
                setting_flag("restore_last_folder"),
                &last,
            ) {
                // The persisted last folder uses the lossless
                // storage form; a user-typed startup folder is a
                // plain path.
                let dir = if startup.trim().is_empty() {
                    path_from_storage(dir)
                } else {
                    PathBuf::from(dir)
                };
                if dir.is_dir() {
                    (*app_ptr).last_dir = dir;
                }
            }
            (*app_ptr).refresh_rows();
        }
        let had_initial = initial.is_some();
        // Only archive actions seed an archive to open; add
        // actions carry input files and must never open the
        // first selected .exe/.msi as an archive.
        if let Some(path) = initial {
            if path.is_dir() {
                // Launched with a folder: browse it.
                (*app_ptr).last_dir = path;
                (*app_ptr).refresh_rows();
            } else {
                open_archive(app_ptr, path);
            }
        }
        if action == "add" {
            if let Some(parent) = files.first().and_then(|f| f.parent()) {
                if !parent.as_os_str().is_empty() {
                    (*app_ptr).last_dir = parent.to_path_buf();
                }
            }
        }
        let _ = ShowWindow(hwnd, if dialog_only { SW_HIDE } else { SW_SHOWNORMAL });
        let _ = UpdateWindow(hwnd);
        set_focus((*app_ptr).list);
        // Settings > Interface "Activate Wizard on start".
        if action.is_empty() && !had_initial && setting_flag("wizard_on_start") {
            wizard_dialog(app_ptr);
        }
        match action {
            // Dialog-only shell actions: after the dialog the
            // process exits instead of leaving the main GUI.
            // A failed archive open already showed its error;
            // do not stack a second "no archive" dialog.
            "extract" => {
                if (*app_ptr).archive.is_some() {
                    extract_dialog(app_ptr);
                }
                let _ = DestroyWindow(hwnd);
            }
            "add" => {
                add_dialog(app_ptr, files);
                let _ = DestroyWindow(hwnd);
            }
            "convert" => {
                // Every selected archive gets its own
                // dialog; a failed open leaves the previous
                // archive in place, so only convert when
                // the opened archive is the selected one.
                for f in &files {
                    open_archive(app_ptr, f.clone());
                    if (*app_ptr).archive.as_ref() == Some(f) {
                        convert_dialog(app_ptr);
                    }
                }
                let _ = DestroyWindow(hwnd);
            }
            "test" => {
                if (*app_ptr).archive.is_some() {
                    do_test(app_ptr);
                }
                let _ = DestroyWindow(hwnd);
            }
            // Shell Extract Here / to folder / each: progress dialog
            // immediately, never silent detached CLI extraction.
            "extract-here" | "extract-to" | "extract-each" => {
                for f in &files {
                    let dest = if action == "extract-here" {
                        f.parent().map(|d| d.to_path_buf()).unwrap_or_default()
                    } else {
                        let stem = crate::shell_stem(f);
                        f.parent()
                            .map(|d| d.join(&stem))
                            .unwrap_or_else(|| PathBuf::from(&stem))
                    };
                    let name = f
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let path = f.clone();
                    let total = std::fs::metadata(f).map(|m| m.len()).unwrap_or(0);
                    let outcome = run_worker(
                        HWND::default(),
                        &format!("Extracting {name}"),
                        move |_cancel| {
                            let _guard = EnvGuard::new();
                            crate::progress_begin(total, "Extracting");
                            crate::extract_user(&path, dest, true)
                                .map(|_| String::new())
                                .map_err(|e| e.to_string())
                        },
                    );
                    if let Some(Err(e)) = outcome {
                        err_box(HWND::default(), &e);
                    }
                }
                let _ = DestroyWindow(hwnd);
            }
            // Original Add to name.rar/zip + Compress and email:
            // progress dialog only, no main window, no dialog.
            "add-to-rar" | "add-to-zip" | "compress-email" | "compress-rar-email" => {
                if let Some(first) = files.first() {
                    let ext = if action.contains("rar") { "rar" } else { "zip" };
                    let stem = if first.is_dir() {
                        first
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned()
                    } else {
                        crate::shell_stem(first)
                    };
                    let parent = first.parent().map(|d| d.to_path_buf()).unwrap_or_default();
                    let out = crate::unique_out(parent.join(format!("{stem}.{ext}")));
                    let inputs: Vec<String> =
                        files.iter().map(|f| f.display().to_string()).collect();
                    let email = action.contains("email");
                    let title = format!(
                        "Creating archive {}",
                        out.file_name().unwrap_or_default().to_string_lossy()
                    );
                    let outcome = run_worker(HWND::default(), &title, move |_cancel| {
                        let _guard = EnvGuard::new();
                        crate::progress_begin(0, "Creating");
                        let r = if ext == "rar" {
                            crate::create_archive(&out, &inputs)
                        } else {
                            crate::create_zip(&out, &inputs)
                        };
                        r.and_then(|_| {
                            if email {
                                crate::send_archive_email(&out, "")
                            } else {
                                Ok(())
                            }
                        })
                        .map(|_| String::new())
                        .map_err(|e| e.to_string())
                    });
                    if let Some(Err(e)) = outcome {
                        err_box(HWND::default(), &e);
                    }
                }
                let _ = DestroyWindow(hwnd);
            }
            _ => {}
        }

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
        MAIN.with(|m| m.set(std::ptr::null_mut()));
        let _ = Box::from_raw(app_ptr);
        for name in [MAIN_CLASS, DLG_CLASS] {
            let name_w = wide(name);
            let _ = UnregisterClassW(pcw(&name_w), hinst());
        }
        for icon in main_icons.into_iter().chain(dlg_icons) {
            if !icon.is_invalid() {
                let _ = DestroyIcon(icon);
            }
        }
        CoUninitialize();
        Ok(())
    }
}

fn register_class(
    name: &str,
    proc: Option<unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT>,
) -> [HICON; 2] {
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
        if RegisterClassExW(&wc) == 0 {
            // Already registered (or failed): icons are ours to free.
            if !icon.is_invalid() {
                let _ = DestroyIcon(icon);
            }
            if !icon_sm.is_invalid() {
                let _ = DestroyIcon(icon_sm);
            }
            return [HICON::default(), HICON::default()];
        }
        [icon, icon_sm]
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
        if !hwnd.is_invalid() && dark_theme() {
            // Dark only. In light, forcing the "Explorer" sub-app on
            // every class broke classes with no Explorer parts
            // (progress, tab, toolbar, status): they fell back to
            // classic beveled painting. Default v6 theme is correct
            // in light; list/header set Explorer in style_header.
            #[link(name = "uxtheme")]
            extern "system" {
                fn SetWindowTheme(
                    hwnd: HWND,
                    sub_app: *const u16,
                    sub_id: *const u16,
                ) -> i32;
            }
            let theme = wide("DarkMode_Explorer");
            let _ = SetWindowTheme(hwnd, theme.as_ptr(), std::ptr::null());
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
    let hwnd = create_child(parent, pcw(&class_w), text, style, ex_style, id, font);
    if !hwnd.is_invalid() && dark_theme() {
        #[link(name = "uxtheme")]
        extern "system" {
            fn SetWindowTheme(hwnd: HWND, a: *const u16, b: *const u16) -> i32;
        }
        if class == "BUTTON" {
            // Themed buttons ignore WM_CTLCOLORBTN: white faces,
            // dark check/radio text on dark. Unthemed, the parent
            // color handler paints face + light text.
            let empty = wide("");
            unsafe {
                let _ = SetWindowTheme(hwnd, empty.as_ptr(), empty.as_ptr());
            }
            // Push/default buttons get the dark overpaint subclass
            // (check/radio/group keep classic + ctlcolor text).
            if style & 0x000F <= 1 {
                unsafe {
                    let prev = SetWindowLongPtrW(
                        hwnd,
                        GWLP_WNDPROC,
                        dark_button_proc as *const () as isize,
                    );
                    if prev != 0 {
                        ORIG_BUTTON_PROC
                            .store(prev, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            } else {
                unsafe {
                    let prev = SetWindowLongPtrW(
                        hwnd,
                        GWLP_WNDPROC,
                        dark_check_proc as *const () as isize,
                    );
                    if prev != 0 {
                        ORIG_CHECK_PROC
                            .store(prev, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        } else if class == "msctls_updown32" {
            // DarkMode_CFD has no updown part (light square spin);
            // the Explorer sub-app themes it dark.
            let theme = wide("DarkMode_Explorer");
            unsafe {
                let _ = SetWindowTheme(hwnd, theme.as_ptr(), std::ptr::null());
            }
        } else if matches!(class, "EDIT" | "COMBOBOX" | "LISTBOX") {
            // DarkMode_Explorer leaves combo/edit faces white; the
            // common-file-dialog sub-app has dark faces for these.
            let theme = wide("DarkMode_CFD");
            unsafe {
                let _ = SetWindowTheme(hwnd, theme.as_ptr(), std::ptr::null());
            }
        }
    }
    hwnd
}

// ---------------------------------------------------------------------------
// Menu bar: File / Commands / Tools / Favorites / Options / Help with
// RustRAR captions and accelerator text.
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
                    if AppendMenuW(
                        menu,
                        MF_STRING | MF_POPUP,
                        submenu.0 as usize,
                        pcw(&c),
                    )
                    .is_err()
                    {
                        let _ = DestroyMenu(submenu);
                    }
                }
            }
        }
        menu
    }
}
fn build_main_menu(app: &mut App) -> HMENU {
    use cmd::*;
    use MenuItem::{Item, Sep, Sub};
    // Mnemonics exactly as the original MAIN_MENU resource
    // (original layout); invented items keep a free letter.
    let file = vec![
        Item(OPEN, "&Open archive\tCtrl+O"),
        Item(SAVE_COPY, "Sa&ve archive copy as..."),
        Item(CLOSE, "C&lose archive\tCtrl+W"),
        Sep,
        Sub("Change &drive\tCtrl+D", vec![Item(CHANGE_DRIVE, "Change drive...")]),
        Sub("&Recent archives", vec![Item(RECENT_BASE, "")]),
        Item(SET_PASSWORD, "Set default &password\tCtrl+P"),
        Sep,
        Item(COPY_FILES, "&Copy files to clipboard\tCtrl+C"),
        Item(PASTE_FILES, "Pas&te files from clipboard\tCtrl+V"),
        Item(COPY_NAMES, "Copy full &names to clipboard"),
        Sep,
        Item(SELECT_ALL, "Select &all\tCtrl+A"),
        Item(SELECT_GROUP, "&Select group\tNumpad +"),
        Item(DESELECT_GROUP, "&Deselect group\tNumpad -"),
        Item(INVERT_SELECTION, "&Invert selection\tNumpad *"),
        Sep,
        Item(EXIT, "E&xit"),
    ];
    let commands = vec![
        Item(ADD, "&Add files to archive\tAlt+A"),
        Item(EXTRACT_TO, "&Extract to a specified folder\tAlt+E"),
        Item(TEST, "&Test archived files\tAlt+T"),
        Sep,
        Item(VIEW, "&View file\tAlt+V"),
        Item(DELETE, "&Delete files\tDel"),
        Item(RENAME, "Re&name file\tF2"),
        Item(PRINT, "Pr&int file\tCtrl+I"),
        Sep,
        Item(EXTRACT_HERE, "Extract &without confirmation\tAlt+W"),
        Item(COMMENT, "Add archive co&mment\tAlt+M"),
        Item(PROTECT, "&Protect archive from damage\tAlt+P"),
        Item(LOCK, "&Lock archive\tAlt+L"),
    ];
    let tools = vec![
        Item(WIZARD, "Wi&zard"),
        Sep,
        Item(SCAN, "&Scan archive for viruses\tAlt+D"),
        Item(CONVERT, "&Convert archives\tAlt+Q"),
        Item(REPAIR, "&Repair archive\tAlt+R"),
        Item(SFX, "Convert archive to SF&X\tAlt+X"),
        Sep,
        Item(FIND, "&Find files\tF3"),
        Item(INFO, "Show &information\tAlt+I"),
        Item(REPORT, "&Generate report\tAlt+G"),
        Item(BENCHMARK, "&Benchmark\tAlt+B"),
        Sep,
        Item(PROFILES, "P&rofiles..."),
        Sep,
        Item(REQUEST_ADMIN, "Request &administrative access"),
    ];
    let favorites = vec![
        Item(FAV_ADD, "&Add to favorites...\tCtrl+F"),
        Item(FAV_ORGANIZE, "&Organize favorites..."),
    ];
    let options = vec![
        Item(SETTINGS, "&Settings...\tCtrl+S"),
        Item(PASSWORDS, "Password &manager..."),
        Sub(
            "&Import and export",
            vec![
                Item(IMPORT_SETTINGS, "&Import settings from file"),
                Item(EXPORT_SETTINGS, "&Export settings to file"),
                Sep,
                Item(CREATE_INI, "&Create RustRAR.ini file"),
            ],
        ),
        Item(CLEAR_HISTORY, "Clear &history..."),
        Sep,
        Sub(
            "&File list",
            vec![
                Item(FLAT_VIEW, "&Flat folders view\tCtrl+H"),
                Sep,
                Item(LIST_VIEW, "List vie&w"),
                Item(DETAILS_VIEW, "Detai&ls"),
                Sep,
                Item(COLUMNS, "&Columns..."),
            ],
        ),
        Sub(
            "Folder t&ree",
            vec![
                Item(TREE_DISK, "Show &disk folders\tCtrl+T"),
                Item(TREE_ARCHIVE, "Show &archive folders\tCtrl+T"),
            ],
        ),
        Sub(
            "&Themes",
            vec![
                Item(THEMES_ORGANIZE, "&Organize themes..."),
                Item(THEMES_MORE, "&Get more themes..."),
                Sep,
                Item(THEME_DEFAULT, "&Default theme"),
                Item(THEME_DARK, "Dar&k theme"),
            ],
        ),
        Sub(
            "Name &encoding\tCtrl+E",
            vec![
                Item(ENCODING_AUTO, "&Autodetect"),
                Item(ENCODING_UTF8, "&UTF-8"),
                Item(ENCODING_CP1252, "Windows-&1252"),
                Item(ENCODING_CP1256, "Windows-1&256"),
            ],
        ),
        Sep,
        Item(VIEW_LOG, "View &log...\tCtrl+L"),
        Item(CLEAR_LOG, "&Clear log"),
    ];
    let help = vec![
        Item(HELP_TOPICS, "&Help topics"),
        Sep,
        Item(HOME_PAGE, "&RustRAR home page"),
        Sep,
        Item(ABOUT, "&About RustRAR..."),
    ];
    unsafe {
        let bar = CreateMenu().unwrap_or_default();
        // Mnemonics exactly as original menu resource.
        for (caption, items) in [
            ("&File", file),
            ("&Commands", commands),
            ("Tool&s", tools),
            ("Fav&orites", favorites),
            ("Optio&ns", options),
            ("&Help", help),
        ] {
            let sub = build_menu(&items);
            let c = wide(caption);
            if AppendMenuW(bar, MF_STRING | MF_POPUP, sub.0 as usize, pcw(&c)).is_err() {
                let _ = DestroyMenu(sub);
            }
        }
        if dark_theme() {
            // Menu bar has no dark theme (white strip, black text).
            // Dark background brush for the bar + owner-drawn top
            // items with light text.
            #[link(name = "user32")]
            extern "system" {
                fn SetMenuInfo(menu: HMENU, info: *const MenuInfo) -> i32;
                fn SetMenuItemInfoW(
                    menu: HMENU,
                    item: u32,
                    by_position: i32,
                    info: *const MenuItemInfoW,
                ) -> i32;
            }
            let info = MenuInfo {
                cb_size: std::mem::size_of::<MenuInfo>() as u32,
                f_mask: 0x0000_0002, // MIM_BACKGROUND
                dw_style: 0,
                cy_max: 0,
                hbr_back: solid_brush(DARK_DLG),
                dw_context_help_id: 0,
                dw_menu_data: 0,
            };
            let _ = SetMenuInfo(bar, &info);
            for pos in 0..6u32 {
                let item = MenuItemInfoW {
                    cb_size: std::mem::size_of::<MenuItemInfoW>() as u32,
                    f_mask: 0x0000_0100 | 0x0000_0020, // MIIM_FTYPE|MIIM_DATA
                    f_type: 0x0000_0100,               // MFT_OWNERDRAW
                    f_state: 0,
                    w_id: 0,
                    h_sub_menu: HMENU::default(),
                    hbmp_checked: 0,
                    hbmp_unchecked: 0,
                    dw_item_data: pos as usize,
                    dw_type_data: std::ptr::null_mut(),
                    cch: 0,
                    hbmp_item: 0,
                };
                let _ = SetMenuItemInfoW(bar, pos, 1, &item);
            }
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
        let c = wide("&Add to favorites...\tCtrl+F");
        let _ = AppendMenuW(app.fav_menu, MF_STRING, cmd::FAV_ADD as usize, pcw(&c));
        let c = wide("&Organize favorites...");
        let _ = AppendMenuW(app.fav_menu, MF_STRING, cmd::FAV_ORGANIZE as usize, pcw(&c));
        if !app.favorites.is_empty() {
            let _ = AppendMenuW(app.fav_menu, MF_SEPARATOR, 0, PCWSTR::null());
            // Cap at the id range size (100) so ids cannot collide
            // with the drive/recent ranges.
            for (i, fav) in app.favorites.clone().iter().take(100).enumerate() {
                // Escape &: menu captions parse mnemonics, paths don't.
                let c = wide(&path_from_storage(fav).display().to_string().replace('&', "&&"));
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
            let c = wide(&path_from_storage(h).display().to_string().replace('&', "&&"));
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
    (113, cmd::REPAIR, "Repair"),
];

impl App {
    fn build_toolbar(&mut self) {
        // Settings > Interface "Lock toolbars": locked removes
        // CCS_ADJUSTABLE (customize dialog) and TBSTYLE_ALTDRAG
        // (Alt+drag button rearrange); unlocked restores both.
        // build_toolbar runs at startup and after Settings.
        if !self.toolbar.is_invalid() {
            let (mask, value) = crate::wizard_settings::toolbar_lock_bits(
                setting_flag("lock_toolbars"),
            );
            unsafe {
                let style = GetWindowLongPtrW(self.toolbar, GWL_STYLE) as u32;
                SetWindowLongPtrW(
                    self.toolbar,
                    GWL_STYLE,
                    ((style & !mask) | value) as isize,
                );
            }
        }
        // Drop previous artwork.
        for bmp in self.toolbar_bitmaps.drain(..) {
            unsafe {
                let _ = DeleteObject(bmp);
            }
        }
        let old_imagelist = self.toolbar_imagelist;
        let old_disabled = self.toolbar_disabled_imagelist;
        self.toolbar_imagelist = HIMAGELIST::default();
        self.toolbar_disabled_imagelist = HIMAGELIST::default();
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
            let dil = ImageList_Create(iw, ih, ILC_COLOR32 | ILC_MASK, 8, 0);
            self.toolbar_imagelist = il;
            self.toolbar_disabled_imagelist = dil;
            for (png_id, _, _) in TOOLBAR_BUTTONS {
                for (list, faded) in [(il, false), (dil, true)] {
                    let bmp = if faded {
                        png_to_hbitmap_disabled(toolbar_png(*png_id, size_set))
                    } else {
                        png_to_hbitmap(toolbar_png(*png_id, size_set))
                    };
                    match bmp {
                        Some((bmp, _, _)) => {
                            let _ = ImageList_Add(list, bmp, HBITMAP::default());
                            self.toolbar_bitmaps.push(bmp);
                        }
                        None => {
                            // Pad with a blank so later button image
                            // indices do not shift onto wrong artwork.
                            let blank = windows::Win32::Graphics::Gdi::CreateBitmap(
                                iw, ih, 1, 32, None,
                            );
                            if !blank.is_invalid() {
                                let _ = ImageList_Add(list, blank, HBITMAP::default());
                                self.toolbar_bitmaps.push(blank);
                            }
                        }
                    }
                }
            }
            send(self.toolbar, TB_BUTTONSTRUCTSIZE, std::mem::size_of::<TBBUTTON>(), 0);
            send(self.toolbar, TB_SETIMAGELIST, 0, il.0 as isize);
            // Faded disabled artwork: without this the toolbar
            // grayscales the opaque bitmap into a solid grey box.
            send(self.toolbar, TB_SETDISABLEDIMAGELIST, 0, dil.0 as isize);
            // Destroy old imagelists only after the toolbar no
            // longer references them.
            if !old_imagelist.is_invalid() && old_imagelist != il {
                let _ = ImageList_Destroy(old_imagelist);
            }
            if !old_disabled.is_invalid() && old_disabled != dil {
                let _ = ImageList_Destroy(old_disabled);
            }
            // Button: icon plus label underneath (no TBSTYLE_LIST).
            let bw = iw + scale(16, self.dpi);
            // +8 over the label strip: dark-mode label redraw fills
            // the bottom 24px and must not reach the icon.
            let bh = ih + scale(36, self.dpi);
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
                    if *id == cmd::REPAIR {
                        // Gap before Repair.
                        buttons.push(TBBUTTON {
                            iBitmap: 24,
                            idCommand: 0,
                            fsState: 0,
                            fsStyle: 0x01, // BTNS_SEP
                            bReserved: [0; 6],
                            dwData: 0,
                            iString: 0,
                        });
                    }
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
            // Tooltip window: stock light tooltip on dark UI otherwise.
            let tip = HWND(send(self.toolbar, WM_USER + 35, 0, 0) as *mut c_void); // TB_GETTOOLTIPS
            if !tip.is_invalid() {
                #[link(name = "uxtheme")]
                extern "system" {
                    fn SetWindowTheme(hwnd: HWND, a: *const u16, b: *const u16) -> i32;
                }
                let theme = wide(if dark_theme() { "DarkMode_Explorer" } else { "Explorer" });
                let _ = SetWindowTheme(tip, theme.as_ptr(), std::ptr::null());
                if dark_theme() {
                    send(tip, WM_USER + 19, 0, DARK_CTL as isize); // TTM_SETTIPBKCOLOR
                    send(tip, WM_USER + 20, 0, 0x00F0_F0F0); // TTM_SETTIPTEXTCOLOR
                }
            }
        }
    }

    fn build_list_imagelist(&mut self) {
        let old = self.list_imagelist;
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
            if !old.is_invalid() && old != self.list_imagelist {
                let _ = ImageList_Destroy(old);
            }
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
        if dark_theme() && !self.toolbar.is_invalid() {
            // Themed toolbar ignores custom-draw clrText (dark
            // labels on dark). Unthemed honors it.
            #[link(name = "uxtheme")]
            extern "system" {
                fn SetWindowTheme(hwnd: HWND, a: *const u16, b: *const u16) -> i32;
            }
            let empty = wide("");
            unsafe {
                let _ = SetWindowTheme(self.toolbar, empty.as_ptr(), empty.as_ptr());
            }
        }
        self.up_btn = create_child_str(
            hwnd,
            "BUTTON",
            // Solid triangle: the thin arrow glyph rendered nearly
            // invisible at 28px in the CI screenshot.
            "▲",
            WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON | 0x0300, // BS_CENTER|BS_VCENTER
            WINDOW_EX_STYLE::default(),
            cmd::UP,
            self.font,
        );
        // Address combo: editable with dropdown history, like the
        // original; drive/archive icon sits in a static at its left.
        self.address_icon = create_child_str(
            hwnd,
            "STATIC",
            "",
            // SS_ICON (not SS_BITMAP): update_address_icon sends
            // STM_SETIMAGE with IMAGE_ICON. SS_REALSIZECONTROL keeps
            // the layout slot instead of resizing to the icon.
            WS_CHILD.0
                | WS_VISIBLE.0
                | SS_ICON
                | SS_CENTERIMAGE
                | SS_REALSIZECONTROL,
            WINDOW_EX_STYLE::default(),
            2006,
            self.font,
        );
        self.address = create_child_str(
            hwnd,
            "COMBOBOX",
            "",
            WS_CHILD.0
                | WS_VISIBLE.0
                | WS_TABSTOP.0
                | WS_BORDER.0
                | CBS_DROPDOWN
                | CBS_AUTOHSCROLL
                | WS_VSCROLL.0,
            WINDOW_EX_STYLE::default(),
            2002,
            self.font,
        );
        self.rebuild_address_history();
        // Tooltip for the Up button ("Up one level", string 170);
        // text is supplied on TTN_GETDISPINFOW like the toolbar's.
        // Direct CreateWindowExW: WS_POPUP windows take an owner,
        // not a parent+id, so create_child_str does not apply.
        let tip_class = wide("tooltips_class32");
        self.tooltip = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE::default(),
                pcw(&tip_class),
                PCWSTR::null(),
                WINDOW_STYLE(WS_POPUP.0 | TTS_ALWAYSTIP | TTS_NOPREFIX),
                0,
                0,
                0,
                0,
                hwnd,
                HMENU::default(),
                hinst(),
                None,
            )
            .unwrap_or_default()
        };
        if !self.tooltip.is_invalid() && !self.up_btn.is_invalid() {
            let tool = ToolInfoW {
                cb_size: std::mem::size_of::<ToolInfoW>() as u32,
                u_flags: TTF_IDISHWND | TTF_SUBCLASS,
                hwnd,
                u_id: self.up_btn.0 as usize,
                rect: RECT::default(),
                hinst: HINSTANCE::default(),
                // LPSTR_TEXTCALLBACKW: ask via TTN_GETDISPINFOW.
                lpsz_text: PWSTR(-1isize as *mut u16),
                l_param: 0,
                lp_reserved: std::ptr::null_mut(),
            };
            send(
                self.tooltip,
                TTM_ADDTOOLW,
                0,
                &tool as *const ToolInfoW as isize,
            );
        }
        self.tree = create_child_str(
            hwnd,
            "SysTreeView32",
            "",
            WS_CHILD.0
                | WS_TABSTOP.0
                | WS_BORDER.0
                | TVS_HASBUTTONS
                | TVS_HASLINES
                | TVS_LINESATROOT
                | TVS_SHOWSELALWAYS,
            WINDOW_EX_STYLE::default(),
            2003,
            self.font,
        );
        // No WS_BORDER / WS_EX_CLIENTEDGE: that pair drew a sunken
        // double edge around the list and header. The reference is
        // borderless, header flush with the rows below it.
        let list_style =
            WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | LVS_REPORT | LVS_SHOWSELALWAYS;
        self.list = create_child(
            hwnd,
            WC_LISTVIEWW,
            "",
            list_style,
            WINDOW_EX_STYLE::default(),
            2004,
            self.font,
        );
        apply_list_style(self.list);
        // No SBARS_SIZEGRIP and no parts: the stock status bar paints
        // sunken beveled panels plus a grip corner, the same ugly edge
        // as the old header. We subclass it and paint flat ourselves
        // (status_subclass_proc): one top hairline, total right.
        self.status = create_child(
            hwnd,
            STATUSCLASSNAMEW,
            "",
            WS_CHILD.0 | WS_VISIBLE.0,
            WINDOW_EX_STYLE::default(),
            2005,
            self.font,
        );
        // Header NM_CUSTOMDRAW goes to the header's parent, which is
        // the listview, not the main window, so handle_notify on the
        // main wndproc never saw it and the header stayed grey/beveled.
        // Subclass the listview to intercept it where it actually lands.
        unsafe {
            self.orig_list_proc = SetWindowLongPtrW(
                self.list,
                GWLP_WNDPROC,
                list_subclass_proc as *const () as isize,
            );
            self.orig_status_proc = SetWindowLongPtrW(
                self.status,
                GWLP_WNDPROC,
                status_subclass_proc as *const () as isize,
            );
            self.orig_up_proc = SetWindowLongPtrW(
                self.up_btn,
                GWLP_WNDPROC,
                up_subclass_proc as *const () as isize,
            );
        }
        self.build_toolbar();
        self.build_list_imagelist();
        self.insert_columns();
        self.style_header();
        self.apply_column_visibility();
        if !self.details {
            // Persisted list view: apply the style now, not only when
            // the menu item is clicked again.
            let style = unsafe {
                GetWindowLongPtrW(
                    self.list,
                    windows::Win32::UI::WindowsAndMessaging::GWL_STYLE,
                )
            };
            unsafe {
                SetWindowLongPtrW(
                    self.list,
                    windows::Win32::UI::WindowsAndMessaging::GWL_STYLE,
                    (style & !(LVS_REPORT as isize)) | LVS_LIST as isize,
                );
            }
        }
        self.layout();
        self.refresh_rows();
    }

    fn col_set(&self) -> &crate::mainui::ColumnSet {
        &self.col_sets[self.col_inside as usize]
    }
    fn insert_columns(&mut self) {
        for (i, title) in crate::mainui::COLUMNS.iter().enumerate() {
            let right = i == crate::mainui::COL_SIZE || i == crate::mainui::COL_PACKED;
            let mut text = wide(title);
            let col = LVCOLUMNW {
                mask: LVCF_TEXT | LVCF_WIDTH | LVCF_FMT | LVCF_SUBITEM,
                fmt: if right { LVCFMT_RIGHT } else { LVCFMT_LEFT },
                cx: scale(self.col_set().widths[i], self.dpi),
                pszText: PWSTR(text.as_mut_ptr()),
                cchTextMax: 0,
                iSubItem: i as i32,
                ..Default::default()
            };
            send(self.list, LVM_INSERTCOLUMNW, i, &col as *const LVCOLUMNW as isize);
        }
        self.update_sort_arrow();
    }
    /// Persist both column sets (visibility, widths, order).
    fn persist_columns(&self) {
        let (out, inside) = (&self.col_sets[0], &self.col_sets[1]);
        extra_set(&[
            ("col_visible_out", &out.encode_visible()),
            ("col_widths_out", &out.encode_widths()),
            ("col_order_out", &out.encode_order()),
            ("col_visible_in", &inside.encode_visible()),
            ("col_widths_in", &inside.encode_widths()),
            ("col_order_in", &inside.encode_order()),
        ]);
    }
    /// Read header widths/order back into the active set and persist.
    /// Called after a header drag/resize ends.
    fn capture_column_layout(&mut self) {
        if self.list.is_invalid() {
            return;
        }
        let idx = self.col_inside as usize;
        for i in 0..10 {
            if self.col_sets[idx].visible[i] {
                let px = send(self.list, LVM_GETCOLUMNWIDTH, i, 0) as i32;
                if px > 0 {
                    // Store unscaled so DPI changes keep proportions.
                    self.col_sets[idx].widths[i] =
                        (px * 96 / self.dpi.max(1) as i32).clamp(24, 1200);
                }
            }
        }
        let mut order = [0i32; 10];
        let ok = send(
            self.list,
            LVM_GETCOLUMNORDERARRAY,
            10,
            order.as_mut_ptr() as isize,
        );
        if ok != 0 {
            let order: Vec<usize> = order.iter().map(|&n| n.max(0) as usize).collect();
            self.col_sets[idx].adopt_order(&order);
        }
        self.persist_columns();
    }
    /// Flat Explorer-style header: themed (not classic beveled buttons),
    /// same 9pt font as the rows. Painting itself is custom-drawn in
    /// handle_notify so light and dark match the list background.
    fn style_header(&self) {
        let header = HWND(send(self.list, LVM_GETHEADER, 0, 0) as *mut c_void);
        if header.is_invalid() {
            return;
        }
        if !self.font.is_invalid() {
            set_font(header, self.font);
        }
        #[link(name = "uxtheme")]
        extern "system" {
            fn SetWindowTheme(hwnd: HWND, sub_app: *const u16, sub_id: *const u16) -> i32;
        }
        let theme = wide(if dark_theme() {
            "DarkMode_Explorer"
        } else {
            "Explorer"
        });
        unsafe {
            let _ = SetWindowTheme(self.list, theme.as_ptr(), std::ptr::null());
            let _ = SetWindowTheme(header, theme.as_ptr(), std::ptr::null());
            if ORIG_HEADER_PROC.load(std::sync::atomic::Ordering::Relaxed) == 0 {
                let orig = SetWindowLongPtrW(
                    header,
                    GWLP_WNDPROC,
                    header_subclass_proc as *const () as isize,
                );
                if orig != 0 {
                    ORIG_HEADER_PROC.store(orig, std::sync::atomic::Ordering::Relaxed);
                }
            }
            let _ = InvalidateRect(header, None, true);
        }
    }
    /// Apply the active set: hidden columns get width 0, visible
    /// columns their persisted width, display order via
    /// LVM_SETCOLUMNORDERARRAY. No forced last-column stretch: the
    /// flat header custom-draw fills the area past the last column,
    /// and user widths must survive exactly.
    fn apply_column_visibility(&mut self) {
        let set = self.col_set().clone();
        for i in 0..10 {
            let w = if set.visible[i] {
                scale(set.widths[i], self.dpi)
            } else {
                0
            };
            send(self.list, LVM_SETCOLUMNWIDTH, i, w as isize);
        }
        let order: Vec<i32> = set.order.iter().map(|&n| n as i32).collect();
        send(
            self.list,
            LVM_SETCOLUMNORDERARRAY,
            order.len(),
            order.as_ptr() as isize,
        );
        self.update_sort_arrow();
    }
    fn update_sort_arrow(&mut self) {
        let header = HWND(send(self.list, LVM_GETHEADER, 0, 0) as *mut c_void);
        if header.is_invalid() {
            return;
        }
        for i in 0..10 {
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
        // MoveWindow can synchronously re-enter via WM_SIZE; a second
        // &mut App would alias this one.
        if self.layout_depth > 0 {
            return;
        }
        self.layout_depth += 1;
        self.layout_inner();
        self.layout_depth -= 1;
    }
    fn layout_inner(&mut self) {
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
            let toolbar_h = ih + scale(if show_labels { 32 } else { 12 }, dpi);
            let addr_h = scale(28, dpi);
            let status_h = scale(22, dpi);
            let _ = MoveWindow(self.toolbar, 0, 0, w, toolbar_h, true);
            send(self.toolbar, TB_AUTOSIZE, 0, 0);
            let up_w = scale(28, dpi);
            let _ = MoveWindow(self.up_btn, 0, toolbar_h, up_w, addr_h, true);
            // Drive/archive icon slot, then the address combo. Combo
            // height includes the dropdown list extent.
            let icon_w = scale(24, dpi);
            let _ = MoveWindow(self.address_icon, up_w, toolbar_h, icon_w, addr_h, true);
            let addr_w = (w - up_w - icon_w).max(0);
            let _ = MoveWindow(
                self.address,
                up_w + icon_w,
                toolbar_h,
                addr_w,
                addr_h + scale(180, dpi),
                true,
            );
            let list_y = toolbar_h + addr_h;
            let list_h = (h - list_y - status_h).max(0);
            // Splitter: 5px grab strip between tree and list.
            let split_w = if self.tree_mode != 0 { scale(5, dpi) } else { 0 };
            let tree_w = if self.tree_mode != 0 {
                scale(self.tree_width, dpi).min((w - split_w).max(0))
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
                tree_w + split_w,
                list_y,
                (w - tree_w - split_w).max(0),
                list_h,
                true,
            );
            let _ = MoveWindow(self.status, 0, h - status_h, w, status_h, true);
            self.update_status();
        }
    }

    fn visible_rows(&self) -> Vec<Row> {
        if self.archive.is_none() {
            return disk_rows(&self.last_dir, self.sort_col, self.sort_asc);
        }
        // Duplicate entries stay as separate rows, selectable by
        // entry index; synthesized folders are distinct rows.
        let encoding = extra_get("name_encoding").unwrap_or_else(|| "autodetect".into());
        let mut rows: Vec<Row> = Vec::new();
        if self.flat {
            for e in &self.entries {
                rows.push(Row {
                    display: transcode_display(
                        &e.name.trim_end_matches('/').replace('/', "\\"),
                        &encoding,
                    ),
                    info: e.clone(),
                    synthetic: false,
                    dos_attrs: 0,
                    path: None,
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
                                display: transcode_display(dir, &encoding),
                                info,
                                synthetic: true,
                                dos_attrs: 0,
                                path: None,
                            });
                        }
                    }
                    None => {
                        // Explicit entries (including explicit dirs
                        // and every duplicate) are their own rows,
                        // even beside a synthesized folder row.
                        rows.push(Row {
                            display: transcode_display(rest, &encoding),
                            info: e.clone(),
                            synthetic: false,
                            dos_attrs: 0,
                            path: None,
                        });
                    }
                }
            }
        }
        let col = self.sort_col;
        let asc = self.sort_asc;
        let folders_first = setting_flag("folders_first");
        let archives_first = setting_flag("archives_first");
        let archive_types = extra_get("archive_first_types").unwrap_or_default();
        rows.sort_by(|a, b| {
            // Folders first when sorting by name, like RustRAR.
            if col == 0 && folders_first {
                let d = b.info.is_dir.cmp(&a.info.is_dir);
                if d != std::cmp::Ordering::Equal {
                    return d;
                }
            }
            // Settings > File list "Show archives first".
            if col == 0 && !a.info.is_dir && !b.info.is_dir {
                let ra = crate::wizard_settings::archive_first_rank(
                    &a.display,
                    archives_first,
                    &archive_types,
                );
                let rb = crate::wizard_settings::archive_first_rank(
                    &b.display,
                    archives_first,
                    &archive_types,
                );
                if ra != rb {
                    return ra.cmp(&rb);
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
                5 => a.info.ctime.cmp(&b.info.ctime),
                6 => a.info.atime.cmp(&b.info.atime),
                7 => a.info.mode.cmp(&b.info.mode),
                8 => a.info.crc.unwrap_or(0).cmp(&b.info.crc.unwrap_or(0)),
                9 => a.info.name.to_lowercase().cmp(&b.info.name.to_lowercase()),
                _ => a
                    .display
                    .to_lowercase()
                    .cmp(&b.display.to_lowercase()),
            };
            let ord = if asc { ord } else { ord.reverse() };
            ord.then_with(|| a.synthetic.cmp(&b.synthetic))
                .then_with(|| a.info.index.cmp(&b.info.index))
        });
        rows
    }

    fn refresh_rows(&mut self) {
        // Persist the working folder for Settings > Paths
        // "Restore last working folder on start-up" (only on
        // change, so refreshes do not rewrite the file).
        if self.archive.is_none() {
            // Lossless storage form: a lossy rendering would
            // restore a different (replacement-char) folder on
            // the next start.
            let dir = path_to_storage(&self.last_dir);
            if extra_get("last_folder").as_deref() != Some(dir.as_str()) {
                extra_set(&[("last_folder", &dir)]);
            }
        }
        // Inside/outside column set follows archive presence.
        let inside = self.archive.is_some();
        if inside != self.col_inside {
            self.col_inside = inside;
            if !self.list.is_invalid() {
                self.apply_column_visibility();
            }
        }
        self.record_nav();
        // Selection/scroll preservation: only when refreshing the
        // same location (sort click, F5, encoding, post-operation).
        // Navigating elsewhere starts unselected at the top, like
        // the original. Identity is name+synthetic+display with an
        // occurrence suffix for duplicate archive entries.
        let location_key = format!(
            "{:?}|{}|{}|{}",
            self.archive,
            self.current_dir,
            self.flat,
            self.last_dir.display()
        );
        let preserve = location_key == self.last_refresh_key
            && !self.list.is_invalid()
            && !self.rows.is_empty();
        let row_key = |r: &Row| {
            format!("{}|{}|{}", r.info.name, r.synthetic, r.display)
        };
        let (old_selected, old_focused, old_top) = if preserve {
            let keys = crate::mainui::disambiguate_keys(
                self.rows.iter().map(row_key).collect(),
            );
            let selected: Vec<String> = self
                .selected_indices()
                .iter()
                .filter_map(|&i| keys.get(i).cloned())
                .collect();
            let focused = self
                .focused_index()
                .and_then(|i| keys.get(i).cloned());
            let top = send(self.list, LVM_GETTOPINDEX, 0, 0).max(0) as usize;
            (selected, focused, top)
        } else {
            (Vec::new(), None, 0)
        };
        self.last_refresh_key = location_key;
        self.rows = self.visible_rows();
        // List mutations synchronously notify; suppress handling so
        // the wndproc does not alias this &mut App.
        self.notify_suppress += 1;
        send(self.list, LVM_DELETEALLITEMS, 0, 0);
        // Precompute type names / icons (needs &mut self).
        // Settings > File list "Exact sizes" / "Show seconds".
        let exact_sizes = setting_flag("exact_sizes");
        let show_seconds = setting_flag("show_seconds");
        let mut cells: Vec<[String; 10]> = Vec::with_capacity(self.rows.len());
        let mut icons: Vec<i32> = Vec::with_capacity(self.rows.len());
        for row in self.rows.clone() {
            let type_name = self.type_name(&row.info.name, row.info.is_dir);
            icons.push(self.icon_index(&row.info.name, row.info.is_dir));
            let path = if self.archive.is_some() {
                // Path column: folder part in flat view, full entry
                // path otherwise (backslashes like the address bar).
                let name = row.info.name.trim_end_matches('/');
                match name.rfind('/') {
                    Some(i) if self.flat => name[..i].replace('/', "\\"),
                    _ => name.replace('/', "\\"),
                }
            } else {
                Path::new(&row.info.name)
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default()
            };
            cells.push([
                row.display.clone(),
                crate::wizard_settings::size_text(row.info.size, exact_sizes),
                row.info
                    .packed
                    .map(|p| crate::wizard_settings::size_text(p, exact_sizes))
                    .unwrap_or_default(),
                type_name,
                crate::wizard_settings::time_text(
                    &row.info.modified,
                    row.info.mtime,
                    show_seconds,
                ),
                crate::wizard_settings::time_text(
                    &crate::fmt_unix_time(row.info.ctime.max(0) as u64),
                    row.info.ctime,
                    show_seconds,
                ),
                crate::wizard_settings::time_text(
                    &crate::fmt_unix_time(row.info.atime.max(0) as u64),
                    row.info.atime,
                    show_seconds,
                ),
                crate::mainui::attributes_text(
                    row.info.is_dir,
                    row.info.mode,
                    row.dos_attrs,
                ),
                row.info
                    .crc
                    .map(|c| format!("{c:08X}"))
                    .unwrap_or_default(),
                path,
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
            for sub in 1..10 {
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
        // Restore selection/focus/scroll captured above. Scroll:
        // from the post-delete top, ensuring the last row of the
        // old page visible lands the old top row at the top again.
        if preserve && !self.rows.is_empty() {
            let keys = crate::mainui::disambiguate_keys(
                self.rows.iter().map(row_key).collect(),
            );
            let (selected, focused) = crate::mainui::restore_selection(
                &old_selected,
                old_focused.as_deref(),
                &keys,
            );
            for &i in &selected {
                self.select_index(i, true, false);
            }
            // Focus last: select_index writes both state bits, so an
            // earlier focused row would be unfocused by later rows.
            if let Some(f) = focused {
                self.select_index(f, selected.contains(&f), true);
            }
            if old_top > 0 {
                let per_page =
                    send(self.list, LVM_GETCOUNTPERPAGE, 0, 0).max(1) as usize;
                let target =
                    (old_top + per_page - 1).min(self.rows.len() - 1);
                send(self.list, LVM_ENSUREVISIBLE, target, 0);
            }
        }
        self.notify_suppress -= 1;
        self.update_title();
        self.update_address();
        self.update_status();
        self.update_enablement();
        self.refresh_tree();
    }

    /// Record current location for Alt+Left/Right (dedupes repeats,
    /// truncates the forward branch on fresh navigation).
    fn record_nav(&mut self) {
        if self.nav_suppress {
            return;
        }
        let cur = (
            self.archive.clone(),
            if self.archive.is_some() {
                self.current_dir.clone()
            } else {
                // Lossless form, decoded in nav_go: Alt+Left
                // must return to the same folder, not a
                // replacement-char namesake.
                path_to_storage(&self.last_dir)
            },
        );
        if self.nav_history.get(self.nav_pos) == Some(&cur)
            && !self.nav_history.is_empty()
        {
            return;
        }
        if !self.nav_history.is_empty() {
            self.nav_history.truncate(self.nav_pos + 1);
        }
        self.nav_history.push(cur);
        if self.nav_history.len() > 64 {
            self.nav_history.remove(0);
        }
        self.nav_pos = self.nav_history.len() - 1;
    }
    fn rebuild_address_history(&mut self) {
        if self.address.is_invalid() {
            return;
        }
        send(self.address, CB_RESETCONTENT, 0, 0);
        for entry in self.address_history.clone() {
            let w = wide(&entry);
            send(self.address, CB_ADDSTRING, 0, w.as_ptr() as isize);
        }
    }
    fn push_address(&mut self, entry: &str) {
        crate::mainui::push_address_history(&mut self.address_history, entry, 24);
        let _ = save_lines(&address_history_path(), &self.address_history);
        self.rebuild_address_history();
    }
    /// Drive icon on disk, archive icon inside an archive.
    fn update_address_icon(&mut self) {
        if self.address_icon.is_invalid() {
            return;
        }
        let (name, is_dir) = match &self.archive {
            Some(p) => (p.to_string_lossy().into_owned(), false),
            None => (self.last_dir.to_string_lossy().into_owned(), true),
        };
        let (icon, _) = shell_icon(&name, is_dir, self.dpi <= 120);
        // STM_SETIMAGE / IMAGE_ICON; static owns the previous icon.
        let prev = send(self.address_icon, STM_SETIMAGE, 1, icon.0 as isize);
        if prev != 0 && prev != icon.0 as isize {
            unsafe {
                let _ = DestroyIcon(HICON(prev as *mut c_void));
            }
        }
    }
    /// Splitter grab strip in main-window client coords, if shown.
    fn splitter_rect(&self) -> Option<RECT> {
        if self.tree_mode == 0 || self.tree.is_invalid() {
            return None;
        }
        let mut rc = RECT::default();
        unsafe {
            let _ = GetWindowRect(self.tree, &mut rc);
        }
        let mut pt = POINT { x: rc.right, y: rc.top };
        unsafe {
            let _ = ScreenToClient(self.hwnd, &mut pt);
        }
        Some(RECT {
            left: pt.x,
            top: pt.y,
            right: pt.x + scale(5, self.dpi),
            bottom: pt.y + (rc.bottom - rc.top),
        })
    }
    fn update_title(&mut self) {
        // Settings > Interface "Full paths in title bar".
        let full = setting_flag("full_paths_title");
        let title = match &self.archive {
            Some(p) => crate::wizard_settings::title_text(
                full,
                &p.to_string_lossy(),
            ),
            None => {
                let t = crate::wizard_settings::title_text(
                    full,
                    &self.last_dir.to_string_lossy(),
                );
                if t.is_empty() {
                    "RustRAR".to_string()
                } else {
                    t
                }
            }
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
            None => self.last_dir.to_string_lossy().into_owned(),
        };
        if window_text(self.address) != text {
            set_text(self.address, &text);
        }
        self.update_address_icon();
        unsafe {
            let _ = EnableWindow(
                self.up_btn,
                if self.archive.is_none() {
                    self.last_dir.parent().is_some()
                } else {
                    !self.current_dir.is_empty() && !self.flat
                },
            );
        }
    }
    /// File entry indices a row expands to (duplicates independent).
    fn row_file_indices(&self, row: &Row) -> Vec<usize> {
        if row.synthetic || row.info.is_dir {
            let prefix = dir_prefix(&row.info.name);
            self.entries
                .iter()
                .filter(|e| !e.is_dir && e.name.starts_with(&prefix))
                .map(|e| e.index)
                .collect()
        } else {
            vec![row.info.index]
        }
    }
    fn selected_file_indices(&self) -> Vec<usize> {
        let mut seen: HashSet<usize> = HashSet::new();
        let mut out: Vec<usize> = Vec::new();
        for row in self.selected_rows() {
            for index in self.row_file_indices(&row) {
                if seen.insert(index) {
                    out.push(index);
                }
            }
        }
        out.sort_unstable();
        out
    }
    fn selected_entries(&self) -> Vec<crate::EntryInfo> {
        let indices: HashSet<usize> = self.selected_file_indices().into_iter().collect();
        self.entries
            .iter()
            .filter(|e| indices.contains(&e.index))
            .cloned()
            .collect()
    }
    /// Extra entries a name-based op on `names` would affect beyond
    /// the selection (unselected duplicates/subtree).
    fn name_op_extra(&self, names: &[String]) -> usize {
        let mut intended: HashSet<usize> =
            self.selected_file_indices().into_iter().collect();
        for row in self.selected_rows() {
            if row.synthetic || row.info.is_dir {
                let prefix = dir_prefix(&row.info.name);
                for e in &self.entries {
                    if e.name.starts_with(&prefix) {
                        intended.insert(e.index);
                    }
                }
            }
            if !row.synthetic {
                intended.insert(row.info.index);
            }
        }
        self.entries
            .iter()
            .filter(|e| {
                names.iter().any(|t| {
                    let t = t.trim_end_matches('/');
                    e.name.trim_end_matches('/') == t
                        || e.name.starts_with(&format!("{t}/"))
                }) && !intended.contains(&e.index)
            })
            .count()
    }
    fn cleanup_view_temps(&mut self) {
        let wipe = wipe_temp_now(
            crate::password().is_some() || self.password_bound.is_some(),
        );
        for ( dir, identity) in self.view_temp_dirs.drain(..) {
            crate::remove_temp_tree_id(&dir, identity, wipe);
        }
        self.last_view_file = None;
    }
    fn apply_theme_colors(&mut self) {
        accent_cache_clear();
        apply_dark_chrome(self.hwnd);
        retheme_children(self.hwnd);
        self.build_toolbar();
        let dark = dark_theme();
        let pkg = installed_theme();
        let pkg_color = |k: &str| pkg.as_ref().and_then(|kv| kv.get(k))
            .and_then(|v| crate::batch2::theme_color(v)).map(|c| c as isize);
        let bg: isize = pkg_color("background")
            .unwrap_or(if dark { DARK_LIST as isize } else { 0x00FF_FFFF });
        let fg: isize = pkg_color("foreground")
            .unwrap_or(if dark { 0x00F0_F0F0 } else { 0x0000_0000 });
        send(self.list, LVM_SETBKCOLOR, 0, bg);
        send(self.list, LVM_SETTEXTBKCOLOR, 0, bg);
        send(self.list, LVM_SETTEXTCOLOR, 0, fg);
        if !self.tree.is_invalid() {
            send(self.tree, 0x111D, 0, bg); // TVM_SETBKCOLOR
            send(self.tree, 0x111E, 0, fg); // TVM_SETTEXTCOLOR
            // Tree connector lines take the accent when the theme
            // sets one; -1 restores the system default otherwise.
            let line = accent_palette_for(bg as u32, fg as u32)
                .map(|p| p.accent as isize)
                .unwrap_or(if dark { 0x0050_5050 } else { -1 });
            send(self.tree, 0x1128, 0, line); // TVM_SETLINECOLOR
        }
        self.style_header();
        unsafe {
            let _ = InvalidateRect(self.hwnd, None, true);
            for child in [
                self.toolbar,
                self.up_btn,
                self.address,
                self.list,
                self.tree,
                self.status,
            ] {
                if !child.is_invalid() {
                    let _ = InvalidateRect(child, None, true);
                }
            }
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
        let indices: HashSet<usize> = self.selected_file_indices().into_iter().collect();
        let total: u64 = self
            .entries
            .iter()
            .filter(|e| indices.contains(&e.index))
            .map(|e| e.size)
            .sum();
        (indices.len(), total)
    }
    fn update_status(&mut self) {
        if self.status.is_invalid() {
            return;
        }
        let (sel_files, sel_bytes) = if self.archive.is_none() {
            let rows = self.selected_rows();
            (
                rows.iter().filter(|r| !r.info.is_dir).count(),
                rows.iter().filter(|r| !r.info.is_dir).map(|r| r.info.size).sum(),
            )
        } else {
            self.selected_totals()
        };
        let (total_files, total_bytes, _packed_bytes) = if self.archive.is_none() {
            (
                self.rows.iter().filter(|r| !r.info.is_dir).count(),
                self.rows.iter().filter(|r| !r.info.is_dir).map(|r| r.info.size).sum(),
                0,
            )
        } else {
            self.totals()
        };
        let folders = if self.archive.is_none() {
            self.rows.iter().filter(|r| r.info.is_dir && r.display != "..").count()
        } else {
            self.rows.iter().filter(|r| r.info.is_dir).count()
        };
        let plural = |n: usize, one: &'static str, many: &'static str| if n == 1 { one } else { many };
        let text = if sel_files > 0 {
            format!(
                "Selected {} bytes in {} {}",
                thousands(sel_bytes),
                sel_files,
                plural(sel_files, "file", "files")
            )
        } else {
            format!(
                "Total {} {} and {} bytes in {} {}",
                folders,
                plural(folders, "folder", "folders"),
                thousands(total_bytes),
                total_files,
                plural(total_files, "file", "files")
            )
        };
        // Menu-hover hint replaces the totals while a menu is open.
        self.status_text = self.status_hint.clone().unwrap_or(text);
        unsafe {
            let _ = InvalidateRect(self.status, None, true);
        }
    }
    fn update_enablement(&mut self) {
        let state = crate::mainui::UiState {
            has_archive: self.has_archive(),
            has_selection: !self.selected_indices().is_empty(),
            clipboard_has_files: unsafe {
                IsClipboardFormatAvailable(CF_HDROP).is_ok()
            },
            rows: self.rows.len(),
        };
        let menu = unsafe { GetMenu(self.hwnd) };
        use crate::mainui::Cmd::*;
        let all = [
            SaveCopy, Close, CopyFiles, PasteFiles, CopyNames, SelectAll,
            SelectGroup, DeselectGroup, InvertSelection, Add, ExtractTo,
            Test, View, Delete, Rename, Print, ExtractHere, Comment,
            Protect, Lock, Wizard, Scan, Convert, Repair, Sfx, Find,
            Info, Report, Benchmark, FavAdd,
        ];
        let states: Vec<(i32, bool)> = all
            .iter()
            .map(|&c| (cmd_id(c), crate::mainui::cmd_enabled(c, state)))
            .collect();
        let states = &states[..];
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
            // Already elevated: the request item greys out
            // instead of offering a relaunch that can only
            // report the current state.
            unsafe {
                let _ = EnableMenuItem(
                    menu,
                    cmd::REQUEST_ADMIN as u32,
                    MF_BYCOMMAND
                        | if crate::is_elevated() {
                            MF_GRAYED
                        } else {
                            MENU_ITEM_FLAGS(0)
                        },
                );
            }
            // Checkmarks for toggles.
            let checks: &[(i32, bool)] = &[
                (cmd::FLAT_VIEW, self.flat),
                (cmd::DETAILS_VIEW, self.details),
                (cmd::LIST_VIEW, !self.details),
                (cmd::TREE_DISK, self.tree_mode == 1),
                (cmd::TREE_ARCHIVE, self.tree_mode == 2),
                (cmd::THEME_DEFAULT, !dark_theme()),
                (cmd::THEME_DARK, dark_theme()),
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
        // Toolbar enablement mirrors the menu for every button that
        // maps to a contextual command (Add/Wizard/Find/Repair stay
        // enabled: they act on disk or start fresh).
        for &(id, enabled) in states {
            send(self.toolbar, TB_ENABLEBUTTON, id as usize, enabled as isize);
        }
    }
    fn refresh_tree(&mut self) {
        if self.tree_mode == 0 || self.tree.is_invalid() {
            return;
        }
        // Real SysTreeView32: expandable nodes with folder/drive/
        // archive icons (shared list imagelist), selection synced to
        // the current folder. Raw values stay in tree_items indexed
        // by each item's lParam; labels never round-trip.
        self.notify_suppress += 1;
        send(self.tree, TVM_DELETEITEM, 0, -0x10000isize); // TVI_ROOT
        send(
            self.tree,
            TVM_SETIMAGELIST,
            0, // TVSIL_NORMAL
            self.list_imagelist.0 as isize,
        );
        let nodes = if self.tree_mode == 1 {
            let drives: Vec<String> = ('A'..='Z')
                .map(|c| format!("{c}:\\"))
                .filter(|d| Path::new(d).exists())
                .collect();
            let mut ancestors: Vec<String> = Vec::new();
            let mut cur: Option<&Path> = Some(&self.last_dir);
            while let Some(p) = cur {
                ancestors.push(p.to_string_lossy().into_owned());
                cur = p.parent();
            }
            ancestors.reverse();
            crate::mainui::disk_tree_nodes(&drives, &ancestors)
        } else {
            let root = match &self.archive {
                Some(p) => p
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                None => "Archive".to_string(),
            };
            let names: Vec<String> =
                self.entries.iter().map(|e| e.name.clone()).collect();
            crate::mainui::archive_tree_nodes(&root, &names)
        };
        let folder_icon = self.icon_index("folder", true);
        let mut handles: Vec<isize> = Vec::with_capacity(nodes.len());
        let mut parents: Vec<isize> = Vec::new(); // stack by depth
        for (i, node) in nodes.iter().enumerate() {
            while parents.len() > node.depth {
                parents.pop();
            }
            let parent = if node.depth == 0 {
                -0x10000isize // TVI_ROOT
            } else {
                parents.get(node.depth - 1).copied().unwrap_or(-0x10000)
            };
            let archive_name = self.archive.as_ref().map(|p| p.to_string_lossy().into_owned());
            let icon = if self.tree_mode == 2 && node.depth == 0 {
                match &archive_name {
                    Some(p) => self.icon_index(p, false),
                    None => folder_icon,
                }
            } else if self.tree_mode == 1 && node.depth == 0 {
                self.icon_index(&node.value, true)
            } else {
                folder_icon
            };
            let mut text = wide(&node.label);
            let insert = TvInsertStructW {
                h_parent: parent,
                h_insert_after: -0x0FFFFisize, // TVI_LAST
                item: TvItemW {
                    mask: TVIF_TEXT
                        | TVIF_IMAGE
                        | TVIF_SELECTEDIMAGE
                        | TVIF_PARAM
                        | TVIF_CHILDREN,
                    psz_text: PWSTR(text.as_mut_ptr()),
                    i_image: icon,
                    i_selected_image: icon,
                    // Disk nodes claim children so the expand button
                    // shows; subfolders populate lazily on expand
                    // (TVN_ITEMEXPANDINGW) and the claim is cleared
                    // there if the folder has none.
                    c_children: if self.tree_mode == 1 { 1 } else { 0 },
                    l_param: i as isize,
                    ..Default::default()
                },
            };
            let h = send(
                self.tree,
                TVM_INSERTITEMW,
                0,
                &insert as *const TvInsertStructW as isize,
            );
            handles.push(h);
            if parents.len() == node.depth {
                parents.push(h);
            } else if parents.len() > node.depth {
                parents[node.depth] = h;
            } else {
                while parents.len() < node.depth {
                    parents.push(parent);
                }
                parents.push(h);
            }
        }
        // Publish items/handles before expanding: TVM_EXPAND fires
        // TVN_ITEMEXPANDINGW synchronously, and the lazy-populate
        // handler appends to these vecs.
        self.tree_items = nodes.iter().map(|n| n.value.clone()).collect();
        self.tree_handles = handles.clone();
        self.tree_populated.clear();
        for &h in &handles {
            if h != 0 {
                send(self.tree, TVM_EXPAND, TVE_EXPAND, h);
            }
        }
        // Sync selection to current location without navigating.
        let current = if self.tree_mode == 1 {
            self.last_dir.to_string_lossy().into_owned()
        } else {
            self.current_dir.clone()
        };
        if let Some(pos) = self
            .tree_items
            .iter()
            .position(|v| v.eq_ignore_ascii_case(&current))
        {
            let h = self.tree_handles[pos];
            if h != 0 {
                send(self.tree, TVM_SELECTITEM, TVGN_CARET, h);
            }
        }
        self.notify_suppress -= 1;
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
    // A panic must never unwind across the Win32 callback boundary.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        main_wndproc_inner(hwnd, msg, wparam, lparam)
    })) {
        Ok(r) => r,
        Err(_) => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn main_wndproc_inner(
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
        // Follow Windows preferences live: dark/light flip
        // (ImmersiveColorSet), theme or system-color change.
        // Without this the app kept whatever mode it started in.
        WM_SETTINGCHANGE | WM_THEMECHANGED | WM_SYSCOLORCHANGE => {
            let app = app_from(hwnd);
            if !app.is_null() {
                (*app).apply_theme_colors();
            } else {
                apply_dark_chrome(hwnd);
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
                    (*app).style_header();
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
        WM_MENUSELECT => {
            // Hover hint in the status bar (strings 140-161); cleared
            // when the menu closes (wparam hiword 0xFFFF, lparam 0).
            let app = app_from(hwnd);
            if !app.is_null() {
                let id = (wparam.0 & 0xFFFF) as i32;
                let flags = ((wparam.0 >> 16) & 0xFFFF) as u32;
                (*app).status_hint = if lparam.0 == 0 || flags & MF_POPUP_FLAG != 0 {
                    None
                } else {
                    mainui_cmd(id)
                        .map(|c| crate::mainui::menu_hint(c).to_string())
                        .or_else(|| {
                            // Items outside the Cmd table still get a
                            // hover hint instead of blanking status.
                            let hint = match id {
                                cmd::OPEN => "Open archive",
                                cmd::CHANGE_DRIVE => "Change drive",
                                cmd::SET_PASSWORD => {
                                    "Set default password"
                                }
                                cmd::EXIT => "Exit",
                                cmd::FAV_ORGANIZE => {
                                    "Organize favorites"
                                }
                                cmd::SETTINGS => "Settings",
                                cmd::PASSWORDS => "Password manager",
                                cmd::FLAT_VIEW => "Flat folders view",
                                cmd::COLUMNS => {
                                    "Select file list columns"
                                }
                                cmd::TREE_DISK => "Show disk folders",
                                cmd::TREE_ARCHIVE => {
                                    "Show archive folders"
                                }
                                cmd::VIEW_LOG => "View log",
                                cmd::ABOUT => "About RustRAR",
                                cmd::REQUEST_ADMIN => "Request administrative access",
                                _ => return None,
                            };
                            Some(hint.to_string())
                        })
                };
                (*app).update_status();
            }
            LRESULT(0)
        }
        WM_SETCURSOR => {
            let app = app_from(hwnd);
            if !app.is_null() && HWND(wparam.0 as *mut c_void) == hwnd {
                let mut pt = POINT::default();
                let _ = GetCursorPos(&mut pt);
                let _ = ScreenToClient(hwnd, &mut pt);
                if let Some(rc) = (*app).splitter_rect() {
                    if pt.x >= rc.left && pt.x < rc.right && pt.y >= rc.top && pt.y < rc.bottom {
                        #[link(name = "user32")]
                        extern "system" {
                            fn SetCursor(h: isize) -> isize;
                            fn LoadCursorW(inst: isize, name: usize) -> isize;
                        }
                        // IDC_SIZEWE = 32644
                        SetCursor(LoadCursorW(0, 32644));
                        return LRESULT(1);
                    }
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_LBUTTONDOWN => {
            let app = app_from(hwnd);
            if !app.is_null() {
                let x = (lparam.0 & 0xFFFF) as i16 as i32;
                let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                if let Some(rc) = (*app).splitter_rect() {
                    if x >= rc.left && x < rc.right && y >= rc.top && y < rc.bottom {
                        (*app).splitter_drag = true;
                        #[link(name = "user32")]
                        extern "system" {
                            fn SetCapture(h: HWND) -> HWND;
                        }
                        SetCapture(hwnd);
                        return LRESULT(0);
                    }
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_MOUSEMOVE => {
            let app = app_from(hwnd);
            if !app.is_null() && (*app).splitter_drag {
                let x = (lparam.0 & 0xFFFF) as i16 as i32;
                let dpi = (*app).dpi.max(1) as i32;
                (*app).tree_width = (x * 96 / dpi).clamp(120, 600);
                (*app).layout();
                return LRESULT(0);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_LBUTTONUP => {
            let app = app_from(hwnd);
            if !app.is_null() && (*app).splitter_drag {
                (*app).splitter_drag = false;
                #[link(name = "user32")]
                extern "system" {
                    fn ReleaseCapture() -> i32;
                }
                ReleaseCapture();
                extra_set(&[("tree_width", &(*app).tree_width.to_string())]);
                return LRESULT(0);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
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
        0x004A => {
            // WM_COPYDATA: Settings > Interface "Reuse window" —
            // a second plain launch forwards its archive/folder
            // path here instead of opening another main window.
            // Payload is the UTF-16 path (empty = just activate).
            let app = app_from(hwnd);
            if !app.is_null() && lparam.0 != 0 {
                #[repr(C)]
                struct CopyData {
                    data: usize,
                    bytes: u32,
                    ptr: *const u16,
                }
                let cds = &*(lparam.0 as *const CopyData);
                if cds.data == REUSE_WINDOW_MAGIC && !cds.ptr.is_null() {
                    let units = (cds.bytes as usize) / 2;
                    // Lossless: unpaired surrogates in the
                    // forwarded path must survive.
                    let path = path_from_wide(
                        std::slice::from_raw_parts(cds.ptr, units),
                    );
                    // Bring forward without un-maximizing a
                    // maximized window (SW_SHOWNORMAL would).
                    let _ = ShowWindow(
                        hwnd,
                        SHOW_WINDOW_CMD(crate::mainui::activate_show_command(
                            IsIconic(hwnd).as_bool(),
                        )),
                    );
                    let _ = SetForegroundWindow(hwnd);
                    if !path.as_os_str().is_empty() && (*app).modal_depth == 0 {
                        if path.is_dir() {
                            (*app).archive = None;
                            (*app).last_dir = path;
                            (*app).refresh_rows();
                        } else if path.is_file() {
                            open_archive(app, path);
                        }
                    }
                    return LRESULT(1);
                }
            }
            LRESULT(0)
        }
        WM_NOTIFY => {
            let app = app_from(hwnd);
            if !app.is_null() && lparam.0 != 0 {
                let hdr = &*(lparam.0 as *const NMHDR);
                return LRESULT(handle_notify(app, hdr, lparam.0));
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
                // Header right-click: column chooser for the active
                // inside/outside set (the header is a child of the
                // listview, so it is the WM_CONTEXTMENU target).
                let header = HWND(
                    send((*app).list, LVM_GETHEADER, 0, 0) as *mut c_void,
                );
                if !header.is_invalid() && target == header {
                    let mut pt = POINT {
                        x: (lparam.0 & 0xFFFF) as i16 as i32,
                        y: ((lparam.0 >> 16) & 0xFFFF) as i16 as i32,
                    };
                    if pt.x == -1 && pt.y == -1 {
                        let _ = GetCursorPos(&mut pt);
                    }
                    show_header_menu(app, pt);
                    return LRESULT(0);
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_DROPFILES => {
            let app = app_from(hwnd);
            let hdrop = HDROP(wparam.0 as *mut c_void);
            if !app.is_null() && (*app).modal_depth == 0 && !(*app).closing {
                let files = drag_files(hdrop);
                DragFinish(hdrop);
                handle_dropped(app, files);
            } else {
                DragFinish(hdrop);
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let app = app_from(hwnd);
            // Never destroy the main window under a modal dialog or a
            // running worker: their owners/HWNDs would go stale and
            // the operation would continue against a dead window.
            if !app.is_null() && (*app).modal_depth > 0 {
                return LRESULT(0);
            }
            if !app.is_null() {
                (*app).closing = true;
                (*app).capture_column_layout();
                (*app).cleanup_view_temps();
            }
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            let app = app_from(hwnd);
            if !app.is_null() {
                (*app).closing = true;
                for bmp in (*app).toolbar_bitmaps.drain(..) {
                    let _ = DeleteObject(bmp);
                }
                if !(*app).toolbar_imagelist.is_invalid() {
                    let _ = ImageList_Destroy((*app).toolbar_imagelist);
                    (*app).toolbar_imagelist = HIMAGELIST::default();
                }
                if !(*app).toolbar_disabled_imagelist.is_invalid() {
                    let _ = ImageList_Destroy((*app).toolbar_disabled_imagelist);
                    (*app).toolbar_disabled_imagelist = HIMAGELIST::default();
                }
                if !(*app).list_imagelist.is_invalid() {
                    let _ = ImageList_Destroy((*app).list_imagelist);
                    (*app).list_imagelist = HIMAGELIST::default();
                }
                if !(*app).font.is_invalid() {
                    let _ = DeleteObject((*app).font);
                    (*app).font = HFONT::default();
                }
            }
            PostQuitMessage(0);
            LRESULT(0)
        }
        WM_NCDESTROY => {
            // Last message for this HWND: detach the App pointer so no
            // later (recycled-HWND) message can reach freed state.
            let app = app_from(hwnd);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            if !app.is_null() {
                (*app).hwnd = HWND::default();
                MAIN.with(|m| {
                    if m.get() == app {
                        m.set(std::ptr::null_mut());
                    }
                });
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_ERASEBKGND => unsafe {
            let hdc = HDC(wparam.0 as *mut c_void);
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let brush = CreateSolidBrush(if dark_theme() {
                COLORREF(DARK_DLG)
            } else {
                COLORREF(GetSysColor(COLOR_BTNFACE))
            });
            let _ = FillRect(hdc, &rc, brush);
            let _ = DeleteObject(brush);
            LRESULT(1)
        },
        WM_CTLCOLORSTATIC | WM_CTLCOLORDLG | WM_CTLCOLORBTN | WM_CTLCOLOREDIT
        | WM_CTLCOLORLISTBOX | WM_CTLCOLORSCROLLBAR => unsafe {
            let hdc = HDC(wparam.0 as *mut c_void);
            let edit_face = matches!(msg, WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX);
            let bg = if dark_theme() {
                if edit_face { DARK_CTL } else { DARK_DLG }
            } else if edit_face {
                0x00FF_FFFF
            } else {
                GetSysColor(COLOR_BTNFACE)
            };
            // Disabled controls must read disabled, not
            // full-bright.
            let ctl_enabled = IsWindowEnabled(HWND(lparam.0 as *mut c_void)).as_bool();
            SetTextColor(
                hdc,
                COLORREF(if !ctl_enabled {
                    if dark_theme() {
                        0x0080_8080
                    } else {
                        GetSysColor(COLOR_GRAYTEXT)
                    }
                } else if dark_theme() {
                    0x00F0_F0F0
                } else {
                    GetSysColor(COLOR_WINDOWTEXT)
                }),
            );
            SetBkColor(hdc, COLORREF(bg));
            LRESULT(solid_brush(bg))
        },
        0x002C => unsafe {
            // WM_MEASUREITEM: owner-drawn dark menu bar items.
            if dark_theme() && lparam.0 != 0 {
                let mis = &mut *(lparam.0 as *mut MeasureItemStruct);
                if mis.ctl_type == 1 {
                    // ODT_MENU
                    let widths = [34u32, 78, 44, 68, 60, 42];
                    mis.item_width = *widths.get(mis.item_data).unwrap_or(&60);
                    mis.item_height = 22;
                    return LRESULT(1);
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        },
        WM_DRAWITEM => unsafe {
            if dark_theme() && lparam.0 != 0 {
                let dis = &*(lparam.0 as *const DrawItemStruct);
                if dis.ctl_type == 1 {
                    let hot = dis.item_state & (0x0040 | 0x0001) != 0;
                    let bg = if hot {
                        accent_palette_for(DARK_DLG, 0x00F0_F0F0)
                            .map(|p| p.tint)
                            .unwrap_or(DARK_CTL)
                    } else {
                        DARK_DLG
                    };
                    let _ = FillRect(
                        dis.hdc,
                        &dis.rc_item,
                        HBRUSH(solid_brush(bg) as *mut c_void),
                    );
                    if let Some(caption) = MENU_BAR_CAPTIONS.get(dis.item_data) {
                        let app = app_from(hwnd);
                        if !app.is_null() && !(*app).font.is_invalid() {
                            let _ = SelectObject(dis.hdc, (*app).font);
                        }
                        let _ = SetBkMode(dis.hdc, TRANSPARENT);
                        let _ = SetTextColor(dis.hdc, COLORREF(0x00F0_F0F0));
                        #[link(name = "user32")]
                        extern "system" {
                            fn DrawTextW(
                                hdc: HDC,
                                text: *const u16,
                                count: i32,
                                rc: *mut RECT,
                                format: u32,
                            ) -> i32;
                        }
                        let text = wide(caption);
                        let mut rc = dis.rc_item;
                        let _ = DrawTextW(
                            dis.hdc,
                            text.as_ptr(),
                            -1,
                            &mut rc,
                            0x0001 | 0x0004 | 0x0020,
                        );
                    }
                    return LRESULT(1);
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        },
        WM_UAHDRAWMENU => unsafe {
            if dark_theme() && lparam.0 != 0 {
                let um = &*(lparam.0 as *const UahMenu);
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                // Menu bar sits above the client area; rc from the
                // window rect in menu coordinates: paint a strip
                // across the top of the provided DC clip by using
                // the window width and system menu height.
                let mut wrc = RECT::default();
                #[link(name = "user32")]
                extern "system" {
                    fn GetWindowRect(hwnd: HWND, rc: *mut RECT) -> i32;
                    fn GetSystemMetrics(index: i32) -> i32;
                }
                let _ = GetWindowRect(hwnd, &mut wrc);
                let mh = GetSystemMetrics(15); // SM_CYMENU
                let bar = RECT {
                    left: 0,
                    top: 0,
                    right: wrc.right - wrc.left,
                    bottom: mh,
                };
                let _ = FillRect(
                    um.hdc,
                    &bar,
                    HBRUSH(solid_brush(DARK_DLG) as *mut c_void),
                );
                return LRESULT(1);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        },
        WM_UAHDRAWMENUITEM => unsafe {
            if dark_theme() && lparam.0 != 0 {
                let item = &*(lparam.0 as *const UahDrawMenuItem);
                let dis = &item.dis;
                let hot = dis.item_state & (0x0040 | 0x0001) != 0;
                let bg = if hot {
                    accent_palette_for(DARK_DLG, 0x00F0_F0F0)
                        .map(|p| p.tint)
                        .unwrap_or(DARK_CTL)
                } else {
                    DARK_DLG
                };
                let _ = FillRect(
                    dis.hdc,
                    &dis.rc_item,
                    HBRUSH(solid_brush(bg) as *mut c_void),
                );
                // Menu text by position.
                #[link(name = "user32")]
                extern "system" {
                    fn GetMenuStringW(
                        menu: HMENU,
                        id: u32,
                        buf: *mut u16,
                        max: i32,
                        flags: u32,
                    ) -> i32;
                    fn DrawTextW(
                        hdc: HDC,
                        text: *const u16,
                        count: i32,
                        rc: *mut RECT,
                        format: u32,
                    ) -> i32;
                }
                let mut buf = [0u16; 128];
                let n = GetMenuStringW(
                    item.um.hmenu,
                    dis.item_id,
                    buf.as_mut_ptr(),
                    buf.len() as i32,
                    0x0400, // MF_BYPOSITION
                );
                if n > 0 {
                    let app = app_from(hwnd);
                    if !app.is_null() && !(*app).font.is_invalid() {
                        let _ = SelectObject(dis.hdc, (*app).font);
                    }
                    let _ = SetBkMode(dis.hdc, TRANSPARENT);
                    let disabled = dis.item_state & 0x0004 != 0;
                    let _ = SetTextColor(
                        dis.hdc,
                        COLORREF(if disabled { 0x0080_8080 } else { 0x00F0_F0F0 }),
                    );
                    let mut rc = dis.rc_item;
                    let _ = DrawTextW(
                        dis.hdc,
                        buf.as_ptr(),
                        n,
                        &mut rc,
                        0x0001 | 0x0004 | 0x0020, // CENTER|VCENTER|SINGLELINE
                    );
                }
                return LRESULT(1);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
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
    use MenuItem::{Item, Sep, Sub};
    let has_archive = unsafe { (*app).has_archive() };
    let has_selection = unsafe { !(*app).selected_indices().is_empty() };
    // Cascaded menus setting groups extract actions in a submenu;
    // menu icons are written to the shell registry values.
    let mut items: Vec<MenuItem> = Vec::new();
    if extra_flag_default_on("cascaded_menus") {
        items.push(Sub(
            "&Extract",
            vec![
                Item(EXTRACT_TO, "&Extract to a specified folder"),
                Item(EXTRACT_HERE, "Extract &here"),
            ],
        ));
    } else {
        items.push(Item(EXTRACT_TO, "&Extract to a specified folder"));
        items.push(Item(EXTRACT_HERE, "Extract &here"));
    }
    items.extend([
        Item(VIEW, "&View file"),
        Sep,
        Item(TEST, "&Test archived files"),
        Item(INFO, "Show &information"),
        Sep,
        Item(DELETE, "&Delete files"),
        Item(RENAME, "Re&name file"),
        Item(PRINT, "Pr&int file"),
        Sep,
        Item(COPY_FILES, "&Copy files to clipboard"),
        Item(COPY_NAMES, "Copy full &names to clipboard"),
        Sep,
        Item(SELECT_ALL, "Select &all"),
        Item(INVERT_SELECTION, "&Invert selection"),
    ]);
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

/// Header right-click menu: checkable columns of the active
/// inside/outside set (Name always on, greyed), then the full
/// Columns dialog. Toggling persists via handle_command.
fn show_header_menu(app: *mut App, pt: POINT) {
    unsafe {
        let menu = CreatePopupMenu().unwrap_or_default();
        if menu.is_invalid() {
            return;
        }
        let set = (*app).col_set().clone();
        for (i, name) in crate::mainui::COLUMNS.iter().enumerate() {
            let label = if i == crate::mainui::COL_PATH {
                "Path in flat folders view"
            } else {
                name
            };
            let c = wide(label);
            let mut flags = MF_STRING;
            if set.visible[i] {
                flags |= MF_CHECKED;
            }
            if i == crate::mainui::COL_NAME {
                flags |= MF_GRAYED;
            }
            let _ = AppendMenuW(
                menu,
                flags,
                (cmd::COL_MENU_BASE + i as i32) as usize,
                pcw(&c),
            );
        }
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let c = wide("&Columns...");
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            (cmd::COL_MENU_BASE + 10) as usize,
            pcw(&c),
        );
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

/// Listview subclass: the header is a child of the listview, so its
/// NM_CUSTOMDRAW notifications are delivered here, never to the main
/// window. Intercept only those; everything else goes to the original
/// listview proc untouched.
unsafe extern "system" fn list_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let app = main_app();
    if msg == WM_NOTIFY && lparam.0 != 0 && !app.is_null() {
        let hdr = &*(lparam.0 as *const NMHDR);
        if hdr.code == NM_CUSTOMDRAW
            || hdr.code == HDN_ENDDRAG
            || hdr.code == HDN_ENDTRACKW
        {
            let header = HWND(send((*app).list, LVM_GETHEADER, 0, 0) as *mut c_void);
            if !header.is_invalid() && hdr.hwndFrom == header {
                return LRESULT(handle_notify(app, hdr, lparam.0));
            }
        }
    }
    let orig = if app.is_null() { 0 } else { (*app).orig_list_proc };
    if orig != 0 {
        let proc: WNDPROC = std::mem::transmute(orig);
        CallWindowProcW(proc, hwnd, msg, wparam, lparam)
    } else {
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }
}

/// Progress bar subclass: paint the flat square track + green fill
/// ourselves. PBM_SETBARCOLOR is ignored while visual styles are
/// active for the control, and untheming alone left the fill grey
/// in CI screenshots; direct paint is deterministic in both themes.
/// Position still comes from the control (PBM_GETPOS, range 0..100
/// set by the worker dialog), so real percent drives the fill.
static ORIG_PROGRESS_PROC: std::sync::atomic::AtomicIsize =
    std::sync::atomic::AtomicIsize::new(0);
static ORIG_TAB_PROC: std::sync::atomic::AtomicIsize =
    std::sync::atomic::AtomicIsize::new(0);
static ORIG_BUTTON_PROC: std::sync::atomic::AtomicIsize =
    std::sync::atomic::AtomicIsize::new(0);
/// Dark push buttons: classic painting ignores the parent color
/// brush (light face). Overpaint face, border and light text
/// after the original paint; behavior/default handling untouched.
unsafe extern "system" fn dark_button_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let orig = ORIG_BUTTON_PROC.load(std::sync::atomic::Ordering::Relaxed);
    let result = if orig != 0 {
        let proc: WNDPROC = std::mem::transmute(orig);
        CallWindowProcW(proc, hwnd, msg, wparam, lparam)
    } else {
        DefWindowProcW(hwnd, msg, wparam, lparam)
    };
    if msg == WM_PAINT && dark_theme() {
        #[link(name = "user32")]
        extern "system" {
            fn GetDC(hwnd: HWND) -> HDC;
            fn ReleaseDC(hwnd: HWND, hdc: HDC) -> i32;
            fn GetWindowTextW(hwnd: HWND, buf: *mut u16, max: i32) -> i32;
            fn DrawTextW(hdc: HDC, text: *const u16, count: i32, rc: *mut RECT, format: u32) -> i32;
            fn IsWindowEnabled(hwnd: HWND) -> i32;
            fn FrameRect(hdc: HDC, rc: *const RECT, brush: HBRUSH) -> i32;
            fn DrawFocusRect(hdc: HDC, rc: *const RECT) -> i32;
        }
        let hdc = GetDC(hwnd);
        if !hdc.is_invalid() {
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let state = send(hwnd, 0x00F2, 0, 0); // BM_GETSTATE
            let pushed = state & 0x0004 != 0;
            let focused = state & 0x0008 != 0;
            // Theme accent: pushed face is the strong tint, and
            // the default (BS_DEFPUSHBUTTON) or focused button
            // gets the accent border. Light buttons stay native
            // themed; there is no unthemed overpaint for them.
            let pal = accent_palette_for(DARK_DLG, 0x00F0_F0F0);
            let face = if pushed {
                pal.map(|p| p.tint_strong).unwrap_or(0x0045_4545)
            } else {
                DARK_CTL
            };
            let is_default = GetWindowLongPtrW(hwnd, GWL_STYLE) as u32 & 0x000F == 1;
            let border = match pal {
                Some(p) if focused || is_default => p.accent,
                _ => 0x006E_6E6E,
            };
            // Rounded corners like native themed Win32 buttons.
            let _ = FillRect(hdc, &rc, HBRUSH(solid_brush(DARK_DLG) as *mut c_void));
            #[link(name = "gdi32")]
            extern "system" {
                fn RoundRect(hdc: HDC, l: i32, t: i32, r: i32, b: i32, w: i32, h: i32) -> i32;
                fn CreatePen(style: i32, width: i32, color: u32) -> *mut c_void;
            }
            unsafe {
                let pen = CreatePen(0, 1, border);
                let old_pen = SelectObject(hdc, HGDIOBJ(pen));
                let old_brush = SelectObject(hdc, HGDIOBJ(solid_brush(face) as *mut c_void));
                RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 8, 8);
                SelectObject(hdc, old_pen);
                SelectObject(hdc, old_brush);
                DeleteObject(HGDIOBJ(pen));
            }
            let font = send(hwnd, 0x0031, 0, 0); // WM_GETFONT
            if font != 0 {
                let _ = SelectObject(hdc, HFONT(font as *mut c_void));
            }
            let _ = SetBkMode(hdc, TRANSPARENT);
            let enabled = IsWindowEnabled(hwnd) != 0;
            let _ = SetTextColor(
                hdc,
                COLORREF(if enabled { 0x00F0_F0F0 } else { 0x0080_8080 }),
            );
            let mut buf = [0u16; 128];
            let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), 128);
            if len > 0 {
                let mut text_rc = rc;
                if pushed {
                    text_rc.left += 1;
                    text_rc.top += 1;
                }
                let _ = DrawTextW(
                    hdc,
                    buf.as_ptr(),
                    len,
                    &mut text_rc,
                    0x0001 | 0x0004 | 0x0020,
                );
            }
            if focused {
                let focus = RECT {
                    left: rc.left + 3,
                    top: rc.top + 3,
                    right: rc.right - 3,
                    bottom: rc.bottom - 3,
                };
                let _ = DrawFocusRect(hdc, &focus);
            }
            let _ = ReleaseDC(hwnd, hdc);
        }
    }
    result
}
static ORIG_CHECK_PROC: std::sync::atomic::AtomicIsize =
    std::sync::atomic::AtomicIsize::new(0);
/// Dark check/radio/group: classic glyphs and group borders paint
/// white/bright. Overpaint glyph and border dark; text already
/// light via the parent color handler.
unsafe extern "system" fn dark_check_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let orig = ORIG_CHECK_PROC.load(std::sync::atomic::Ordering::Relaxed);
    let result = if orig != 0 {
        let proc: WNDPROC = std::mem::transmute(orig);
        CallWindowProcW(proc, hwnd, msg, wparam, lparam)
    } else {
        DefWindowProcW(hwnd, msg, wparam, lparam)
    };
    if msg == WM_PAINT && dark_theme() {
        #[link(name = "user32")]
        extern "system" {
            fn GetDC(hwnd: HWND) -> HDC;
            fn ReleaseDC(hwnd: HWND, hdc: HDC) -> i32;
            fn GetWindowLongPtrW(hwnd: HWND, index: i32) -> isize;
            fn GetWindowTextW(hwnd: HWND, buf: *mut u16, max: i32) -> i32;
            fn DrawTextW(hdc: HDC, text: *const u16, count: i32, rc: *mut RECT, format: u32) -> i32;
            fn FrameRect(hdc: HDC, rc: *const RECT, brush: HBRUSH) -> i32;
            fn IsWindowEnabled(hwnd: HWND) -> i32;
        }
        #[link(name = "gdi32")]
        extern "system" {
            fn Ellipse(hdc: HDC, l: i32, t: i32, r: i32, b: i32) -> i32;
            fn CreatePen(style: i32, width: i32, color: u32) -> isize;
            fn DeleteObject(obj: isize) -> i32;
            fn MoveToEx(hdc: HDC, x: i32, y: i32, pt: *mut c_void) -> i32;
            fn LineTo(hdc: HDC, x: i32, y: i32) -> i32;
        }
        let hdc = GetDC(hwnd);
        if !hdc.is_invalid() {
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let style = GetWindowLongPtrW(hwnd, -16) as u32; // GWL_STYLE
            let kind = style & 0x000F;
            let checked = send(hwnd, 0x00F0, 0, 0) == 1; // BM_GETCHECK
            let enabled = IsWindowEnabled(hwnd) != 0;
            let glyph_fg = if enabled { 0x00F0_F0F0 } else { 0x0080_8080 };
            if kind == 7 {
                // Group box: dark border, title over the top edge.
                let frame = RECT {
                    left: rc.left,
                    top: rc.top + 7,
                    right: rc.right,
                    bottom: rc.bottom,
                };
                // Rounded group box like native themed Win32.
                #[link(name = "gdi32")]
                extern "system" {
                    fn RoundRect(hdc: HDC, l: i32, t: i32, r: i32, b: i32, w: i32, h: i32) -> i32;
                }
                unsafe {
                    let pen = CreatePen(0, 1, 0x0055_5555);
                    let old_pen = SelectObject(hdc, HPEN(pen as *mut c_void));
                    let old_brush =
                        SelectObject(hdc, HBRUSH(solid_brush(DARK_DLG) as *mut c_void));
                    RoundRect(hdc, frame.left, frame.top, frame.right, frame.bottom, 8, 8);
                    SelectObject(hdc, old_pen);
                    SelectObject(hdc, old_brush);
                    DeleteObject(pen);
                }
                let mut buf = [0u16; 128];
                let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), 128);
                if len > 0 {
                    let font = send(hwnd, 0x0031, 0, 0);
                    if font != 0 {
                        let _ = SelectObject(hdc, HFONT(font as *mut c_void));
                    }
                    #[link(name = "gdi32")]
                    extern "system" {
                        fn GetTextExtentPoint32W(
                            hdc: HDC,
                            text: *const u16,
                            len: i32,
                            size: *mut [i32; 2],
                        ) -> i32;
                    }
                    let mut extent = [0i32; 2];
                    let _ = GetTextExtentPoint32W(hdc, buf.as_ptr(), len, &mut extent);
                    let title_bg = RECT {
                        left: rc.left + 6,
                        top: rc.top,
                        right: rc.left + 10 + extent[0],
                        bottom: rc.top + 14,
                    };
                    let _ = FillRect(hdc, &title_bg, HBRUSH(solid_brush(DARK_DLG) as *mut c_void));
                    let _ = SetBkMode(hdc, TRANSPARENT);
                    let _ = SetTextColor(hdc, COLORREF(glyph_fg));
                    let mut text_rc = RECT {
                        left: rc.left + 8,
                        top: rc.top,
                        right: rc.right,
                        bottom: rc.top + 14,
                    };
                    let _ = DrawTextW(hdc, buf.as_ptr(), len, &mut text_rc, 0x0000 | 0x0020);
                }
            } else {
                let cy = (rc.top + rc.bottom) / 2;
                let glyph = RECT {
                    left: rc.left,
                    top: cy - 6,
                    right: rc.left + 13,
                    bottom: cy + 7,
                };
                let _ = FillRect(hdc, &glyph, HBRUSH(solid_brush(DARK_DLG) as *mut c_void));
                // Checked + enabled takes the theme accent: filled
                // checkbox with an on-accent check, accent radio
                // dot. Disabled keeps the grey glyph.
                let pal = if checked && enabled {
                    accent_palette_for(DARK_DLG, 0x00F0_F0F0)
                } else {
                    None
                };
                let is_radio = kind == 4 || kind == 9;
                let pen_color = match pal {
                    Some(p) if !is_radio => p.accent,
                    _ => 0x0066_6666,
                };
                let pen = CreatePen(0, 1, pen_color);
                let old_pen = SelectObject(hdc, HPEN(pen as *mut c_void));
                let glyph_bg = match pal {
                    Some(p) if !is_radio => p.accent,
                    _ => DARK_CTL,
                };
                let brush = solid_brush(glyph_bg);
                let old_brush = SelectObject(hdc, HBRUSH(brush as *mut c_void));
                if is_radio {
                    let _ = Ellipse(hdc, glyph.left, glyph.top, glyph.right, glyph.bottom);
                    if checked {
                        let dot = solid_brush(pal.map(|p| p.accent).unwrap_or(glyph_fg));
                        let _ = SelectObject(hdc, HBRUSH(dot as *mut c_void));
                        let _ = Ellipse(hdc, glyph.left + 4, glyph.top + 4, glyph.right - 4, glyph.bottom - 4);
                    }
                } else {
                    // Rounded checkbox glyph like native themed Win32.
                    #[link(name = "gdi32")]
                    extern "system" {
                        fn RoundRect(
                            hdc: HDC,
                            l: i32,
                            t: i32,
                            r: i32,
                            b: i32,
                            w: i32,
                            h: i32,
                        ) -> i32;
                    }
                    unsafe {
                        RoundRect(hdc, glyph.left, glyph.top, glyph.right, glyph.bottom, 4, 4);
                    }
                    if checked {
                        let check_pen = CreatePen(
                            0,
                            2,
                            pal.map(|p| p.on_accent).unwrap_or(glyph_fg),
                        );
                        let _ = SelectObject(hdc, HPEN(check_pen as *mut c_void));
                        let _ = MoveToEx(hdc, glyph.left + 3, cy, std::ptr::null_mut());
                        let _ = LineTo(hdc, glyph.left + 5, cy + 3);
                        let _ = LineTo(hdc, glyph.left + 10, cy - 3);
                        let _ = DeleteObject(check_pen);
                    }
                }
                let _ = SelectObject(hdc, old_pen);
                let _ = SelectObject(hdc, old_brush);
                let _ = DeleteObject(pen);
            }
            let _ = ReleaseDC(hwnd, hdc);
        }
    }
    result
}
static ORIG_HEADER_PROC: std::sync::atomic::AtomicIsize =
    std::sync::atomic::AtomicIsize::new(0);
/// Dark tab strip / list header: erase with the dark face instead
/// of the themed white page / empty header area. Item painting is
/// owner/custom draw; this only kills the white leftover.
unsafe extern "system" fn tab_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_ERASEBKGND && dark_theme() {
        let hdc = HDC(wparam.0 as *mut c_void);
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let _ = FillRect(hdc, &rc, HBRUSH(solid_brush(DARK_DLG) as *mut c_void));
        return LRESULT(1);
    }
    let orig = ORIG_TAB_PROC.load(std::sync::atomic::Ordering::Relaxed);
    let result = if orig != 0 {
        let proc: WNDPROC = std::mem::transmute(orig);
        CallWindowProcW(proc, hwnd, msg, wparam, lparam)
    } else {
        DefWindowProcW(hwnd, msg, wparam, lparam)
    };
    if msg == WM_PAINT && dark_theme() {
        // Themed frame around the strip paints white; cover the
        // outer edge, bottom line and area below the tab row.
        #[link(name = "user32")]
        extern "system" {
            fn SendMessageW(hwnd: HWND, msg: u32, w: usize, l: isize) -> isize;
        }
        let mut item_rc = RECT::default();
        let has_item = SendMessageW(hwnd, 0x130A, 0, &mut item_rc as *mut RECT as isize) != 0;
        if has_item {
            #[link(name = "user32")]
            extern "system" {
                fn GetDC(hwnd: HWND) -> HDC;
                fn ReleaseDC(hwnd: HWND, hdc: HDC) -> i32;
            }
            let hdc = GetDC(hwnd);
            if !hdc.is_invalid() {
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let below = RECT {
                    left: rc.left,
                    top: item_rc.bottom,
                    right: rc.right,
                    bottom: rc.bottom,
                };
                let _ = FillRect(hdc, &below, HBRUSH(solid_brush(DARK_DLG) as *mut c_void));
                let _ = ReleaseDC(hwnd, hdc);
            }
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetDC(hwnd: HWND) -> HDC;
            fn ReleaseDC(hwnd: HWND, hdc: HDC) -> i32;
        }
        let hdc = GetDC(hwnd);
        if !hdc.is_invalid() {
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let brush = HBRUSH(solid_brush(DARK_DLG) as *mut c_void);
            for edge in [
                RECT { left: rc.left, top: rc.top, right: rc.right, bottom: rc.top + 1 },
                RECT { left: rc.left, top: rc.bottom - 3, right: rc.right, bottom: rc.bottom },
                RECT { left: rc.left, top: rc.top, right: rc.left + 1, bottom: rc.bottom },
                RECT { left: rc.right - 1, top: rc.top, right: rc.right, bottom: rc.bottom },
            ] {
                let _ = FillRect(hdc, &edge, brush);
            }
            let _ = ReleaseDC(hwnd, hdc);
        }
    }
    result
}
unsafe extern "system" fn header_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_ERASEBKGND {
        let hdc = HDC(wparam.0 as *mut c_void);
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let bg = if dark_theme() { DARK_LIST } else { 0x00FF_FFFF };
        let _ = FillRect(hdc, &rc, HBRUSH(solid_brush(bg) as *mut c_void));
        return LRESULT(1);
    }
    let orig = ORIG_HEADER_PROC.load(std::sync::atomic::Ordering::Relaxed);
    let result = if orig != 0 {
        let proc: WNDPROC = std::mem::transmute(orig);
        CallWindowProcW(proc, hwnd, msg, wparam, lparam)
    } else {
        DefWindowProcW(hwnd, msg, wparam, lparam)
    };
    if msg == WM_PAINT {
        // Themed header repaints the area past the last column
        // white after erase/custom-draw. Cover exactly that area.
        let app = main_app();
        if !app.is_null() {
            #[link(name = "user32")]
            extern "system" {
                fn GetDC(hwnd: HWND) -> HDC;
                fn ReleaseDC(hwnd: HWND, hdc: HDC) -> i32;
            }
            let hdc = GetDC(hwnd);
            if !hdc.is_invalid() {
                let mut rc = RECT::default();
                let _ = GetClientRect(hwnd, &mut rc);
                let mut used = 0isize;
                for i in 0..10usize {
                    used += send((*app).list, LVM_GETCOLUMNWIDTH, i, 0);
                }
                if (used as i32) < rc.right {
                    let bg = if dark_theme() { DARK_LIST } else { 0x00FF_FFFF };
                    let area = RECT {
                        left: used as i32,
                        top: rc.top,
                        right: rc.right,
                        bottom: rc.bottom,
                    };
                    let _ = FillRect(hdc, &area, HBRUSH(solid_brush(bg) as *mut c_void));
                    let line = RECT {
                        left: used as i32,
                        top: rc.bottom - 1,
                        right: rc.right,
                        bottom: rc.bottom,
                    };
                    let dark = dark_theme();
                    let line_bg = accent_palette_for(
                        if dark { DARK_LIST } else { 0x00FF_FFFF },
                        if dark { 0x00F0_F0F0 } else { 0 },
                    )
                    .map(|p| p.tint_strong)
                    .unwrap_or(if dark { 0x003A_3A3A } else { 0x00D9_D9D9 });
                    let _ = FillRect(hdc, &line, HBRUSH(solid_brush(line_bg) as *mut c_void));
                }
                let _ = ReleaseDC(hwnd, hdc);
            }
        }
    }
    result
}
unsafe extern "system" fn progress_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_ERASEBKGND {
        return LRESULT(1);
    }
    if msg == WM_PAINT {
        let mut ps = PAINTSTRUCT::default();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        // Modern bar: dialog-face background, rounded track with a
        // hairline border, two-tone green fill. The old flat square
        // fill on a full-bleed grey track read as Windows XP.
        let dark = dark_theme();
        let face: u32 = if dark { DARK_DLG } else { 0x00F0_F0F0 };
        let _ = FillRect(hdc, &rc, HBRUSH(solid_brush(face) as *mut c_void));
        #[link(name = "gdi32")]
        extern "system" {
            fn RoundRect(hdc: HDC, l: i32, t: i32, r: i32, b: i32, w: i32, h: i32) -> i32;
            fn CreatePen(style: i32, width: i32, color: u32) -> *mut c_void;
        }
        let track: u32 = if dark { 0x003A_3A3A } else { 0x00E6_E6E6 };
        let border: u32 = if dark { 0x0055_5555 } else { 0x00C8_C8C8 };
        let radius = (rc.bottom - rc.top).min(8);
        unsafe {
            let pen = CreatePen(0, 1, border);
            let old_pen = SelectObject(hdc, HGDIOBJ(pen));
            let old_brush = SelectObject(
                hdc,
                HGDIOBJ(solid_brush(track) as *mut c_void),
            );
            RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius, radius);
            // PBM_GETPOS = WM_USER+8; range is 0..100.
            let pos = send(hwnd, 0x0408, 0, 0).clamp(0, 100);
            if pos > 0 {
                // Theme accent replaces the green fill (adjusted to
                // stay visible on the track); no accent, same green.
                let pal = accent_palette_for(track, if dark { 0x00F0_F0F0 } else { 0 });
                let fill = pal.map(|p| p.accent).unwrap_or(0x0025_B006);
                let sheen_color = pal.map(|p| p.sheen).unwrap_or(0x0040_C828);
                let fw = ((rc.right - rc.left - 2) * pos as i32 / 100).max(radius);
                let green_pen = CreatePen(0, 1, fill);
                SelectObject(hdc, HGDIOBJ(green_pen));
                SelectObject(
                    hdc,
                    HGDIOBJ(solid_brush(fill) as *mut c_void),
                );
                RoundRect(
                    hdc,
                    rc.left + 1,
                    rc.top + 1,
                    rc.left + 1 + fw,
                    rc.bottom - 1,
                    radius,
                    radius,
                );
                // Top sheen half, lighter fill color.
                SelectObject(
                    hdc,
                    HGDIOBJ(solid_brush(sheen_color) as *mut c_void),
                );
                let sheen = RECT {
                    left: rc.left + 2,
                    top: rc.top + 2,
                    right: rc.left + fw - 1,
                    bottom: rc.top + (rc.bottom - rc.top) / 2,
                };
                if sheen.right > sheen.left {
                    let _ = FillRect(
                        hdc,
                        &sheen,
                        HBRUSH(solid_brush(sheen_color) as *mut c_void),
                    );
                }
                DeleteObject(HGDIOBJ(green_pen));
            }
            SelectObject(hdc, old_pen);
            SelectObject(hdc, old_brush);
            DeleteObject(HGDIOBJ(pen));
        }
        let _ = EndPaint(hwnd, &ps);
        return LRESULT(0);
    }
    let orig = ORIG_PROGRESS_PROC.load(std::sync::atomic::Ordering::Relaxed);
    if orig != 0 {
        let proc: WNDPROC = std::mem::transmute(orig);
        CallWindowProcW(proc, hwnd, msg, wparam, lparam)
    } else {
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }
}

/// Status bar subclass: flat paint matching the reference. Background
/// is the window face (light #F0F0F0 / dark #272727), one hairline on
/// top, Segoe UI 9pt, total right-aligned. No sunken panels, no grip.
unsafe extern "system" fn status_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let app = main_app();
    if msg == WM_ERASEBKGND {
        return LRESULT(1);
    }
    if msg == WM_PAINT && !app.is_null() {
        let mut ps = PAINTSTRUCT::default();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let dark = dark_theme();
        let bg: u32 = if dark { DARK_DLG } else { 0x00F0_F0F0 };
        let fg: u32 = if dark { 0x00F0_F0F0 } else { 0x0000_0000 };
        // Top hairline carries the theme accent when set.
        let line: u32 = accent_palette_for(bg, fg)
            .map(|p| p.accent)
            .unwrap_or(if dark { 0x003A_3A3A } else { 0x00D9_D9D9 });
        let _ = FillRect(hdc, &rc, HBRUSH(solid_brush(bg) as *mut c_void));
        let top = RECT {
            left: rc.left,
            top: rc.top,
            right: rc.right,
            bottom: rc.top + 1,
        };
        let _ = FillRect(hdc, &top, HBRUSH(solid_brush(line) as *mut c_void));
        if !(*app).font.is_invalid() {
            let _ = SelectObject(hdc, (*app).font);
        }
        let _ = SetBkMode(hdc, TRANSPARENT);
        let _ = SetTextColor(hdc, COLORREF(fg));
        #[link(name = "user32")]
        extern "system" {
            fn DrawTextW(
                hdc: HDC,
                text: *const u16,
                count: i32,
                rc: *mut RECT,
                format: u32,
            ) -> i32;
        }
        let text = wide(&(*app).status_text);
        let mut text_rc = RECT {
            left: rc.left + scale(8, (*app).dpi),
            top: rc.top + 1,
            right: rc.right - scale(16, (*app).dpi),
            bottom: rc.bottom,
        };
        // DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS
        let _ = DrawTextW(hdc, text.as_ptr(), -1, &mut text_rc, 0x0002 | 0x0004 | 0x0020 | 0x8000);
        let _ = EndPaint(hwnd, &ps);
        return LRESULT(0);
    }
    let orig = if app.is_null() {
        0
    } else {
        (*app).orig_status_proc
    };
    if orig != 0 {
        let proc: WNDPROC = std::mem::transmute(orig);
        CallWindowProcW(proc, hwnd, msg, wparam, lparam)
    } else {
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }
}

/// Up-one-level button subclass: stock BUTTON paints a beveled grey
/// box next to the address bar. Reference is a plain arrow on the
/// window face. Paint flat: face bg, hover/pressed tint only, hand
/// drawn triangle (clear at 28px, no glyph), grey when disabled.
unsafe extern "system" fn up_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    const WM_MOUSEMOVE: u32 = 0x0200;
    const WM_MOUSELEAVE: u32 = 0x02A3;
    const WM_ENABLE: u32 = 0x000A;
    const WM_SETFOCUS: u32 = 0x0007;
    const WM_KILLFOCUS: u32 = 0x0008;
    let app = main_app();
    if !app.is_null() {
        match msg {
            WM_MOUSEMOVE => {
                if !(*app).up_hot {
                    (*app).up_hot = true;
                    #[repr(C)]
                    struct TrackMouseEvent {
                        cb_size: u32,
                        flags: u32,
                        hwnd_track: HWND,
                        hover_time: u32,
                    }
                    #[link(name = "user32")]
                    extern "system" {
                        fn TrackMouseEvent(event: *mut TrackMouseEvent) -> i32;
                    }
                    let mut ev = TrackMouseEvent {
                        cb_size: std::mem::size_of::<TrackMouseEvent>() as u32,
                        flags: 0x0000_0002, // TME_LEAVE
                        hwnd_track: hwnd,
                        hover_time: 0,
                    };
                    let _ = TrackMouseEvent(&mut ev);
                    let _ = InvalidateRect(hwnd, None, true);
                }
            }
            WM_MOUSELEAVE => {
                (*app).up_hot = false;
                (*app).up_pressed = false;
                let _ = InvalidateRect(hwnd, None, true);
            }
            WM_LBUTTONDOWN => {
                (*app).up_pressed = true;
                let _ = InvalidateRect(hwnd, None, true);
            }
            WM_LBUTTONUP => {
                (*app).up_pressed = false;
                let _ = InvalidateRect(hwnd, None, true);
            }
            WM_ENABLE | WM_SETFOCUS | WM_KILLFOCUS => {
                let _ = InvalidateRect(hwnd, None, true);
            }
            _ => {}
        }
    }
    if msg == WM_ERASEBKGND {
        return LRESULT(1);
    }
    if msg == WM_PAINT && !app.is_null() {
        let mut ps = PAINTSTRUCT::default();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let dark = dark_theme();
        let enabled = IsWindowEnabled(hwnd).as_bool();
        let face: u32 = if dark { DARK_DLG } else { 0x00F0_F0F0 };
        let pal = accent_palette_for(face, if dark { 0x00F0_F0F0 } else { 0x0030_3030 });
        let bg: u32 = if (*app).up_pressed && enabled {
            pal.map(|p| p.tint_strong)
                .unwrap_or(if dark { 0x0033_3333 } else { 0x00E0_E0E0 })
        } else if (*app).up_hot && enabled {
            pal.map(|p| p.tint)
                .unwrap_or(if dark { 0x002E_2E2E } else { 0x00E8_E8E8 })
        } else {
            face
        };
        let _ = FillRect(hdc, &rc, HBRUSH(solid_brush(bg) as *mut c_void));
        let fg: u32 = if !enabled {
            if dark { 0x0060_6060 } else { 0x00A8_A8A8 }
        } else if dark {
            0x00F0_F0F0
        } else {
            0x0030_3030
        };
        // Centered up triangle, ~11x7 at 96dpi.
        let cx = (rc.left + rc.right) / 2;
        let cy = (rc.top + rc.bottom) / 2;
        let half_w = scale(5, (*app).dpi).max(3);
        let half_h = scale(3, (*app).dpi).max(2);
        for i in 0..=(2 * half_h) {
            let half = (half_w * i) / (2 * half_h).max(1);
            let row = RECT {
                left: cx - half,
                top: cy - half_h + i,
                right: cx + half + 1,
                bottom: cy - half_h + i + 1,
            };
            let _ = FillRect(hdc, &row, HBRUSH(solid_brush(fg) as *mut c_void));
        }
        if GetFocus() == hwnd && enabled {
            let line: u32 = pal
                .map(|p| p.accent)
                .unwrap_or(if dark { 0x0050_5050 } else { 0x00C0_C0C0 });
            for edge in [
                RECT { left: rc.left + 1, top: rc.top + 1, right: rc.right - 1, bottom: rc.top + 2 },
                RECT { left: rc.left + 1, top: rc.bottom - 2, right: rc.right - 1, bottom: rc.bottom - 1 },
                RECT { left: rc.left + 1, top: rc.top + 1, right: rc.left + 2, bottom: rc.bottom - 1 },
                RECT { left: rc.right - 2, top: rc.top + 1, right: rc.right - 1, bottom: rc.bottom - 1 },
            ] {
                let _ = FillRect(hdc, &edge, HBRUSH(solid_brush(line) as *mut c_void));
            }
        }
        let _ = EndPaint(hwnd, &ps);
        return LRESULT(0);
    }
    let orig = if app.is_null() { 0 } else { (*app).orig_up_proc };
    if orig != 0 {
        let proc: WNDPROC = std::mem::transmute(orig);
        CallWindowProcW(proc, hwnd, msg, wparam, lparam)
    } else {
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }
}

fn handle_notify(app: *mut App, hdr: &NMHDR, lparam: isize) -> isize {
    unsafe {
        // Toolbar / Up-button tooltips (strings 140-161, 170). The
        // toolbar asks with idFrom = button command id; the Up
        // tooltip tool uses TTF_IDISHWND, so idFrom is its HWND.
        if hdr.code == TTN_GETDISPINFOW {
            let text: Option<&str> =
                if hdr.idFrom == (*app).up_btn.0 as usize {
                    Some("Up one level")
                } else {
                    mainui_cmd(hdr.idFrom as i32)
                        .map(crate::mainui::menu_hint)
                };
            if let Some(text) = text {
                (*app).tooltip_text = wide(text);
                let info = &mut *(lparam as *mut NmTtDispInfoW);
                info.lpsz_text =
                    PWSTR((*app).tooltip_text.as_mut_ptr());
                info.hinst = HINSTANCE::default();
            }
            return 0;
        }
        // Flat header painting. Background matches the list (white /
        // #202020), text matches the rows, one hairline under the
        // header, near-invisible column separators, no bevels.
        if hdr.code == NM_CUSTOMDRAW && hdr.hwndFrom == (*app).toolbar {
            // Enabled toolbar labels painted near-black on the dark
            // toolbar. NMTBCUSTOMDRAW clrText follows NMCUSTOMDRAW.
            let cd = &*(lparam as *const NmCustomDraw);
            match cd.draw_stage {
                CDDS_PREPAINT => return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT,
                CDDS_ITEMPREPAINT => {
                    let dark = dark_theme();
                    let face = if dark { DARK_DLG } else { 0x00F0_F0F0 };
                    let pal = accent_palette_for(face, if dark { 0x00F0_F0F0 } else { 0 });
                    if dark || pal.is_some() {
                        // NMTBCUSTOMDRAW color fields follow
                        // NMCUSTOMDRAW: clrText, clrBtnFace,
                        // clrBtnHighlight, clrBtnShadow,
                        // clrBtnDkShadow, clrTextHighlight, clrMark,
                        // clrHighlight, clrHighlightHotTrack.
                        let base = lparam as *mut u8;
                        let clr = base.add(std::mem::size_of::<NmCustomDraw>()) as *mut u32;
                        if dark {
                            let disabled = cd.item_state & CDIS_DISABLED != 0;
                            *clr = if disabled { 0x0080_8080 } else { 0x00F0_F0F0 };
                            *clr.add(1) = DARK_DLG; // clrBtnFace
                            *clr.add(2) = pal.map(|p| p.tint_strong).unwrap_or(DARK_CTL);
                        }
                        if let Some(p) = pal {
                            // Hot/pressed toolbar buttons wash in
                            // the accent tint; mark is the accent
                            // itself. Themed light toolbar may
                            // ignore these, classic honors them.
                            if !dark {
                                *clr.add(2) = p.tint_strong; // clrBtnHighlight
                            }
                            *clr.add(6) = p.accent; // clrMark
                            *clr.add(7) = p.tint_strong; // clrHighlight
                            *clr.add(8) = p.tint; // clrHighlightHotTrack
                        }
                    }
                    return CDRF_NOTIFYPOSTPAINT;
                }
                CDDS_ITEMPOSTPAINT => {
                    // clrText is ignored by both themed and classic
                    // toolbar painting here; redraw the label light
                    // over the dark-painted black one.
                    if dark_theme() {
                        if let Some((_, _, label)) = TOOLBAR_BUTTONS
                            .iter()
                            .find(|(_, id, _)| *id as usize == cd.item_spec)
                        {
                            // Cover the native label and redraw at the
                            // native position. The toolbar centers the
                            // icon+label group in the button, so with
                            // button = icon + 36px the icon bottom
                            // sits ~27px above the button bottom and
                            // the native label starts ~25px above it.
                            // Fill from 24px above the bottom: below
                            // the artwork, over the native label.
                            let label_top = cd.rc.bottom - scale(24, (*app).dpi);
                            let area = RECT {
                                left: cd.rc.left,
                                top: label_top,
                                right: cd.rc.right,
                                bottom: cd.rc.bottom,
                            };
                            // Hot/selected label strip matches the
                            // accent-tinted button face above it.
                            let hot = cd.item_state & (CDIS_HOT | CDIS_SELECTED) != 0;
                            let strip = if hot {
                                accent_palette_for(DARK_DLG, 0x00F0_F0F0)
                                    .map(|p| p.tint_strong)
                                    .unwrap_or(DARK_DLG)
                            } else {
                                DARK_DLG
                            };
                            let _ = FillRect(
                                cd.hdc,
                                &area,
                                HBRUSH(solid_brush(strip) as *mut c_void),
                            );
                            if !(*app).font.is_invalid() {
                                let _ = SelectObject(cd.hdc, (*app).font);
                            }
                            let _ = SetBkMode(cd.hdc, TRANSPARENT);
                            let disabled = cd.item_state & CDIS_DISABLED != 0;
                            let _ = SetTextColor(
                                cd.hdc,
                                COLORREF(if disabled { 0x0080_8080 } else { 0x00F0_F0F0 }),
                            );
                            #[link(name = "user32")]
                            extern "system" {
                                fn DrawTextW(
                                    hdc: HDC,
                                    text: *const u16,
                                    count: i32,
                                    rc: *mut RECT,
                                    format: u32,
                                ) -> i32;
                            }
                            let text = wide(label);
                            let mut rc = area;
                            rc.top = label_top + scale(1, (*app).dpi);
                            rc.bottom = rc.top + scale(18, (*app).dpi);
                            let _ = DrawTextW(
                                cd.hdc,
                                text.as_ptr(),
                                -1,
                                &mut rc,
                                0x0001 | 0x0004 | 0x0020,
                            );
                        }
                    }
                    return CDRF_DODEFAULT;
                }
                _ => return CDRF_DODEFAULT,
            }
        }
        // Settings > File list "Use NTFS color scheme": disk rows
        // with the NTFS compressed/encrypted attributes get
        // Explorer's blue/green row text via list custom draw.
        // Archive rows carry no NTFS attributes and stay default;
        // selected rows keep the selection colors for contrast.
        if hdr.code == NM_CUSTOMDRAW && hdr.hwndFrom == (*app).list {
            if !setting_flag("ntfs_color") {
                return CDRF_DODEFAULT;
            }
            let cd = &*(lparam as *const NmCustomDraw);
            match cd.draw_stage {
                CDDS_PREPAINT => return CDRF_NOTIFYITEMDRAW,
                CDDS_ITEMPREPAINT => {
                    if cd.item_state & CDIS_SELECTED == 0 {
                        if let Some(row) = (&(*app).rows).get(cd.item_spec) {
                            if let Some(color) = crate::wizard_settings::ntfs_text_color(
                                row.dos_attrs,
                                dark_theme(),
                            ) {
                                // NMLVCUSTOMDRAW: clrText follows
                                // NMCUSTOMDRAW, then clrTextBk.
                                let base = lparam as *mut u8;
                                let clr = base
                                    .add(std::mem::size_of::<NmCustomDraw>())
                                    as *mut u32;
                                *clr = color;
                            }
                        }
                    }
                    return CDRF_DODEFAULT;
                }
                _ => return CDRF_DODEFAULT,
            }
        }
        if hdr.code == NM_CUSTOMDRAW {
            let header = HWND(send((*app).list, LVM_GETHEADER, 0, 0) as *mut c_void);
            if !header.is_invalid() && hdr.hwndFrom == header {
                let cd = &*(lparam as *const NmCustomDraw);
                let dark = dark_theme();
                let bg: u32 = if dark { DARK_LIST } else { 0x00FF_FFFF };
                let fg: u32 = if dark { 0x00F0_F0F0 } else { 0x0000_0000 };
                let pal = accent_palette_for(bg, fg);
                let line: u32 = pal
                    .map(|p| p.tint_strong)
                    .unwrap_or(if dark { 0x003A_3A3A } else { 0x00D9_D9D9 });
                let sep: u32 = if dark { 0x002E_2E2E } else { 0x00E5_E5E5 };
                match cd.draw_stage {
                    CDDS_PREPAINT => {
                        let _ = FillRect(cd.hdc, &cd.rc, HBRUSH(solid_brush(bg) as *mut c_void));
                        let bottom = RECT {
                            left: cd.rc.left,
                            top: cd.rc.bottom - 1,
                            right: cd.rc.right,
                            bottom: cd.rc.bottom,
                        };
                        let _ = FillRect(
                            cd.hdc,
                            &bottom,
                            HBRUSH(solid_brush(line) as *mut c_void),
                        );
                        // SKIPDEFAULT: otherwise the themed header
                        // repaints the area past the last column as
                        // an empty beveled box over our flat fill.
                        return CDRF_NOTIFYITEMDRAW | CDRF_SKIPDEFAULT;
                    }
                    CDDS_ITEMPREPAINT => {
                        let col = cd.item_spec;
                        if col >= 10 || cd.rc.right <= cd.rc.left {
                            return CDRF_SKIPDEFAULT;
                        }
                        let hot = cd.item_state & (CDIS_HOT | CDIS_SELECTED) != 0;
                        let item_bg: u32 = if hot {
                            pal.map(|p| p.tint)
                                .unwrap_or(if dark { 0x002A_2A2A } else { 0x00F5_F5F5 })
                        } else {
                            bg
                        };
                        let _ = FillRect(
                            cd.hdc,
                            &cd.rc,
                            HBRUSH(solid_brush(item_bg) as *mut c_void),
                        );
                        // Subtle separator on the right edge only.
                        let edge = RECT {
                            left: cd.rc.right - 1,
                            top: cd.rc.top,
                            right: cd.rc.right,
                            bottom: cd.rc.bottom - 1,
                        };
                        let _ = FillRect(
                            cd.hdc,
                            &edge,
                            HBRUSH(solid_brush(sep) as *mut c_void),
                        );
                        let titles = crate::mainui::COLUMNS;
                        let right_aligned = col == 1 || col == 2;
                        let pad = scale(6, (*app).dpi);
                        let arrow_w = if col == (*app).sort_col {
                            scale(12, (*app).dpi)
                        } else {
                            0
                        };
                        let mut text_rc = RECT {
                            left: cd.rc.left + pad,
                            top: cd.rc.top,
                            right: cd.rc.right - pad - if right_aligned { 0 } else { arrow_w },
                            bottom: cd.rc.bottom - 1,
                        };
                        if right_aligned {
                            text_rc.left += arrow_w;
                        }
                        if !(*app).font.is_invalid() {
                            let _ = SelectObject(cd.hdc, (*app).font);
                        }
                        let _ = SetBkMode(cd.hdc, TRANSPARENT);
                        let _ = SetTextColor(cd.hdc, COLORREF(fg));
                        #[link(name = "user32")]
                        extern "system" {
                            fn DrawTextW(
                                hdc: HDC,
                                text: *const u16,
                                count: i32,
                                rc: *mut RECT,
                                format: u32,
                            ) -> i32;
                        }
                        let text = wide(titles[col]);
                        // DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        // plus DT_RIGHT for the numeric columns.
                        let format = 0x0004 | 0x0020 | 0x8000 | if right_aligned { 0x0002 } else { 0 };
                        let _ = DrawTextW(
                            cd.hdc,
                            text.as_ptr(),
                            -1,
                            &mut text_rc,
                            format,
                        );
                        if col == (*app).sort_col {
                            // Small flat triangle instead of the themed
                            // arrow the skipped default would have drawn.
                            let cx = if right_aligned {
                                cd.rc.left + pad + scale(4, (*app).dpi)
                            } else {
                                cd.rc.right - pad - scale(4, (*app).dpi)
                            };
                            let cy = (cd.rc.top + cd.rc.bottom) / 2;
                            let w = scale(4, (*app).dpi).max(3);
                            let h = scale(3, (*app).dpi).max(2);
                            let (top, bottom) = if (*app).sort_asc {
                                (cy - h, cy + h)
                            } else {
                                (cy + h, cy - h)
                            };
                            for i in 0..=(2 * h) {
                                let t = if (*app).sort_asc { i } else { 2 * h - i };
                                let half = (w * t) / (2 * h).max(1);
                                let y = if (*app).sort_asc {
                                    top + i
                                } else {
                                    bottom + i
                                };
                                let row = RECT {
                                    left: cx - half,
                                    top: y,
                                    right: cx + half + 1,
                                    bottom: y + 1,
                                };
                                // Sort arrow carries the accent.
                                let arrow = pal.map(|p| p.accent).unwrap_or(fg);
                                let _ = FillRect(
                                    cd.hdc,
                                    &row,
                                    HBRUSH(solid_brush(arrow) as *mut c_void),
                                );
                            }
                            let _ = bottom;
                        }
                        return CDRF_SKIPDEFAULT;
                    }
                    _ => return CDRF_DODEFAULT,
                }
            }
        }
        // List/tree selection in the theme accent tint.
        // NMLVCUSTOMDRAW and NMTVCUSTOMDRAW share the clrText /
        // clrTextBk layout after NMCUSTOMDRAW. Where the themed
        // control keeps its own Explorer highlight this is simply
        // ignored; classic/dark painting honors it. No accent:
        // DODEFAULT at prepaint, painting exactly as before.
        if hdr.code == NM_CUSTOMDRAW
            && (hdr.hwndFrom == (*app).list || hdr.hwndFrom == (*app).tree)
        {
            let Some((pal, fg)) = selection_palette() else {
                return CDRF_DODEFAULT;
            };
            let cd = &*(lparam as *const NmCustomDraw);
            if cd.draw_stage == CDDS_PREPAINT {
                return CDRF_NOTIFYITEMDRAW;
            }
            if cd.draw_stage == CDDS_ITEMPREPAINT
                || cd.draw_stage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM)
            {
                if cd.item_state & CDIS_SELECTED != 0 {
                    let clr = (lparam as *mut u8)
                        .add(std::mem::size_of::<NmCustomDraw>())
                        as *mut u32;
                    *clr = fg; // clrText, readable on the tint
                    *clr.add(1) = pal.tint_strong; // clrTextBk
                    // NEWFONT applies the colors; NOTIFYITEMDRAW
                    // (== NOTIFYSUBITEMDRAW) reaches subitem
                    // columns of a full-row selection.
                    return CDRF_NEWFONT | CDRF_NOTIFYITEMDRAW;
                }
            }
            return CDRF_DODEFAULT;
        }
        // Header drag-reorder / width-resize finished: persist.
        if hdr.code == HDN_ENDDRAG || hdr.code == HDN_ENDTRACKW {
            (*app).capture_column_layout();
            return 0;
        }
        // Disk folder tree: populate subfolders lazily on expand.
        if hdr.hwndFrom == (*app).tree && hdr.code == TVN_ITEMEXPANDINGW {
            let nmtv = &*(lparam as *const NmTreeViewW);
            // action: TVE_EXPAND = 2.
            if nmtv.action == 2 && (*app).tree_mode == 1 {
                let idx = nmtv.item_new.l_param;
                if idx >= 0 && !(*app).tree_populated.contains(&(idx as usize)) {
                    (*app).tree_populated.insert(idx as usize);
                    if let Some(dir) =
                        (&(*app).tree_items).get(idx as usize).cloned()
                    {
                        let parent_h = nmtv.item_new.h_item;
                        let folder_icon = (*app).icon_index("folder", true);
                        let mut subs: Vec<PathBuf> =
                            std::fs::read_dir(&dir)
                                .map(|rd| {
                                    rd.flatten()
                                        .filter(|e| {
                                            e.file_type()
                                                .map(|t| t.is_dir())
                                                .unwrap_or(false)
                                        })
                                        .map(|e| e.path())
                                        .collect()
                                })
                                .unwrap_or_default();
                        subs.sort_by(|a, b| {
                            a.file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .to_lowercase()
                                .cmp(
                                    &b.file_name()
                                        .unwrap_or_default()
                                        .to_string_lossy()
                                        .to_lowercase(),
                                )
                        });
                        let mut added = 0usize;
                        for sub in subs {
                            let value =
                                sub.to_string_lossy().into_owned();
                            // The ancestor-chain child is already in
                            // the tree; never duplicate a value.
                            if (*app)
                                .tree_items
                                .iter()
                                .any(|v| v.eq_ignore_ascii_case(&value))
                            {
                                continue;
                            }
                            let label = sub
                                .file_name()
                                .map(|n| {
                                    n.to_string_lossy().into_owned()
                                })
                                .unwrap_or_else(|| value.clone());
                            let mut text = wide(&label);
                            let new_idx = (*app).tree_items.len();
                            let insert = TvInsertStructW {
                                h_parent: parent_h,
                                h_insert_after: -0x0FFFFisize, // TVI_LAST
                                item: TvItemW {
                                    mask: TVIF_TEXT
                                        | TVIF_IMAGE
                                        | TVIF_SELECTEDIMAGE
                                        | TVIF_PARAM
                                        | TVIF_CHILDREN,
                                    psz_text: PWSTR(text.as_mut_ptr()),
                                    i_image: folder_icon,
                                    i_selected_image: folder_icon,
                                    c_children: 1,
                                    l_param: new_idx as isize,
                                    ..Default::default()
                                },
                            };
                            let h = send(
                                (*app).tree,
                                TVM_INSERTITEMW,
                                0,
                                &insert as *const TvInsertStructW
                                    as isize,
                            );
                            (*app).tree_items.push(value);
                            (*app).tree_handles.push(h);
                            added += 1;
                        }
                        if added == 0 {
                            // No subfolders (beyond the chain child):
                            // drop the expand button claim. Only when
                            // the node truly has no tree children.
                            let has_child = send(
                                (*app).tree,
                                TVM_GETNEXTITEM,
                                0x0004, // TVGN_CHILD
                                parent_h,
                            ) != 0;
                            if !has_child {
                                let item = TvItemW {
                                    mask: TVIF_CHILDREN,
                                    h_item: parent_h,
                                    c_children: 0,
                                    ..Default::default()
                                };
                                send(
                                    (*app).tree,
                                    TVM_SETITEMW,
                                    0,
                                    &item as *const TvItemW as isize,
                                );
                            }
                        }
                    }
                }
            }
            return 0;
        }
        // Folder tree selection navigates (syncs list).
        if hdr.hwndFrom == (*app).tree && hdr.code == TVN_SELCHANGEDW {
            if (*app).notify_suppress == 0 {
                let nmtv = &*(lparam as *const NmTreeViewW);
                let idx = nmtv.item_new.l_param;
                if idx >= 0 {
                    tree_navigate(app, idx as usize);
                }
            }
            return 0;
        }
        if hdr.hwndFrom == (*app).list {
            match hdr.code {
                LVN_COLUMNCLICK => {
                    let nmlv = &*(lparam as *const NMLISTVIEW);
                    let col = nmlv.iSubItem.max(0) as usize;
                    if col == (*app).sort_col {
                        (*app).sort_asc = !(*app).sort_asc;
                    } else {
                        (*app).sort_col = col.min(9);
                        (*app).sort_asc = true;
                    }
                    extra_set(&[
                        ("sort_col", &(*app).sort_col.to_string()),
                        ("sort_asc", if (*app).sort_asc { "1" } else { "0" }),
                    ]);
                    (*app).update_sort_arrow();
                    (*app).refresh_rows();
                }
                LVN_ITEMCHANGED => {
                    if (*app).notify_suppress == 0 {
                        (*app).update_status();
                        (*app).update_enablement();
                    }
                }
                LVN_BEGINDRAG => drag_out(app),
                NM_DBLCLK | NM_RETURN => {
                    let nma = &*(lparam as *const NMITEMACTIVATE);
                    activate_row(app, nma.iItem);
                }
                _ => {}
            }
        }
        0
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
        if (*app).archive.is_none() {
            let path = row.disk_path();
            if row.info.is_dir {
                (*app).last_dir = path;
                (*app).refresh_rows();
            } else if is_archive_path(&path) {
                open_archive(app, path);
            } else {
                let _ = shell_open((*app).hwnd, "open", &path);
            }
            return;
        }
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

fn go_root(app: *mut App) {
    unsafe {
        if (*app).archive.is_some() {
            (*app).current_dir.clear();
            (*app).flat = false;
            (*app).refresh_rows();
        } else {
            let mut root = (*app).last_dir.clone();
            while let Some(p) = root.parent().map(|p| p.to_path_buf()) {
                root = p;
            }
            (*app).last_dir = root;
            (*app).refresh_rows();
        }
    }
}
fn nav_go(app: *mut App, delta: i32) {
    unsafe {
        let pos = (*app).nav_pos as i32 + delta;
        if pos < 0 || pos as usize >= (*app).nav_history.len() {
            return;
        }
        let (archive, dir) = (&(*app).nav_history)[pos as usize].clone();
        (*app).nav_pos = pos as usize;
        (*app).nav_suppress = true;
        match archive {
            Some(path) => {
                if (*app).archive.as_ref() == Some(&path) {
                    (*app).current_dir = dir;
                    (*app).flat = false;
                    (*app).refresh_rows();
                } else {
                    open_archive(app, path);
                    (*app).current_dir = dir;
                    (*app).flat = false;
                    (*app).refresh_rows();
                }
            }
            None => {
                (*app).archive = None;
                (*app).entries.clear();
                (*app).current_dir.clear();
                (*app).last_dir = path_from_storage(&dir);
                (*app).refresh_rows();
            }
        }
        (*app).nav_suppress = false;
    }
}
/// Shift+Del: permanent delete. Inside an archive delete is already
/// permanent; on disk it bypasses any recycle-bin path.
fn do_delete_permanent(app: *mut App) {
    unsafe {
        if (*app).archive.is_some() {
            do_delete(app);
            return;
        }
        let rows = (*app).selected_rows();
        let paths: Vec<PathBuf> = rows
            .iter()
            .filter(|r| r.display != "..")
            .map(|r| r.disk_path())
            .collect();
        if paths.is_empty() {
            return;
        }
        if !confirm(
            (*app).hwnd,
            &format!(
                "Permanently delete {} item(s)? This cannot be undone.",
                paths.len()
            ),
        ) {
            return;
        }
        for p in &paths {
            let r = if p.is_dir() {
                std::fs::remove_dir_all(p)
            } else {
                std::fs::remove_file(p)
            };
            if let Err(e) = r {
                err_box((*app).hwnd, &format!("Cannot delete {}: {e}", p.display()));
            }
        }
        (*app).refresh_rows();
    }
}
fn go_up(app: *mut App) {
    unsafe {
        if (*app).archive.is_none() {
            if let Some(p) = (*app).last_dir.parent().map(|p| p.to_path_buf()) {
                (*app).last_dir = p;
                (*app).refresh_rows();
            }
            return;
        }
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
    // Shortcut handling runs operations; contain panics here too.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        pre_translate_inner(app, msg)
    }))
    .unwrap_or(false)
}

fn pre_translate_inner(app: *mut App, msg: &MSG) -> bool {
    if app.is_null() {
        return false;
    }
    unsafe {
        if (*app).closing || (*app).modal_depth > 0 {
            return false;
        }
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
        // Combo edit child holds focus, not the combo itself.
        let in_address = focus == (*app).address
            || GetAncestor(focus, windows::Win32::UI::WindowsAndMessaging::GET_ANCESTOR_FLAGS(1))
                == (*app).address;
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
                VK_TAB => {
                    // Address -> tree (if shown) -> list.
                    if (*app).tree_mode != 0 {
                        set_focus((*app).tree);
                    } else {
                        set_focus((*app).list);
                    }
                    return true;
                }
                _ => return false, // normal edit keys incl. Ctrl+C/V/A
            }
        }
        // MENUACC / LISTACC / FILEACC via the shared table. Alt
        // mnemonics not in the table fall through to the menu bar.
        if let Some(accel) = crate::mainui::accelerator(vk, ctrl, alt, shift) {
            use crate::mainui::Accel::*;
            match accel {
                Cmd(c) => handle_command(app, cmd_id(c), 0, HWND::default()),
                Open => handle_command(app, cmd::OPEN, 0, HWND::default()),
                ChangeDrive => {
                    handle_command(app, cmd::CHANGE_DRIVE, 0, HWND::default())
                }
                SetPassword => {
                    handle_command(app, cmd::SET_PASSWORD, 0, HWND::default())
                }
                Settings => handle_command(app, cmd::SETTINGS, 0, HWND::default()),
                FlatView => handle_command(app, cmd::FLAT_VIEW, 0, HWND::default()),
                ViewLog => handle_command(app, cmd::VIEW_LOG, 0, HWND::default()),
                FavAdd => handle_command(app, cmd::FAV_ADD, 0, HWND::default()),
                TreeToggle => {
                    // Ctrl+T toggles the tree for the current mode.
                    let mode = if (*app).has_archive() { 2 } else { 1 };
                    set_tree_mode(app, mode);
                }
                EncodingCycle => {
                    let current =
                        extra_get("name_encoding").unwrap_or_else(|| "auto".into());
                    let next = match current.as_str() {
                        "auto" => "utf8",
                        "utf8" => "cp1252",
                        "cp1252" => "cp1256",
                        _ => "auto",
                    };
                    set_encoding(app, next);
                }
                Exit => handle_command(app, cmd::EXIT, 0, HWND::default()),
                DeletePermanent => do_delete_permanent(app),
                Parent => go_up(app),
                EnterFolder => activate_row(app, -1),
                Root => go_root(app),
                HistoryBack => nav_go(app, -1),
                HistoryForward => nav_go(app, 1),
                Favorite(i) => {
                    if let Some(fav) = (&(*app).favorites).get(i).cloned() {
                        open_favorite(app, &fav);
                    }
                }
                TabCycle => {
                    // List -> address -> tree -> list (FILEACC 421).
                    let order = [(*app).list, (*app).address, (*app).tree];
                    let cur = order
                        .iter()
                        .position(|&h| {
                            h == focus
                                || GetAncestor(
                                    focus,
                                    windows::Win32::UI::WindowsAndMessaging::GET_ANCESTOR_FLAGS(1),
                                ) == h
                        })
                        .unwrap_or(0);
                    for step in 1..=3 {
                        let next = order[(cur + step) % 3];
                        if next == (*app).tree && (*app).tree_mode == 0 {
                            continue;
                        }
                        set_focus(next);
                        break;
                    }
                }
            }
            return true;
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
                VK_F2 => {
                    do_rename(app);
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
        let _ = shift;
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
            // Require a path boundary after the archive name so
            // "a.zip2\..." is not treated as inside "a.zip".
            let rest_opt = text.strip_prefix(&archive_str).filter(|rest| {
                rest.is_empty() || rest.starts_with('\\') || rest.starts_with('/')
            });
            if let Some(rest) = rest_opt {
                let rest = rest.trim_start_matches('\\').replace('\\', "/");
                if rest.is_empty() {
                    (*app).push_address(&text);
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
                    (*app).push_address(&text);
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
            (*app).push_address(&text);
            open_archive(app, path);
            set_focus((*app).list);
        } else if path.is_dir() {
            (*app).push_address(&text);
            (*app).archive = None;
            (*app).entries.clear();
            (*app).last_dir = path;
            (*app).refresh_rows();
            set_focus((*app).list);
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
                            | "tbz2" | "tbz" | "txz" | "tzst"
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
    /// Word-wrapping label for dynamic multi-line text (no
    /// ellipsis, no mnemonic parsing: & stays literal).
    WrapLabel,
    CenterLabel,
    RightLabel,
    Progress,
    Group,
    Edit { password: bool, multiline: bool, readonly: bool },
    Check,
    Radio { first: bool },
    Combo(Vec<String>),
    /// Editable dropdown with history items (CBS_DROPDOWN, not
    /// DROPDOWNLIST): free text plus history, result via text.
    EditCombo { items: Vec<String>, password: bool },
    ListBox { multi: bool },
    Button,
    DefButton,
    Bitmap(HBITMAP),
    Etched,
    /// msctls_updown32 spin buddy for the edit with id `buddy`
    /// (INFOOPT recovery percent / volumes).
    UpDown { buddy: i32, min: i32, max: i32 },
    /// msctls_updown32 buddy spin for the preceding edit control.
    Spin,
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
    /// Multiline edit without word wrap (horizontal scroll instead):
    /// comment/viewer word-wrap settings off.
    no_wrap: bool,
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
        no_wrap: false,
    }
}
const ALWAYS: usize = usize::MAX;
fn label(tab: usize, x: i32, y: i32, w: i32, text: &str) -> Ctl {
    ctl(0, tab, CtlKind::Label, x, y, w, 8, text)
}
fn group(tab: usize, x: i32, y: i32, w: i32, h: i32, text: &str) -> Ctl {
    ctl(0, tab, CtlKind::Group, x, y, w, h, text)
}
fn spin(tab: usize, x: i32, y: i32) -> Ctl {
    // Template updown size 11x13 DU.
    ctl(0, tab, CtlKind::Spin, x, y, 11, 13, "")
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
        // Template edit height is 12 DU (was 13, rows sat tall).
        12,
        "",
    )
}
fn check(id: i32, tab: usize, x: i32, y: i32, w: i32, text: &str) -> Ctl {
    ctl(id, tab, CtlKind::Check, x, y, w, 12, text)
}
fn radio(id: i32, tab: usize, x: i32, y: i32, w: i32, text: &str, first: bool) -> Ctl {
    ctl(id, tab, CtlKind::Radio { first }, x, y, w, 12, text)
}
fn button(id: i32, tab: usize, x: i32, y: i32, w: i32, text: &str) -> Ctl {
    ctl(id, tab, CtlKind::Button, x, y, w, 14, text)
}
fn combo(id: i32, tab: usize, x: i32, y: i32, w: i32, items: &[&str]) -> Ctl {
    combo_h(id, tab, x, y, w, 60, items)
}
/// Combo with the template dropdown height (cy in the original
/// templates is the dropped-list height, 62-166 DU).
fn combo_h(id: i32, tab: usize, x: i32, y: i32, w: i32, h: i32, items: &[&str]) -> Ctl {
    ctl(
        id,
        tab,
        CtlKind::Combo(items.iter().map(|s| s.to_string()).collect()),
        x,
        y,
        w,
        h,
        "",
    )
}
fn edit_combo(
    id: i32,
    tab: usize,
    x: i32,
    y: i32,
    w: i32,
    items: Vec<String>,
    password: bool,
) -> Ctl {
    edit_combo_h(id, tab, x, y, w, 60, items, password)
}
/// Editable combo with template dropdown-list height.
#[allow(clippy::too_many_arguments)]
fn edit_combo_h(
    id: i32,
    tab: usize,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    items: Vec<String>,
    password: bool,
) -> Ctl {
    ctl(
        id,
        tab,
        CtlKind::EditCombo { items, password },
        x,
        y,
        w,
        h,
        "",
    )
}
/// Right-aligned value label (INFO/INFOFILE rows, SS_RIGHT +
/// SS_NOPREFIX so dynamic values may contain '&').
fn value_label(tab: usize, x: i32, y: i32, w: i32, text: &str) -> Ctl {
    ctl(0, tab, CtlKind::RightLabel, x, y, w, 8, text)
}
fn updown(id: i32, tab: usize, x: i32, y: i32, buddy: i32, min: i32, max: i32) -> Ctl {
    ctl(id, tab, CtlKind::UpDown { buddy, min, max }, x, y, 11, 13, "")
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
    /// Full-width OK/Cancel/Help row (64 DU each) instead of right-aligned.
    wide_buttons: bool,
    /// No automatic OK/Cancel row; spec controls carry all buttons.
    no_buttons: bool,
    /// Resizable frame with anchored/stretching controls (progress).
    resizable: bool,
    /// Checked when OK is pressed; returning false keeps the dialog
    /// open (the validator shows its own message).
    validate: Option<Box<dyn FnMut(&DlgCtx) -> bool>>,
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
            wide_buttons: false,
            no_buttons: false,
            resizable: false,
            validate: None,
        }
    }
}
#[derive(Default, Clone)]
struct DlgResult {
    text: HashMap<i32, String>,
    checked: HashMap<i32, bool>,
    combo: HashMap<i32, usize>,
    list_sel: HashMap<i32, Vec<usize>>,
    /// Initial progress-bar positions, percent (INFOFILE prognosis).
    progress: HashMap<i32, u32>,
    /// Tab page showing when OK was pressed (Settings last-used page).
    tab: usize,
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
            let count = (count as usize).min(100_000);
            let mut buf = vec![-1i32; count];
            let got = send(*h, LB_GETSELITEMS, count, buf.as_mut_ptr() as isize);
            let got = if got < 0 {
                0
            } else {
                (got as usize).min(count)
            };
            buf.truncate(got);
            buf.into_iter()
                .filter(|i| *i >= 0)
                .map(|i| i as usize)
                .collect()
        } else {
            let cur = send(*h, LB_GETCURSEL, 0, 0);
            if cur >= 0 {
                vec![cur as usize]
            } else {
                Vec::new()
            }
        }
    }
    /// Listbox item text sized by LB_GETTEXTLEN first: LB_GETTEXT has
    /// no length parameter and would overflow a fixed buffer.
    fn list_text(&self, id: i32, index: usize) -> Option<String> {
        let h = self.controls.get(&id)?;
        let len = send(*h, LB_GETTEXTLEN, index, 0);
        if len < 0 || len > 65536 {
            return None;
        }
        let mut buf = vec![0u16; len as usize + 1];
        let n = send(*h, LB_GETTEXT, index, buf.as_mut_ptr() as isize);
        if n < 0 {
            None
        } else {
            Some(from_wide(&buf[..(n as usize).min(buf.len())]))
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
    fn set_progress(&self, id: i32, percent: u32) {
        if let Some(h) = self.controls.get(&id) {
            send(*h, 0x0402, percent.min(100) as usize, 0); // PBM_SETPOS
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
    /// Base DU rects for resizable-dialog anchoring.
    control_rects: Vec<(HWND, i32, i32, i32, i32)>,
    initial: DlgResult,
    initial_lists: HashMap<i32, Vec<String>>,
    result: Option<DlgResult>,
    done: bool,
    callback: Option<Box<dyn FnMut(&DlgCtx, i32) -> DlgAction>>,
    /// True while a callback/validator runs (it may open a nested
    /// modal); commands for this dialog are ignored meanwhile so the
    /// parent cannot be confirmed concurrently with the nested dialog.
    in_callback: bool,
    worker_cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    worker_result:
        std::sync::Arc<std::sync::Mutex<Option<Result<String, String>>>>,
    worker_done: bool,
    worker_tid: std::sync::Arc<std::sync::Mutex<u32>>,
    worker_paused: bool,
    worker_start: std::time::Instant,
}

fn run_dialog(
    owner: HWND,
    spec: DlgSpec,
    initial: DlgResult,
    initial_lists: HashMap<i32, Vec<String>>,
    callback: Option<Box<dyn FnMut(&DlgCtx, i32) -> DlgAction>>,
) -> Option<DlgResult> {
    run_dialog_inner(owner, spec, initial, initial_lists, callback, None).0
}

/// Settings > Interface "Taskbar progress bar": mirror the
/// progress dialog percent onto the taskbar button via
/// ITaskbarList3. `pct` None = indeterminate, Some(0..=100) =
/// determinate; clearing is taskbar_progress_clear. No-op when
/// the setting is off or COM creation fails (old shell).
fn taskbar_progress(hwnd: HWND, pct: Option<u32>) {
    if hwnd.is_invalid() || !setting_flag("taskbar_progress_bar") {
        return;
    }
    thread_local! {
        static TASKBAR: std::cell::RefCell<Option<ITaskbarList3>> =
            const { std::cell::RefCell::new(None) };
    }
    TASKBAR.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = unsafe {
                CoCreateInstance(&TaskbarList, None, CLSCTX_INPROC_SERVER).ok()
            };
        }
        if let Some(tb) = slot.as_ref() {
            unsafe {
                match pct {
                    Some(p) => {
                        let _ = tb.SetProgressState(hwnd, TBPF_NORMAL);
                        let _ = tb.SetProgressValue(hwnd, p.min(100) as u64, 100);
                    }
                    None => {
                        let _ = tb.SetProgressState(hwnd, TBPF_INDETERMINATE);
                    }
                }
            }
        }
    });
}

fn taskbar_progress_clear(hwnd: HWND) {
    if hwnd.is_invalid() || !setting_flag("taskbar_progress_bar") {
        return;
    }
    if let Ok(tb) =
        unsafe { CoCreateInstance::<_, ITaskbarList3>(&TaskbarList, None, CLSCTX_INPROC_SERVER) }
    {
        unsafe {
            let _ = tb.SetProgressState(hwnd, TBPF_NOPROGRESS);
        }
    }
}

/// The window whose taskbar button carries progress: the
/// dialog's owner when there is one (main window), else the
/// progress dialog itself (shell dialog-only actions).
fn taskbar_target(dialog: HWND) -> HWND {
    #[link(name = "user32")]
    extern "system" {
        fn GetWindow(hwnd: HWND, cmd: u32) -> HWND;
    }
    let owner = unsafe { GetWindow(dialog, 4) }; // GW_OWNER
    if owner.is_invalid() {
        dialog
    } else {
        owner
    }
}

/// Run a long operation on a worker thread behind a modal progress
/// dialog, so the UI thread never blocks inside the operation and no
/// second operation can start concurrently. Cancel sets the flag the
/// work closure receives; work that cannot check it (crate calls)
/// runs to completion with the dialog showing "Cancelling...", and
/// its result is then discarded. Returns None when cancelled.
fn run_worker(
    owner: HWND,
    title: &str,
    work: impl FnOnce(&std::sync::atomic::AtomicBool) -> Result<String, String>
        + Send
        + 'static,
) -> Option<Result<String, String>> {
    // Progress resource layout 202x149 DU.
    let mut spec = DlgSpec::new(title, 202, 149);
    spec.no_buttons = true;
    spec.resizable = true;
    spec.controls = vec![
        group(ALWAYS, 6, 3, 190, 46, ""),
        // Escape &: Label parses mnemonics, title is a filename.
        ctl(9003, ALWAYS, CtlKind::Label, 10, 9, 182, 8, &title.replace('&', "&&")),
        ctl(9004, ALWAYS, CtlKind::Label, 10, 17, 182, 8, "working"),
        ctl(9005, ALWAYS, CtlKind::Label, 10, 26, 153, 8, ""),
        ctl(9006, ALWAYS, CtlKind::RightLabel, 166, 26, 25, 8, "--%"),
        ctl(9007, ALWAYS, CtlKind::Progress, 10, 36, 182, 8, ""),
        group(ALWAYS, 6, 51, 190, 60, ""),
        label(ALWAYS, 10, 57, 130, "Elapsed time"),
        ctl(9008, ALWAYS, CtlKind::RightLabel, 142, 57, 50, 8, "00:00:00"),
        label(ALWAYS, 10, 66, 130, "Time left"),
        ctl(9009, ALWAYS, CtlKind::RightLabel, 142, 66, 50, 8, "--:--:--"),
        ctl(0, ALWAYS, CtlKind::Etched, 7, 76, 189, 1, ""),
        label(ALWAYS, 10, 79, 153, "Compression ratio"),
        ctl(9010, ALWAYS, CtlKind::RightLabel, 166, 79, 25, 8, "--%"),
        label(ALWAYS, 10, 88, 153, "Processed"),
        ctl(9011, ALWAYS, CtlKind::RightLabel, 166, 88, 25, 8, "--%"),
        ctl(9012, ALWAYS, CtlKind::Progress, 10, 98, 182, 8, ""),
        ctl(9013, ALWAYS, CtlKind::DefButton, 6, 115, 94, 14, "&Background"),
        button(9014, ALWAYS, 102, 115, 94, "&Pause"),
        button(IDCANCEL, ALWAYS, 6, 131, 94, "Cancel"),
        button(9015, ALWAYS, 102, 131, 46, "&Mode..."),
        button(9001, ALWAYS, 150, 131, 46, "Help"),
    ];
    // Fresh operation: clear stale cancel before the worker starts.
    crate::reset_cancel();
    crate::progress_begin(0, title);
    let (_, result) = run_dialog_inner(
        owner,
        spec,
        DlgResult::default(),
        HashMap::new(),
        None,
        Some(Box::new(work)),
    );
    // Dialog destroyed: clear the owner's taskbar progress
    // (a dialog-only action's own button died with it).
    taskbar_progress_clear(owner);
    crate::reset_cancel();
    // Settings > Interface "Enable sound": completion beep for
    // real operations, not for plain navigation.
    if matches!(result, Some(Ok(_)))
        && setting_flag("enable_sound")
        && crate::wizard_settings::sound_for_operation(title)
    {
        #[link(name = "user32")]
        extern "system" {
            fn MessageBeep(kind: u32) -> i32;
        }
        unsafe {
            let _ = MessageBeep(0); // MB_OK
        }
    }
    result
}

type WorkerFn =
    Box<dyn FnOnce(&std::sync::atomic::AtomicBool) -> Result<String, String> + Send>;

fn run_dialog_inner(
    owner: HWND,
    spec: DlgSpec,
    initial: DlgResult,
    initial_lists: HashMap<i32, Vec<String>>,
    callback: Option<Box<dyn FnMut(&DlgCtx, i32) -> DlgAction>>,
    worker: Option<WorkerFn>,
) -> (Option<DlgResult>, Option<Result<String, String>>) {
    unsafe {
        // Modal owner must be a live window; fall back to the main
        // window rather than parenting to a stale/recycled HWND.
        let owner = valid_owner(owner);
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
            control_rects: Vec::new(),
            initial,
            initial_lists,
            result: None,
            done: false,
            callback,
            in_callback: false,
            worker_cancel: worker.as_ref().map(|_| {
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))
            }),
            worker_result: std::sync::Arc::new(std::sync::Mutex::new(None)),
            worker_done: false,
            worker_tid: std::sync::Arc::new(std::sync::Mutex::new(0)),
            worker_paused: false,
            worker_start: std::time::Instant::now(),
        });
        let state_ptr = Box::into_raw(state);
        let class_w = wide(DLG_CLASS);
        let title_w = wide(&(*state_ptr).spec.title);
        // Spec size is client size; add caption/frame (original
        // dialogs have a caption bar, ours were frameless).
        let (mut w, mut h) = (
            du_x((*state_ptr).spec.w_du, dpi),
            du_y((*state_ptr).spec.h_du, dpi),
        );
        {
            #[link(name = "user32")]
            extern "system" {
                fn AdjustWindowRectExForDpi(
                    rc: *mut RECT,
                    style: u32,
                    menu: i32,
                    ex_style: u32,
                    dpi: u32,
                ) -> i32;
            }
            let mut rc = RECT { left: 0, top: 0, right: w, bottom: h };
            let style = 0x8000_0000u32 | 0x00C0_0000 | 0x0008_0000
                | if (*state_ptr).spec.resizable { 0x0004_0000 | 0x0002_0000 } else { 0 };
            if AdjustWindowRectExForDpi(&mut rc, style, 0, 0x0000_0001, dpi) != 0 {
                w = rc.right - rc.left;
                h = rc.bottom - rc.top;
            }
        }
        // Center over owner, or on the primary screen when there
        // is no owner (the SFX stub dialog).
        let (mut x, mut y) = (i32::MIN, i32::MIN);
        if !owner.is_invalid() {
            let mut rc = RECT::default();
            if GetWindowRect(owner, &mut rc).is_ok() {
                x = rc.left + ((rc.right - rc.left) - w) / 2;
                y = rc.top + ((rc.bottom - rc.top) - h) / 2;
            }
        } else {
            #[link(name = "user32")]
            extern "system" {
                fn GetSystemMetrics(index: i32) -> i32;
            }
            let sw = GetSystemMetrics(0); // SM_CXSCREEN
            let sh = GetSystemMetrics(1); // SM_CYSCREEN
            if sw > 0 && sh > 0 {
                x = (sw - w) / 2;
                y = (sh - h) / 2;
            }
        }
        let hwnd = CreateWindowExW(
            WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT,
            pcw(&class_w),
            pcw(&title_w),
            WINDOW_STYLE(
                WS_POPUP.0
                    | 0x00C0_0000 // WS_CAPTION
                    | WS_SYSMENU.0
                    // No WS_CLIPCHILDREN: parent erase must paint the
                    // uniform face under transparent controls.
                    | if (*state_ptr).spec.resizable {
                        0x0004_0000 | 0x0002_0000 // WS_THICKFRAME|WS_MINIMIZEBOX
                    } else {
                        0
                    },
            ),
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
                let state = Box::from_raw(state_ptr);
                if !state.font.is_invalid() {
                    let _ = DeleteObject(state.font);
                }
                return (None, worker.map(|_| Err("cannot create dialog".to_string())));
            }
        };
        (*state_ptr).hwnd = hwnd;
        apply_dark_chrome(hwnd);
        // Disable the owner only if it was enabled, and remember to
        // restore exactly that state: a nested dialog must not
        // re-enable its parent (or the main window) while an outer
        // modal is still up.
        let owner_was_enabled =
            !owner.is_invalid() && IsWindowEnabled(owner).as_bool();
        if owner_was_enabled {
            let _ = EnableWindow(owner, false);
        }
        let app = main_app();
        if !app.is_null() {
            (*app).modal_depth += 1;
        }
        MODAL_DEPTH_GLOBAL.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = UpdateWindow(hwnd);
        // Focus first edit/combo/list, else OK.
        let mut focused = false;
        for c in &(*state_ptr).spec.controls {
            if matches!(
                c.kind,
                CtlKind::Edit { .. }
                    | CtlKind::Combo(_)
                    | CtlKind::EditCombo { .. }
                    | CtlKind::ListBox { .. }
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
        // CI evidence: open a combo dropdown for the screenshot.
        if std::env::var_os("RUSTRAR_GUI_EVIDENCE").is_some() {
            if let Some(id) = std::env::var("RUSTRAR_EVIDENCE_DROPDOWN")
                .ok()
                .and_then(|v| v.parse::<i32>().ok())
            {
                if let Some(h) = (*state_ptr).controls.get(&id).copied() {
                    set_focus(h);
                    send(h, 0x014F, 1, 0); // CB_SHOWDROPDOWN
                }
            }
        }
        if let Some(work) = worker {
            let cancel = (*state_ptr)
                .worker_cancel
                .clone()
                .unwrap_or_else(|| {
                    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))
                });
            let result_slot = (*state_ptr).worker_result.clone();
            let tid_slot = (*state_ptr).worker_tid.clone();
            let dialog_hwnd = hwnd.0 as usize;
            // Elapsed timer + marquee bars (no core progress data yet).
            #[link(name = "user32")]
            extern "system" {
                fn SetTimer(hwnd: HWND, id: usize, ms: u32, proc: usize) -> usize;
            }
            let _ = SetTimer(hwnd, 77, 250, 0);
            for bar in [9007, 9012] {
                if let Some(h) = (*state_ptr).controls.get(&bar) {
                    send(*h, 0x0406, 0, 100); // PBM_SETRANGE32 0..100
                    send(*h, 0x0402, 0, 0); // PBM_SETPOS
                }
            }
            WORKER_ACTIVE_GLOBAL
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let spawned = std::thread::Builder::new()
                .name("rustrar-worker".into())
                .spawn(move || {
                    #[link(name = "kernel32")]
                    extern "system" {
                        fn GetCurrentThreadId() -> u32;
                    }
                    if let Ok(mut t) = tid_slot.lock() {
                        *t = unsafe { GetCurrentThreadId() };
                    }
                    let _ = OleInitialize(None);
                    let result = std::panic::catch_unwind(
                        std::panic::AssertUnwindSafe(|| {
                            // One worker run is one operation
                            // for the aggregate derivation
                            // budget, reset on this thread.
                            let _kdf_operation =
                                crate::KdfOperationGuard::begin();
                            work(&cancel)
                        }),
                    )
                    .unwrap_or_else(|_| Err("operation panicked".to_string()));
                    let cancelled =
                        cancel.load(std::sync::atomic::Ordering::SeqCst);
                    if let Ok(mut slot) = result_slot.lock() {
                        *slot = Some(if cancelled {
                            Err("Cancelled.".to_string())
                        } else {
                            result
                        });
                    }
                    // The worker count drops only once the
                    // result is stored: an elevation exit
                    // must never be offered over a worker
                    // that is still writing, even if its
                    // dialog loop already ended.
                    WORKER_ACTIVE_GLOBAL
                        .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    CoUninitialize();
                    let _ = PostMessageW(
                        HWND(dialog_hwnd as *mut c_void),
                        WM_APP_WORKER_DONE,
                        WPARAM(0),
                        LPARAM(0),
                    );
                });
            if let Err(e) = spawned {
                WORKER_ACTIVE_GLOBAL
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                if let Ok(mut slot) = (*state_ptr).worker_result.lock() {
                    *slot = Some(Err(format!("cannot start worker: {e}")));
                }
                (*state_ptr).worker_done = true;
                (*state_ptr).done = true;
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
        if !app.is_null() && (*app).modal_depth > 0 {
            (*app).modal_depth -= 1;
        }
        MODAL_DEPTH_GLOBAL.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        if owner_was_enabled && IsWindow(owner).as_bool() {
            let _ = EnableWindow(owner, true);
            let _ = SetForegroundWindow(owner);
        }
        // Take the result before destroying: WM_DESTROY must
        // not be able to turn an OK into a Cancel.
        let result = (*state_ptr).result.take();
        if IsWindow(hwnd).as_bool() {
            let _ = DestroyWindow(hwnd);
        }
        let state = Box::from_raw(state_ptr);
        if !state.font.is_invalid() {
            let _ = DeleteObject(state.font);
        }
        let worker_result = state
            .worker_result
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        // A cancelled worker reports as None so callers do not show an
        // error box for a user-requested cancel.
        let worker_result = match worker_result {
            Some(Err(e)) if e == "Cancelled." => None,
            other => other,
        };
        (result, worker_result)
    }
}

unsafe extern "system" fn dlg_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dlg_wndproc_inner(hwnd, msg, wparam, lparam)
    })) {
        Ok(r) => r,
        Err(_) => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn dlg_wndproc_inner(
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
        WM_DRAWITEM => {
            // Owner-drawn dark tab strip.
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DlgState;
            if !state.is_null() && lparam.0 != 0 && dark_theme() {
                let dis = &*(lparam.0 as *const DrawItemStruct);
                if dis.hwnd_item == (*state).tab_ctrl {
                    let selected = dis.item_state & 0x0001 != 0; // ODS_SELECTED
                    let pal = accent_palette_for(DARK_DLG, 0x00F0_F0F0);
                    let bg = if selected {
                        pal.map(|p| p.tint_strong).unwrap_or(DARK_CTL)
                    } else {
                        DARK_DLG
                    };
                    let _ = FillRect(
                        dis.hdc,
                        &dis.rc_item,
                        HBRUSH(solid_brush(bg) as *mut c_void),
                    );
                    if selected {
                        if let Some(p) = pal {
                            // Accent underline on the selected tab.
                            let strip = RECT {
                                left: dis.rc_item.left,
                                top: dis.rc_item.bottom - 2,
                                right: dis.rc_item.right,
                                bottom: dis.rc_item.bottom,
                            };
                            let _ = FillRect(
                                dis.hdc,
                                &strip,
                                HBRUSH(solid_brush(p.accent) as *mut c_void),
                            );
                        }
                    }
                    let title = (*state)
                        .spec
                        .tabs
                        .clone()
                        .get(dis.item_id as usize)
                        .copied();
                    if let Some(title) = title {
                        if !(*state).font.is_invalid() {
                            let _ = SelectObject(dis.hdc, (*state).font);
                        }
                        let _ = SetBkMode(dis.hdc, TRANSPARENT);
                        let _ = SetTextColor(dis.hdc, COLORREF(0x00F0_F0F0));
                        #[link(name = "user32")]
                        extern "system" {
                            fn DrawTextW(
                                hdc: HDC,
                                text: *const u16,
                                count: i32,
                                rc: *mut RECT,
                                format: u32,
                            ) -> i32;
                        }
                        let text = wide(title);
                        let mut rc = dis.rc_item;
                        // DT_CENTER | DT_VCENTER | DT_SINGLELINE
                        let _ = DrawTextW(dis.hdc, text.as_ptr(), -1, &mut rc, 0x0001 | 0x0004 | 0x0020);
                    }
                    return LRESULT(1);
                }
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
        WM_APP_WORKER_DONE => {
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DlgState;
            if !state.is_null() {
                (*state).worker_done = true;
                (*state).done = true;
            }
            LRESULT(0)
        }
        0x0113 => {
            // WM_TIMER: elapsed clock on progress dialog.
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DlgState;
            if !state.is_null() && (*state).worker_cancel.is_some() {
                let secs = (*state).worker_start.elapsed().as_secs();
                let text = format!(
                    "{:02}:{:02}:{:02}",
                    secs / 3600,
                    (secs / 60) % 60,
                    secs % 60
                );
                if let Some(h) = (*state).controls.get(&9008) {
                    set_text(*h, &text);
                }
                let p = crate::progress_snapshot();
                if !p.current.is_empty() {
                    if let Some(h) = (*state).controls.get(&9005) {
                        set_text(*h, &p.current.replace('&', "&&"));
                    }
                }
                if p.total > 0 {
                    let pct = crate::progress_percent(p.done, p.total);
                    taskbar_progress(taskbar_target(hwnd), Some(pct.min(100) as u32));
                    for bar in [9007, 9012] {
                        if let Some(h) = (*state).controls.get(&bar) {
                            send(*h, 0x0402, pct as usize, 0);
                        }
                    }
                    // 9006/9011 processed %, 9010 compression
                    // ratio (packed/processed, --% until known).
                    let ratio = crate::progress_ratio(p.packed, p.done)
                        .map(|r| format!("{r}%"))
                        .unwrap_or_else(|| "--%".to_string());
                    for (id, val) in [
                        (9006, format!("{pct}%")),
                        (9010, ratio),
                        (9011, format!("{pct}%")),
                    ] {
                        if let Some(h) = (*state).controls.get(&id) {
                            set_text(*h, &val);
                        }
                    }
                    if p.done > 0 && secs > 0 {
                        let left = secs.saturating_mul(p.total - p.done.min(p.total)) / p.done.max(1);
                        if let Some(h) = (*state).controls.get(&9009) {
                            set_text(*h, &format!("{:02}:{:02}:{:02}", left / 3600, (left / 60) % 60, left % 60));
                        }
                    }
                } else {
                    taskbar_progress(taskbar_target(hwnd), None);
                }
            }
            LRESULT(0)
        }
        0x0005 => {
            // WM_SIZE: anchored layout for resizable dialogs.
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DlgState;
            if !state.is_null() && (*state).spec.resizable {
                let dpi = (*state).dpi;
                let cw = (lparam.0 & 0xFFFF) as i32;
                let ch = ((lparam.0 >> 16) & 0xFFFF) as i32;
                // Delta from base size, in dialog units.
                let dx = (cw - du_x((*state).spec.w_du, dpi)) * 4 * 96
                    / (7 * dpi.max(1) as i32);
                let dy = (ch - du_y((*state).spec.h_du, dpi)) * 96
                    / (2 * dpi.max(1) as i32);
                let (bw, bh) = ((*state).spec.w_du, (*state).spec.h_du);
                for (child, x, y, w, h) in (*state).control_rects.clone() {
                    let (mut nx, mut ny, mut nw, mut nh) = (x, y, w, h);
                    if x <= 12 && x + w >= bw - 12 {
                        nw = (w + dx).max(10); // stretch full-width
                    } else if x > bw / 2 {
                        nx = x + dx; // right-anchored
                    }
                    if y + h >= bh - 40 {
                        ny = y + dy; // bottom-anchored buttons
                    } else if y <= 60 && y + h >= bh - 60 {
                        nh = (h + dy).max(8); // stretch groupboxes
                    }
                    let _ = MoveWindow(
                        child,
                        du_x(nx, dpi),
                        du_y(ny, dpi),
                        du_x(nw, dpi),
                        du_y(nh, dpi),
                        true,
                    );
                }
                let _ = InvalidateRect(hwnd, None, true);
            }
            LRESULT(0)
        }
        0x0024 => {
            // WM_GETMINMAXINFO: resizable dialogs keep base minimum.
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DlgState;
            if !state.is_null() && (*state).spec.resizable && lparam.0 != 0 {
                #[repr(C)]
                struct MinMax {
                    reserved: [i32; 2],
                    max_size: [i32; 2],
                    max_pos: [i32; 2],
                    min_track: [i32; 2],
                    max_track: [i32; 2],
                }
                let mmi = &mut *(lparam.0 as *mut MinMax);
                mmi.min_track = [
                    du_x((*state).spec.w_du, (*state).dpi),
                    du_y((*state).spec.h_du, (*state).dpi),
                ];
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DlgState;
            if !state.is_null() {
                if (*state).worker_cancel.is_some() && !(*state).worker_done {
                    // Worker still running: request cancel and wait for
                    // it; never detach it against a closing dialog.
                    dlg_request_cancel(state);
                } else {
                    (*state).result = None;
                    (*state).done = true;
                }
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            // Never clear result here: run_dialog_inner destroys
            // the window after OK and then reads the result.
            // Clearing it made every dialog OK act as Cancel
            // (Add dialog OK did nothing).
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DlgState;
            if !state.is_null() {
                (*state).done = true;
            }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            LRESULT(0)
        }
        WM_ERASEBKGND => {
            let hdc = HDC(wparam.0 as *mut c_void);
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DlgState;
            let tabbed = !state.is_null() && !(*state).spec.tabs.is_empty();
            FillRect(
                hdc,
                &rc,
                HBRUSH(solid_brush(dlg_face(tabbed)) as *mut c_void),
            );
            LRESULT(1)
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORDLG | WM_CTLCOLORBTN | WM_CTLCOLOREDIT
        | WM_CTLCOLORLISTBOX | WM_CTLCOLORSCROLLBAR => {
            let hdc = HDC(wparam.0 as *mut c_void);
            // Solid uniform face, never NULL_BRUSH/transparent:
            // transparent controls over clipped parent erase showed
            // stale white (Find label) and grey bands (checks/radios
            // on the #F9 tab page, labels in groupboxes).
            let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DlgState;
            let tabbed = !state.is_null() && !(*state).spec.tabs.is_empty();
            let edit_face = matches!(msg, WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX);
            let bg = if edit_face {
                if dark_theme() { DARK_CTL } else { 0x00FF_FFFF }
            } else {
                dlg_face(tabbed)
            };
            let ctl_enabled = IsWindowEnabled(HWND(lparam.0 as *mut c_void)).as_bool();
            SetTextColor(
                hdc,
                COLORREF(if !ctl_enabled {
                    if dark_theme() {
                        0x0080_8080
                    } else {
                        GetSysColor(COLOR_GRAYTEXT)
                    }
                } else if dark_theme() {
                    0x00F0_F0F0
                } else {
                    GetSysColor(COLOR_WINDOWTEXT)
                }),
            );
            SetBkColor(hdc, COLORREF(bg));
            LRESULT(solid_brush(bg))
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
        if has_tabs && !dark_theme() {
            // Dialog background = tab page texture, same face the
            // controls paint, instead of BTNFACE around a #F9 page.
            #[link(name = "uxtheme")]
            extern "system" {
                fn EnableThemeDialogTexture(hwnd: HWND, flags: u32) -> i32;
            }
            let _ = EnableThemeDialogTexture(hwnd, 0x0000_0006); // ETDT_ENABLETAB
        }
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
                WS_CHILD.0
                    | WS_VISIBLE.0
                    | WS_TABSTOP.0
                    | WS_CLIPCHILDREN.0
                    | if dark_theme() { TCS_OWNERDRAWFIXED } else { 0 },
                WINDOW_EX_STYLE::default(),
                9000,
                font,
            );
            (*state).tab_ctrl = tab;
            if dark_theme() && !tab.is_invalid() {
                // The tab control has no dark theme: its page paints
                // white under every control. In dark it is only the
                // strip (owner-drawn below, dark erase subclass);
                // the dialog face paints the page area.
                let orig = SetWindowLongPtrW(
                    tab,
                    GWLP_WNDPROC,
                    tab_subclass_proc as *const () as isize,
                );
                if orig != 0 {
                    ORIG_TAB_PROC.store(orig, std::sync::atomic::Ordering::Relaxed);
                }
            }
            let w = du_x((*state).spec.w_du - 8, dpi);
            let h = if dark_theme() {
                du_y(21, dpi)
            } else {
                du_y((*state).spec.h_du - 26, dpi)
            };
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
        // Content origin: below the tab strip when shown. Hidden-tab
        // pages (Wizard) use literal template coordinates, origin 0.
        let origin_y = if tab_h_du > 0 {
            22
        } else if has_tabs {
            0
        } else {
            4
        };
        let controls = (*state).spec.controls.clone();
        for c in &controls {
            let class: &str = match &c.kind {
                CtlKind::Label
                | CtlKind::WrapLabel
                | CtlKind::CenterLabel
                | CtlKind::RightLabel
                | CtlKind::Bitmap(_)
                | CtlKind::Etched => "STATIC",
                CtlKind::Progress => "msctls_progress32",
                CtlKind::Group
                | CtlKind::Check
                | CtlKind::Radio { .. }
                | CtlKind::Button
                | CtlKind::DefButton => "BUTTON",
                CtlKind::Edit { .. } => "EDIT",
                CtlKind::Combo(_) | CtlKind::EditCombo { .. } => "COMBOBOX",
                CtlKind::ListBox { .. } => "LISTBOX",
                CtlKind::UpDown { .. } | CtlKind::Spin => "msctls_updown32",
            };
            let mut style = WS_CHILD.0 | WS_VISIBLE.0;
            let mut ex = WINDOW_EX_STYLE::default();
            match &c.kind {
                // SS_ENDELLIPSIS, no SS_NOPREFIX: label texts carry
                // &mnemonics ("&Archive name"); NOPREFIX showed the
                // ampersand literally. Center/Right keep NOPREFIX
                // because their text is dynamic (filenames with &).
                CtlKind::Label => style |= SS_LEFT | 0x8000,
                CtlKind::WrapLabel => style |= SS_LEFT | 0x0080, // SS_NOPREFIX, wraps
                CtlKind::CenterLabel => style |= SS_CENTER | 0x0080,
                CtlKind::RightLabel => style |= 0x0002 | 0x0080, // SS_RIGHT
                CtlKind::Progress => style |= 0x0001, // PBS_SMOOTH determinate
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
                CtlKind::DefButton => style |= BS_DEFPUSHBUTTON | WS_TABSTOP.0,
                CtlKind::Edit {
                    password,
                    multiline,
                    readonly,
                } => {
                    // Themed border only; CLIENTEDGE drew sunken classic frame.
                    style |= WS_TABSTOP.0 | WS_BORDER.0;
                    if *multiline {
                        style |= ES_MULTILINE | ES_WANTRETURN | ES_AUTOVSCROLL | WS_VSCROLL.0;
                        if c.no_wrap {
                            // Word wrap off: long lines scroll
                            // horizontally instead of wrapping.
                            style |= ES_AUTOHSCROLL | 0x0010_0000; // WS_HSCROLL
                        }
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
                CtlKind::EditCombo { password, .. } => {
                    // CBS_DROPDOWN (0x2) editable + autohscroll.
                    style |= 0x0002 | CBS_HASSTRINGS | WS_TABSTOP.0 | WS_VSCROLL.0 | ES_AUTOHSCROLL;
                    if *password {
                        style |= ES_PASSWORD;
                    }
                }
                CtlKind::ListBox { multi } => {
                    style |= LBS_NOTIFY | LBS_HASSTRINGS | WS_TABSTOP.0 | WS_BORDER.0 | WS_VSCROLL.0;
                    if *multi {
                        style |= LBS_EXTENDEDSEL;
                    }
                }
                CtlKind::UpDown { .. } => {
                    // UDS_SETBUDDYINT | UDS_ALIGNRIGHT | UDS_ARROWKEYS
                    // | UDS_NOTHOUSANDS
                    style |= 0x0002 | 0x0004 | 0x0020 | 0x0080;
                }
                CtlKind::Spin => {
                    // UDS_ALIGNRIGHT|SETBUDDYINT|ARROWKEYS|AUTOBUDDY:
                    // buddy is the previous control (the edit).
                    style |= 0x0004 | 0x0002 | 0x0020 | 0x0010;
                }
            }
            let child = create_child_str(hwnd, class, &c.text, style, ex, c.id, font);
            if child.is_invalid() {
                continue;
            }
            if matches!(c.kind, CtlKind::Group) {
                // Themed groupbox paints a white-ish interior unlike
                // dialog/tab face; unthemed interior is transparent
                // over the uniform face, border+caption remain.
                #[link(name = "uxtheme")]
                extern "system" {
                    fn SetWindowTheme(hwnd: HWND, a: *const u16, b: *const u16) -> i32;
                }
                let empty = wide("");
                let _ = SetWindowTheme(child, empty.as_ptr(), empty.as_ptr());
            }
            if matches!(c.kind, CtlKind::Progress) {
                // Settings > Interface "Windows progress bars":
                // on (default) = native Win32 themed bar, default
                // theme (DarkMode_Explorer fill is invisible);
                // off = our own flat rounded paint via subclass.
                send(child, 0x0410, 1, 0); // PBM_SETSTATE PBST_NORMAL
                send(child, 0x0406, 0, 100); // PBM_SETRANGE32 0..100
                if !setting_flag("windows_progress_bars") {
                    let orig = SetWindowLongPtrW(
                        child,
                        GWLP_WNDPROC,
                        progress_subclass_proc as *const () as isize,
                    );
                    if orig != 0
                        && ORIG_PROGRESS_PROC
                            .load(std::sync::atomic::Ordering::Relaxed)
                            == 0
                    {
                        ORIG_PROGRESS_PROC
                            .store(orig, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
            let x = du_x(c.x, dpi);
            let y = du_y(c.y + if c.tab == ALWAYS { 0 } else { origin_y }, dpi);
            // Never let a control spill past the dialog right edge
            // (page layouts authored wider than the sheet).
            let max_w = ((*state).spec.w_du - c.x - 4).max(10);
            let _ = MoveWindow(
                child,
                x,
                y,
                du_x(c.w.min(max_w), dpi),
                du_y(c.h, dpi),
                true,
            );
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
                CtlKind::EditCombo { items, .. } => {
                    for item in items {
                        let w = wide(item);
                        send(child, CB_ADDSTRING, 0, w.as_ptr() as isize);
                    }
                    if let Some(v) = (*state).initial.text.get(&c.id) {
                        set_text(child, v);
                    }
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
                CtlKind::Progress => {
                    if let Some(p) = (*state).initial.progress.get(&c.id) {
                        send(child, 0x0402, (*p).min(100) as usize, 0);
                    }
                }
                CtlKind::UpDown { buddy, min, max } => {
                    // The buddy edit precedes the updown in the spec,
                    // so it is already in the controls map. Range
                    // first, then buddy (UDS_ALIGNRIGHT docks the
                    // arrows inside the edit's right edge, as in the
                    // INFOOPT template where they overlap).
                    send(
                        child,
                        0x046F, // UDM_SETRANGE32
                        *min as usize,
                        *max as isize,
                    );
                    if let Some(b) = (*state).controls.get(buddy) {
                        send(child, 0x0469, b.0 as usize, 0); // UDM_SETBUDDY
                    }
                }
                CtlKind::Spin => {
                    // UDM_SETRANGE32 (WM_USER+111): 0..100000.
                    send(child, 0x046F, 0, 100_000);
                }
                _ => {}
            }
            if c.id != 0 {
                (*state).controls.insert(c.id, child);
            }
            (*state).control_tabs.push((child, c.tab));
            (*state).control_rects.push((
                child,
                c.x,
                c.y + if c.tab == ALWAYS { 0 } else { origin_y },
                c.w.min(max_w),
                c.h,
            ));
        }
        // OK / Cancel / Help row: right-aligned 50 DU, or full-width
        // 64 DU at x=5/78/151 when wide_buttons (password dialog).
        let total_w = (*state).spec.w_du;
        let btn_y = (*state).spec.h_du - 20;
        let wide_btn = (*state).spec.wide_buttons;
        let btn_w = if wide_btn { 64 } else { 50 };
        let mut bx = if wide_btn { 151 + 64 } else { total_w - 8 };
        if !(*state).spec.no_buttons && (*state).spec.help_button {
            bx -= if wide_btn { 64 } else { 52 };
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
                du_x(btn_w, dpi),
                du_y(14, dpi),
                true,
            );
            (*state).controls.insert(9001, help);
        }
        if !(*state).spec.no_buttons {
            if let Some(cancel) = (*state).spec.cancel_text {
                bx -= if wide_btn { 73 } else { 52 };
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
                    du_x(btn_w, dpi),
                    du_y(14, dpi),
                    true,
                );
                (*state).controls.insert(IDCANCEL, btn);
            }
            bx -= if wide_btn { 73 } else { 52 };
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
                du_x(btn_w, dpi),
                du_y(14, dpi),
                true,
            );
            (*state).controls.insert(IDOK, ok);
            send(hwnd, DM_SETDEFID, IDOK as usize, 0);
        }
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
        result.tab = (*state).current_tab;
        for c in &(*state).spec.controls {
            if c.id == 0 {
                continue;
            }
            let Some(hwnd) = (*state).controls.get(&c.id).copied() else {
                continue;
            };
            match &c.kind {
                CtlKind::Edit { .. } | CtlKind::EditCombo { .. } => {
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

/// Request cancellation of a dialog's worker and show that state.
/// The dialog stays open until the worker actually finishes.
unsafe fn dlg_request_cancel(state: *mut DlgState) {
    if let Some(cancel) = &(*state).worker_cancel {
        cancel.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    // Mid-flight cancel: core copy loops poll this between chunks.
    crate::request_cancel();
    let ctx = DlgCtx {
        hwnd: (*state).hwnd,
        controls: (*state).controls.clone(),
    };
    ctx.set(9003, "Cancelling... waiting for the operation to stop safely.");
    ctx.enable(IDCANCEL, false);
}

fn dlg_command(state: *mut DlgState, id: i32, notify: u32) {
    unsafe {
        // While a callback runs (possibly inside a nested modal), this
        // dialog's commands must not execute concurrently: that would
        // alias the callback's view of the state and could confirm the
        // parent while the nested dialog is still open.
        if (*state).in_callback {
            return;
        }
        match id {
            IDOK => {
                if (*state).worker_cancel.is_some() {
                    return;
                }
                if let Some(mut validate) = (*state).spec.validate.take() {
                    let ctx = DlgCtx {
                        hwnd: (*state).hwnd,
                        controls: (*state).controls.clone(),
                    };
                    (*state).in_callback = true;
                    let ok = std::panic::catch_unwind(
                        std::panic::AssertUnwindSafe(|| validate(&ctx)),
                    )
                    .unwrap_or(false);
                    (*state).in_callback = false;
                    (*state).spec.validate = Some(validate);
                    if !ok {
                        return;
                    }
                }
                (*state).result = Some(dlg_collect(state));
                (*state).done = true;
            }
            IDCANCEL => {
                if (*state).worker_cancel.is_some() && !(*state).worker_done {
                    dlg_request_cancel(state);
                } else {
                    (*state).result = None;
                    (*state).done = true;
                }
            }
            9001 => {
                (*state).in_callback = true;
                let _ = std::panic::catch_unwind(
                    std::panic::AssertUnwindSafe(|| help_dialog((*state).hwnd)),
                );
                (*state).in_callback = false;
            }
            9013 if (*state).worker_cancel.is_some() => {
                // Background: minimize progress + owner, work continues.
                let _ = ShowWindow((*state).hwnd, SW_MINIMIZE);
                if !(*state).owner.is_invalid() {
                    let _ = ShowWindow((*state).owner, SW_MINIMIZE);
                }
            }
            9014 if (*state).worker_cancel.is_some() => {
                // Cooperative pause: all worker threads wait at
                // check_cancel; cancel clears it and aborts.
                (*state).worker_paused = !(*state).worker_paused;
                crate::set_paused((*state).worker_paused);
                let ctx = DlgCtx {
                    hwnd: (*state).hwnd,
                    controls: (*state).controls.clone(),
                };
                ctx.set(9014, if (*state).worker_paused { "&Resume" } else { "&Pause" });
                ctx.set(9004, if (*state).worker_paused { "paused" } else { "working" });
            }
            9015 if (*state).worker_cancel.is_some() => {
                // Mode...: compression settings dialog.
                let app = main_app();
                if !app.is_null() {
                    (*state).in_callback = true;
                    let _ = std::panic::catch_unwind(
                        std::panic::AssertUnwindSafe(|| {
                            settings_dialog(app, crate::wizard_settings::TAB_COMPRESSION)
                        }),
                    );
                    (*state).in_callback = false;
                }
            }
            _ => {
                // Buttons and listbox double-clicks / selection changes go
                // to the callback. Edit EN_CHANGE is forwarded too so
                // dialogs can react live.
                let is_button = (*state)
                    .spec
                    .controls
                    .iter()
                    .any(|c| c.id == id && c.kind == CtlKind::Button);
                // Check/radio clicks (BN_CLICKED = 0) also go to the
                // callback so dialogs can grey dependents live
                // (Settings shell group, Toggle all state, ...).
                let is_check_radio = notify == 0
                    && (*state).spec.controls.iter().any(|c| {
                        c.id == id
                            && matches!(c.kind, CtlKind::Check | CtlKind::Radio { .. })
                    });
                if is_button
                    || is_check_radio
                    || notify == LBN_DBLCLK
                    || notify == EN_CHANGE
                    || notify == CBN_SELCHANGE
                {
                    if let Some(mut cb) = (*state).callback.take() {
                        let ctx = DlgCtx {
                            hwnd: (*state).hwnd,
                            controls: (*state).controls.clone(),
                        };
                        (*state).in_callback = true;
                        let action = std::panic::catch_unwind(
                            std::panic::AssertUnwindSafe(|| cb(&ctx, id)),
                        )
                        .unwrap_or(DlgAction::Stay);
                        (*state).in_callback = false;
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
        // CI gui-evidence only: open each important dialog directly
        // so the workflow can screenshot it. Inert unless the env
        // flag is set; no menu/toolbar entry uses these ids.
        if id >= 9100 && std::env::var_os("RUSTRAR_GUI_EVIDENCE").is_some() {
            match id {
                9101 => {
                    // Add archive, bypassing the file picker.
                    // The workflow's Esc between shots can navigate
                    // out of the archive, clearing (*app).archive;
                    // fall back to the evidence files on disk so
                    // every format trigger still opens the dialog.
                    let seed = (*app)
                        .archive
                        .as_ref()
                        .and_then(|a| a.parent().map(|p| p.join("سلام.txt")))
                        .filter(|p| p.exists())
                        .or_else(|| {
                            let p = std::path::PathBuf::from("gui-evidence\\سلام.txt");
                            p.exists().then_some(p)
                        })
                        .or_else(|| {
                            let p = std::path::PathBuf::from("gui-evidence\\test.rar");
                            p.exists().then_some(p)
                        })
                        .or_else(|| (*app).archive.clone());
                    if let Some(f) = seed {
                        add_dialog(app, vec![f]);
                    }
                }
                9102 => {
                    let _ = password_prompt((*app).hwnd, "Enter password", true);
                }
                9103 => err_box(
                    (*app).hwnd,
                    "Extraction failed.\r\n\r\nسلام.txt: CRC failed. The file is corrupt.",
                ),
                9104 => {
                    msg_box(
                        (*app).hwnd,
                        "Some files could not be extracted.\r\nSee the log file for details.",
                        "RustRAR",
                        MB_OK | MB_ICONWARNING,
                    );
                }
                9105 => {
                    // Seed a sample failure, then show the log dialog.
                    let path = log_path();
                    let _ = std::fs::write(
                        &path,
                        "Extracting test.rar\r\nسلام.txt: CRC failed. The file is corrupt.\r\nExtraction failed: 1 error.\r\n",
                    );
                    view_log(app);
                }
                9107 | 9108 | 9109 => {
                    // Extract/Find/Info need an open archive; earlier
                    // evidence dialogs clear it, so re-seed test.rar.
                    let seed = std::path::PathBuf::from("gui-evidence\\test.rar");
                    if seed.exists() {
                        open_archive(app, seed);
                    }
                    handle_command(
                        app,
                        match id {
                            9107 => cmd::EXTRACT_TO,
                            9108 => cmd::FIND,
                            _ => cmd::INFO,
                        },
                        0,
                        (*app).hwnd,
                    );
                }
                9110 => {
                    // Popup menu evidence: shadow/theme check.
                    // TrackPopupMenu blocks in its modal loop; the
                    // workflow screenshots, then Esc closes it.
                    let mut rc = RECT::default();
                    unsafe {
                        let _ = GetWindowRect((*app).hwnd, &mut rc);
                    }
                    show_context_menu(
                        app,
                        POINT {
                            x: rc.left + 120,
                            y: rc.top + 160,
                        },
                    );
                }
                9120..=9127 => {
                    // Add General page per format (ADD_FORMATS index).
                    std::env::set_var("RUSTRAR_EVIDENCE_FORMAT", (id - 9120).to_string());
                    std::env::remove_var("RUSTRAR_EVIDENCE_DROPDOWN");
                    handle_command(app, 9101, 0, (*app).hwnd);
                }
                9128 => {
                    // Add General, TAR selected, subtype dropdown open.
                    std::env::set_var("RUSTRAR_EVIDENCE_FORMAT", "3");
                    std::env::set_var("RUSTRAR_EVIDENCE_DROPDOWN", "125");
                    handle_command(app, 9101, 0, (*app).hwnd);
                    std::env::remove_var("RUSTRAR_EVIDENCE_DROPDOWN");
                }
                9130 => {
                    // Yes/No message box (themed dialog in dark,
                    // native in light). The workflow screenshots
                    // it, asserts Yes/No, clicks No; the logged
                    // result proves IDNO came back, not just that
                    // the dialog closed.
                    let r = msg_box(
                        (*app).hwnd,
                        "Delete the selected files?\r\n\r\nسلام.txt",
                        "RustRAR",
                        MB_YESNO | MB_ICONQUESTION,
                    );
                    log_line(&format!("evidence yes-no result {r}"));
                }
                9131 => {
                    // Yes/No/Cancel message box; workflow clicks
                    // Cancel and checks IDCANCEL in the log.
                    let r = msg_box(
                        (*app).hwnd,
                        "Overwrite the existing file?\r\n\r\nسلام.txt",
                        "RustRAR",
                        MB_YESNOCANCEL | MB_ICONQUESTION,
                    );
                    log_line(&format!("evidence yes-no-cancel result {r}"));
                }
                9129 => settings_dialog(app, crate::wizard_settings::TAB_COMPRESSION),
                9111 => settings_dialog(app, crate::wizard_settings::TAB_INTEGRATION),
                9112 => wizard_dialog(app),
                9106 => {
                    let _ = run_worker((*app).hwnd, "Extracting test.rar", |cancel| {
                        crate::progress_begin(300_000, "Extracting");
                        crate::progress_file("سلام.txt");
                        for _ in 0..300 {
                            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                                return Err("Cancelled.".into());
                            }
                            crate::progress_add(1000);
                            std::thread::sleep(std::time::Duration::from_millis(100));
                        }
                        Ok("Done.".into())
                    });
                }
                _ => {}
            }
            return;
        }
        // Address combo: picking a history entry navigates to it.
        if id == 2002 && (notify == CBN_SELCHANGE || notify == CBN_CLOSEUP) {
            let sel = send((*app).address, CB_GETCURSEL, 0, 0);
            if sel >= 0 {
                if let Some(entry) =
                    (&(*app).address_history).get(sel as usize).cloned()
                {
                    set_text((*app).address, &entry);
                    if notify == CBN_CLOSEUP {
                        address_enter(app);
                    }
                }
            }
            return;
        }
        // Header right-click column chooser (active set only).
        if id >= cmd::COL_MENU_BASE && id <= cmd::COL_MENU_BASE + 10 {
            if id == cmd::COL_MENU_BASE + 10 {
                columns_dialog(app, (*app).hwnd);
            } else {
                let col = (id - cmd::COL_MENU_BASE) as usize;
                if col != crate::mainui::COL_NAME {
                    let idx = (*app).col_inside as usize;
                    (*app).col_sets[idx].visible[col] =
                        !(*app).col_sets[idx].visible[col];
                    (*app).persist_columns();
                    (*app).apply_column_visibility();
                }
            }
            return;
        }
        if id >= cmd::FAV_BASE && id < cmd::FAV_BASE + 100 {
            let idx = (id - cmd::FAV_BASE) as usize;
            if let Some(fav) = (&(*app).favorites).get(idx).cloned() {
                open_favorite(app, &fav);
            }
            return;
        }
        if id >= cmd::DRIVE_BASE && id < cmd::DRIVE_BASE + 26 {
            let idx = (id - cmd::DRIVE_BASE) as usize;
            if let Some(drive) = (&(*app).drives).get(idx).cloned() {
                change_drive(app, &drive);
            }
            return;
        }
        if id >= cmd::RECENT_BASE && id < cmd::RECENT_BASE + 12 {
            let idx = (id - cmd::RECENT_BASE) as usize;
            if let Some(recent) = (&(*app).history).get(idx).cloned() {
                open_archive(app, path_from_storage(&recent));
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
            // usize::MAX = last-used Settings page (original).
            cmd::SETTINGS => settings_dialog(app, usize::MAX),
            cmd::PASSWORDS => passwords_dialog(app),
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
            cmd::THEMES_ORGANIZE | cmd::THEMES_MORE => themes_dialog(app),
            cmd::THEME_DEFAULT => {
                extra_set(&[("theme", "default"), ("theme_package", "")]);
                (*app).apply_theme_colors();
                (*app).update_enablement();
            }
            cmd::THEME_DARK => {
                extra_set(&[("theme", "dark"), ("theme_package", "")]);
                (*app).apply_theme_colors();
                (*app).update_enablement();
            }
            cmd::ENCODING_AUTO => set_encoding(app, "auto"),
            cmd::ENCODING_UTF8 => set_encoding(app, "utf8"),
            cmd::ENCODING_CP1252 => set_encoding(app, "cp1252"),
            cmd::ENCODING_CP1256 => set_encoding(app, "cp1256"),
            cmd::VIEW_LOG => view_log(app),
            cmd::CLEAR_LOG => {
                let path = log_path();
                let identity = log_file_identity(&path);
                if confirm((*app).hwnd, "Clear the log file?") {
                    match clear_log_at(&path, identity) {
                        Ok(()) => info_box((*app).hwnd, "Log cleared."),
                        Err(e) => err_box((*app).hwnd, &format!("Cannot clear log: {e}")),
                    }
                }
            }
            cmd::HELP_TOPICS => help_dialog((*app).hwnd),
            cmd::HOME_PAGE => {
                if !shell_open_url((*app).hwnd, "https://github.com/IntellsGamer/RustRAR") {
                    err_box((*app).hwnd, "Cannot open the RustRAR home page.");
                }
            }
            cmd::ABOUT => about_dialog(app),
            cmd::PROFILES => profiles_dialog(app, (*app).hwnd),
            cmd::REQUEST_ADMIN => request_admin_access(app),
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
        extra_set(&[("tree_mode", &(*app).tree_mode.to_string())]);
        (*app).layout();
        (*app).refresh_tree();
        (*app).update_enablement();
    }
}
fn set_encoding(app: *mut App, value: &str) {
    extra_set(&[("name_encoding", value)]);
    // Env projection defers while an operation runs on another
    // thread; the persisted value applies when it finishes.
    apply_settings_env(&crate::load_settings());
    unsafe {
        (*app).update_enablement();
        // Display transcoding applies on refresh; stored names and
        // the open archive are untouched.
        (*app).refresh_rows();
    }
}
fn tree_navigate(app: *mut App, idx: usize) {
    unsafe {
        // Raw value by index; labels do not round-trip (a folder
        // named like the archive file would look like the root).
        let Some(raw) = (&(*app).tree_items).get(idx).cloned() else {
            return;
        };
        if (*app).tree_mode == 1 {
            let path = PathBuf::from(&raw);
            if path.is_dir()
                && ((*app).archive.is_some()
                    || !same_file(&path, &(*app).last_dir))
            {
                (*app).archive = None;
                (*app).entries.clear();
                (*app).current_dir.clear();
                (*app).last_dir = path;
                (*app).refresh_rows();
            }
        } else if (*app).current_dir != raw || (*app).flat {
            (*app).current_dir = raw;
            (*app).flat = false;
            (*app).refresh_rows();
        }
    }
}

fn open_archive(app: *mut App, path: PathBuf) {
    unsafe {
        // Reuse-password off: drop a password bound to another
        // archive before listing this one.
        if !extra_flag("reuse_password") {
            if let Some(bound) = &(*app).password_bound {
                if bound != &path {
                    crate::set_password(None);
                    (*app).password_bound = None;
                }
            }
        }
        let fresh_open = (*app).archive.as_ref() != Some(&path);
        if fresh_open {
            (*app).cleanup_view_temps();
        }
        // Listing can block on a large/slow archive: worker thread,
        // UI state applied afterwards on this thread.
        let slot = std::sync::Arc::new(std::sync::Mutex::new(
            None::<Result<(Vec<crate::EntryInfo>, crate::ArchiveIdentity), String>>,
        ));
        let slot_worker = slot.clone();
        let path_worker = path.clone();
        let owner = (*app).hwnd;
        let outcome = run_worker(owner, "Opening archive", move |_cancel| {
            let _guard = EnvGuard::new();
            let result = crate::list_entry_infos_snapshot(&path_worker)
                .map_err(|e| e.to_string());
            if let Ok(mut s) = slot_worker.lock() {
                *s = Some(result);
            }
            Ok(String::new())
        });
        if outcome.is_none() {
            return; // cancelled: keep the previous archive untouched
        }
        let listed = slot.lock().ok().and_then(|mut s| s.take());
        match listed {
            Some(Ok((entries, identity))) => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        (*app).last_dir = parent.to_path_buf();
                    }
                }
                (*app).entries = entries;
                (*app).archive_identity = Some(identity);
                if crate::password().is_some() && (*app).password_bound.is_none() {
                    (*app).password_bound = Some(path.clone());
                }
                (*app).archive = Some(path.clone());
                (*app).current_dir.clear();
                // History (most recent first, deduplicated, capped).
                // Stored losslessly: a lossy key would reopen a
                // different (replacement-char) path.
                if extra_get("keep_history").as_deref() != Some("0") {
                    let key = path_to_storage(&path);
                    (*app).history.retain(|h| h != &key);
                    (*app).history.insert(0, key);
                    let cap: usize = extra_get("history_size")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(24);
                    (*app).history.truncate(cap.clamp(1, 100));
                    let _ = save_lines(&history_path(), &(*app).history);
                }
                ARCHIVE_ON_REMOVABLE.store(
                    drive_is_removable(&path),
                    std::sync::atomic::Ordering::Relaxed,
                );
                log_line(&format!("Opened {}", path.display()));
                (*app).refresh_rows();
                // Settings > Interface "Show archive comment":
                // present a non-empty comment once per fresh open
                // of a visible main window (never for dialog-only
                // shell actions or post-operation reloads).
                if fresh_open
                    && setting_flag("show_comment")
                    && IsWindowVisible((*app).hwnd).as_bool()
                {
                    show_archive_comment(app, &path);
                }
            }
            Some(Err(e)) => {
                // Never keep the previous archive loaded on failure:
                // Extract/Test would silently act on the old archive.
                (*app).archive = None;
                (*app).archive_identity = None;
                (*app).entries.clear();
                (*app).current_dir.clear();
                (*app).refresh_rows();
                err_box(
                    (*app).hwnd,
                    &format!("Cannot open {}:\n{e}", path.display()),
                );
            }
            None => {}
        }
    }
}
fn close_archive(app: *mut App) {
    unsafe {
        (*app).cleanup_view_temps();
        if !extra_flag("reuse_password") {
            crate::set_password(None);
            (*app).password_bound = None;
        }
        (*app).archive = None;
        (*app).archive_identity = None;
        ARCHIVE_ON_REMOVABLE.store(false, std::sync::atomic::Ordering::Relaxed);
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
            if same_file(&out, &src) {
                err_box((*app).hwnd, "The copy destination is the archive itself.");
                return;
            }
            // The save dialog already confirmed overwrite. Copy via a
            // unique sibling temp + rename so a failure/cancel cannot
            // leave a truncated destination behind.
            let owner = (*app).hwnd;
            let out_worker = out.clone();
            let outcome = run_worker(owner, "Saving archive copy", move |cancel| {
                // Serialize against an operation mutating the
                // archive, so the copy cannot be torn.
                let _guard = EnvGuard::new();
                let tmp = unique_sibling_temp(&out_worker, "copy");
                let result = std::fs::copy(&src, &tmp)
                    .map_err(|e| format!("Save failed: {e}"))
                    .and_then(|_| {
                        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                            let _ = std::fs::remove_file(&tmp);
                            return Err("Cancelled.".to_string());
                        }
                        std::fs::rename(&tmp, &out_worker)
                            .map_err(|e| format!("Save failed: {e}"))
                    });
                if result.is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
                result.map(|()| format!("Saved {}", out_worker.display()))
            });
            match outcome {
                Some(Ok(message)) => {
                    log_line(&message);
                    info_box((*app).hwnd, &message);
                }
                Some(Err(e)) => err_box((*app).hwnd, &e),
                None => {}
            }
        }
    }
}

fn invert_selection(app: *mut App) {
    unsafe {
        let selected: HashSet<usize> = (*app).selected_indices().into_iter().collect();
        (*app).notify_suppress += 1;
        for i in 0..(*app).rows.len() {
            (*app).select_index(i, !selected.contains(&i), false);
        }
        (*app).notify_suppress -= 1;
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
            (*app).notify_suppress += 1;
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
            (*app).notify_suppress -= 1;
            (*app).update_status();
            (*app).update_enablement();
            log_line(&format!("{title} {pattern}: {hits} rows"));
        }
    }
}

// --- extraction -------------------------------------------------------------
#[derive(Clone)]
struct ExtractOpts {
    dest: PathBuf,
    update_mode: usize, // 0 replace, 1 update, 2 freshen
    overwrite: String,  // ask | overwrite | skip | rename
    keep_paths: bool,
    /// -ep3: restore entries to their original absolute locations.
    absolute_paths: bool,
    keep_broken: bool,
    display_explorer: bool,
    selected_only: bool,
    /// Explicit entry indices (file-mask extraction). When set,
    /// exactly these entries are extracted, duplicates included.
    selected_indices: Option<Vec<usize>>,
    /// Password for this extraction only; restored afterwards.
    password: Option<String>,
    /// RUSTAR_TS value "m,c,a" for timestamp restoration.
    ts: String,
}
fn safe_component(part: &str) -> bool {
    if part.is_empty() || part == "." || part == ".." {
        return false;
    }
    // Windows strips trailing dots/spaces, so ".. ", "...", "foo." and
    // "foo " would normalize into traversal or a different name.
    if part.ends_with('.') || part.ends_with(' ') {
        return false;
    }
    if part
        .chars()
        .any(|c| (c as u32) < 0x20 || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return false;
    }
    let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !(stem.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.as_bytes()[3].is_ascii_digit()
        && stem.as_bytes()[3] != b'0')
}
fn safe_target(dest: &Path, entry_name: &str, keep_paths: bool) -> Option<PathBuf> {
    let name = entry_name.replace('\\', "/");
    let rel: Vec<&str> = if keep_paths {
        name.split('/').collect()
    } else {
        vec![name.trim_end_matches('/').rsplit('/').next().unwrap_or("")]
    };
    let mut out = dest.to_path_buf();
    let mut pushed = 0usize;
    for part in rel {
        if part.is_empty() || part == "." {
            continue;
        }
        if !safe_component(part) {
            return None;
        }
        out.push(part);
        pushed += 1;
    }
    if pushed == 0 {
        None
    } else {
        Some(out)
    }
}
fn entry_target(dest: &Path, entry_name: &str, opts: &ExtractOpts) -> Option<PathBuf> {
    if opts.absolute_paths {
        crate::absolute_target(dest, entry_name).ok()
    } else {
        safe_target(dest, entry_name, opts.keep_paths)
    }
}
/// Create target's parent directories one component at a time under
/// dest, refusing to pass through a symlink/junction at any level,
/// and verify the canonical parent stays inside canonical dest.
fn ensure_safe_parent(dest: &Path, target: &Path) -> io::Result<()> {
    let dest_canon = std::fs::canonicalize(dest)?;
    let parent = target.parent().unwrap_or(dest);
    let rel = parent
        .strip_prefix(dest)
        .map_err(|_| io::Error::other("extraction target escapes destination"))?;
    let mut cur = dest.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if is_reparse_point(&cur) {
                    return Err(io::Error::other(format!(
                        "refusing to extract through link {}",
                        cur.display()
                    )));
                }
                if !md.is_dir() {
                    return Err(io::Error::other(format!(
                        "{} is not a folder",
                        cur.display()
                    )));
                }
            }
            Err(_) => {
                std::fs::create_dir(&cur)?;
                if is_reparse_point(&cur) {
                    return Err(io::Error::other(format!(
                        "refusing to extract through link {}",
                        cur.display()
                    )));
                }
            }
        }
    }
    let parent_canon = std::fs::canonicalize(parent)?;
    if !parent_canon.starts_with(&dest_canon) {
        return Err(io::Error::other(
            "extraction target escapes destination",
        ));
    }
    Ok(())
}
/// Write bytes to target without ever writing through a final
/// symlink/junction and without truncating an existing file until the
/// new content is complete (unique sibling temp + rename).
fn write_entry_file(dest: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    ensure_safe_parent(dest, target)?;
    if let Ok(md) = std::fs::symlink_metadata(target) {
        if is_reparse_point(target) {
            return Err(io::Error::other(format!(
                "refusing to write through link {}",
                target.display()
            )));
        }
        if md.is_dir() {
            return Err(io::Error::other(format!(
                "{} is a folder",
                target.display()
            )));
        }
    }
    let tmp = unique_sibling_temp(target, "extract");
    let result = (|| -> io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        if is_reparse_point(target) {
            return Err(io::Error::other(format!(
                "refusing to write through link {}",
                target.display()
            )));
        }
        std::fs::rename(&tmp, target)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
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
    // symlink_metadata, not exists(): a broken symlink still occupies
    // the name and must not be written through.
    if std::fs::symlink_metadata(target).is_err() {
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
        if std::fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
    target.to_path_buf()
}
fn do_extract(app: *mut App, opts: ExtractOpts) -> bool {
    unsafe {
        let Some(archive) = require_archive(app) else { return false };
        // Which entries? Selected-only with an empty selection is an
        // error, never a silent whole-archive extraction.
        let selected_indices: HashSet<usize> =
            (*app).selected_file_indices().into_iter().collect();
        let use_selected = opts.selected_only || opts.selected_indices.is_some();
        if opts.selected_only
            && opts.selected_indices.is_none()
            && selected_indices.is_empty()
        {
            err_box((*app).hwnd, "Select files to extract first.");
            return false;
        }
        let entries: Vec<crate::EntryInfo> = (*app)
            .entries
            .iter()
            .filter(|e| !e.is_dir)
            .filter(|e| {
                if let Some(indices) = &opts.selected_indices {
                    indices.contains(&e.index)
                } else if use_selected {
                    selected_indices.contains(&e.index)
                } else {
                    true
                }
            })
            .cloned()
            .collect();
        if entries.is_empty() {
            err_box((*app).hwnd, "There are no files to extract.");
            return false;
        }
        // Overwrite "ask": one confirmation naming the collision count.
        let mut overwrite = opts.overwrite.clone();
        if overwrite == "ask" {
            let collisions = entries
                .iter()
                .filter(|e| {
                    entry_target(&opts.dest, &e.name, &opts)
                        .map(|t| std::fs::symlink_metadata(&t).is_ok())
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
                    "RustRAR",
                    MB_YESNOCANCEL | MB_ICONQUESTION,
                );
                match answer {
                    IDYES => overwrite = "overwrite".into(),
                    IDNO => overwrite = "skip".into(),
                    _ => return false,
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
            return false;
        }
        let owner = (*app).hwnd;
        let dest_display = opts.dest.clone();
        let display_explorer = opts.display_explorer;
        let total_bytes: u64 = entries.iter().map(|e| e.size).sum();
        let outcome = run_worker(owner, "Extracting", move |cancel| {
            crate::progress_set_total(total_bytes);
            // Env is process-global: the guard clears the canonical
            // operation env, layers overwrite/EP and any dialog
            // password, restores everything on every exit, and its
            // lock serializes against concurrent operations.
            let mut guard = EnvGuard::new();
            guard.set(&[
                ("RUSTAR_OVERWRITE", Some(overwrite.as_str())),
                (
                    "RUSTAR_EP",
                    Some(if opts.absolute_paths {
                        "4"
                    } else if opts.keep_paths {
                        "0"
                    } else {
                        "1"
                    }),
                ),
                ("RUSTAR_OL", None),
                ("RUSTAR_OP", None),
                ("RUSTAR_OH", None),
                ("RUSTAR_AD", None),
            ("RUSTAR_AS", None),
            ("RUSTAR_AI", None),
            ("RUSTAR_DS", None),
            ("RUSTAR_VER", None),
            ("RUSTAR_TS", Some(opts.ts.as_str())),
            ("RUSTAR_DELETE_MODE", None),
            ("RUSTAR_SC_G", None),
            ("RUSTAR_SC_L", None),
            ("RUSTAR_SC_C", None),
            ("RUSTAR_EN", None),
            ("RUSTAR_RV", None),
            ("RUSTAR_RR", None),
            ("RUSTAR_HT", None),
            ("RUSTAR_QO", None),
            ("RUSTAR_SOLID_PAR", None),
            ("RUSTAR_VP", None),
            ("RUSTAR_VN", None),
            ("RUSTAR_ISND", None),
            ("RUSTAR_AC", None),
            ("RUSTAR_AO", None),
            ("RUSTAR_DH", None),
            ("RUSTAR_OC", None),
            ("RUSTAR_IEML", None),
            ("RUSTAR_OI", None),
            ("RUSTAR_OS", None),
            ("RUSTAR_OW", None),
            ("RUSTAR_SFX_TITLE", None),
            ("RUSTAR_SFX_TEXT", None),
            ("RUSTAR_SFX_PATH", None),
            ("RUSTAR_SFX_SETUP", None),
            ("RUSTAR_SFX_SILENT", None),
            ("RUSTAR_SFX_OVERWRITE", None),
            ("RUSTAR_SFX_LICENSE", None),
            ("RUSTAR_SFX_LICENSE_TITLE", None),
            ("RUSTAR_SFX_SHORTCUTS", None),
            ("RUSTAR_SFX_ICON", None),
            ("RUSTAR_SFX_TEMPMODE", None),
            ("RUSTAR_SFX_TEMP_QUESTION", None),
            ("RUSTAR_SFX_TEMP_TITLE", None),
            ("RUSTAR_SFX_FORMAT", None),
            ("RUSTAR_UPDATE", None),
            ("RUSTAR_FRESHEN", None),
            ("RUSTAR_EXTRACT_GATE", None),
            ]);
            let mut password_guard = opts
                .password
                .as_ref()
                .map(|pw| PasswordGuard::new(Some(pw.clone())));
            let result = if !use_selected && opts.update_mode == 0 && !opts.keep_broken {
                crate::extract_user(&archive, opts.dest.clone(), opts.keep_paths)
                    .map(|()| {
                        format!(
                            "Extracted {} files to {}",
                            entries.len(),
                            opts.dest.display()
                        )
                    })
                    .map_err(|e| format!("Extract failed: {e}"))
            } else {
                extract_entries(&archive, &entries, &opts, &overwrite, cancel)
            };
            if result.is_ok() && extra_flag("reuse_password") {
                if let Some(g) = &mut password_guard {
                    g.keep = true;
                }
            }
            result
        });
        match outcome {
            Some(Ok(message)) => {
                log_line(&message);
                info_box((*app).hwnd, &message);
                if display_explorer {
                    let _ = shell_open((*app).hwnd, "explore", &dest_display);
                }
                true
            }
            Some(Err(message)) => {
                log_line(&message);
                err_box((*app).hwnd, &message);
                false
            }
            None => false,
        }
    }
}
fn extract_entries(
    archive: &Path,
    entries: &[crate::EntryInfo],
    opts: &ExtractOpts,
    overwrite: &str,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<String, String> {
    let mut done = 0usize;
    let mut skipped = 0usize;
    let mut errors: Vec<String> = Vec::new();
    let mut written: HashSet<PathBuf> = HashSet::new();
    for entry in entries {
        crate::progress_file(&entry.name);
        if cancel.load(std::sync::atomic::Ordering::SeqCst)
            || crate::cancel_requested()
        {
            return Err("Cancelled.".to_string());
        }
        let Some(mut target) = entry_target(&opts.dest, &entry.name, opts) else {
            errors.push(format!("{}: unsafe path", entry.name));
            continue;
        };
        let target_exists = std::fs::symlink_metadata(&target).is_ok();
        let just_written = written.contains(&target);
        if opts.update_mode == 2 && !target_exists {
            skipped += 1;
            continue;
        }
        if opts.update_mode != 0 && target_exists && !just_written {
            if is_reparse_point(&target) {
                errors.push(format!("{}: refusing to write through link", entry.name));
                continue;
            }
            let existing = file_mtime_string(&target);
            if !entry.modified.is_empty() && entry.modified <= existing {
                skipped += 1;
                continue;
            }
        }
        if target_exists && (opts.update_mode == 0 || just_written) {
            match overwrite {
                "skip" => {
                    skipped += 1;
                    continue;
                }
                "rename" => target = unique_target(&target),
                _ => {}
            }
        }
        // Stream by entry index to sibling temp, then rename. For
        // absolute restore the containment root is the target's root.
        let root;
        let containment = if opts.absolute_paths {
            root = target
                .ancestors()
                .last()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| opts.dest.clone());
            &root
        } else {
            &opts.dest
        };
        match stream_entry_to(archive, entry.index, containment, &target, opts.keep_broken) {
            Ok(()) => {
                written.insert(target);
                done += 1;
            }
            Err(e) => errors.push(format!("{}: {e}", entry.name)),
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
                absolute_paths: false,
                keep_broken: false,
                display_explorer: false,
                selected_only: !(*app).selected_indices().is_empty(),
                selected_indices: None,
                ts: "1,0,0".into(),
                password: None,
            },
        );
    }
}

fn do_test(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let (files, _, _) = (*app).totals();
        let owner = (*app).hwnd;
        let archive_worker = archive.clone();
        let outcome = run_worker(owner, "Testing archive", move |_cancel| {
            let _guard = EnvGuard::new();
            crate::test(&archive_worker)
                .map(|()| format!("{}: OK ({files} files)", archive_worker.display()))
                .map_err(|e| format!("Test failed: {e}"))
        });
        match outcome {
            Some(Ok(message)) => {
                log_line(&message);
                info_box((*app).hwnd, &message);
            }
            Some(Err(e)) => err_box((*app).hwnd, &e),
            None => {}
        }
    }
}
/// View one entry on a worker under EnvGuard: canonical env
/// clearing plus persisted settings (temp folder included),
/// serialized against any other operation.
fn view_entry_worker(
    app: *mut App,
    archive: PathBuf,
    entry: crate::EntryInfo,
    open: bool,
) -> Option<Result<(PathBuf, Option<(u64, u64)>), String>> {
    let owner = unsafe { (*app).hwnd };
    let slot = std::sync::Arc::new(std::sync::Mutex::new(
        None::<Result<(PathBuf, PathBuf, Option<(u64, u64)>), String>>,
    ));
    let slot_worker = slot.clone();
    let reuse = if extra_flag("reuse_viewer") {
        unsafe { (*app).last_view_file.clone() }
    } else {
        None
    };
    // Reuse only the tracked folder this process
    // created for the previous view, proven by
    // identity at reuse time.
    let reuse_dir_identity = reuse.as_deref().and_then(|prev| {
        let parent = prev.parent()?;
        unsafe {
            (*app)
                .view_temp_dirs
                .iter()
                .find(|(dir, _)| dir == parent)
                .and_then(|(_, identity)| *identity)
        }
    });
    let outcome = run_worker(owner, "Opening file", move |_cancel| {
        let _guard = EnvGuard::new();
        let result = (|| -> Result<(PathBuf, PathBuf, Option<(u64, u64)>), String> {
            let base = entry
                .name
                .replace('\\', "/")
                .rsplit('/')
                .next()
                .unwrap_or("entry")
                .to_string();
            if !safe_component(&base) {
                return Err(format!("unsafe entry name {base}"));
            }
            if open {
                let ext = base.rsplit('.').next().unwrap_or("").to_lowercase();
                if ["exe", "bat", "cmd", "com", "scr", "msi", "ps1", "vbs", "js"]
                    .contains(&ext.as_str())
                {
                    return Err(format!(
                        "refusing to auto-open executable entry {base}; extract it explicitly if you trust it"
                    ));
                }
            }
            let (dir, out) = match reuse.as_deref().and_then(|prev| {
                crate::reuse_view_dir(prev, &base, reuse_dir_identity)
            }) {
                Some(dir) => {
                    let  out = dir.join(&base);
                    (dir, out)
                }
                None => {
                    let dir = unique_temp_dir("view").map_err(|e| e.to_string())?;
                    let out = dir.join(&base);
                    (dir, out)
                }
            };
            stream_entry_to(&archive, entry.index, &dir, &out, false)?;
            let identity = crate::stable_file_identity(&out);
            Ok((dir, out, identity))
        })();
        if let Ok(mut s) = slot_worker.lock() {
            *s = Some(result);
        }
        Ok(String::new())
    });
    let _ = outcome?;
    match slot.lock().ok().and_then(|mut s| s.take()) {
        Some(Ok((dir, out, identity))) => {
            unsafe {
                if !(*app).view_temp_dirs.iter().any(|(d, _)| d ==&dir) {
                    let dir_identity = crate::stable_file_identity(&dir);
                    (*app).view_temp_dirs.push((dir, dir_identity));
                }
                (*app).last_view_file = Some(out.clone());
            }
            if open && (!crate::file_identity_matches(&out, identity)
                    || !shell_open(owner, "open", &out)) {
                return Some(Err(format!("cannot open {}", out.display())));
            }
            Some(Ok((out, identity)))
        }
        Some(Err(e)) => Some(Err(e)),
        None => None,
    }
}
fn selected_file(app: *mut App) -> Option<crate::EntryInfo> {
    unsafe {
        if let Some(entry) = (*app).selected_entries().into_iter().next() {
            return Some(entry);
        }
        if let Some(i) = (*app).focused_index() {
            if let Some(row) = (&(*app).rows).get(i).cloned() {
                if !row.info.is_dir && !row.synthetic {
                    return Some(row.info);
                }
            }
        }
        err_box((*app).hwnd, "Select a file first.");
        None
    }
}
/// Internal viewer: read-only text window honoring the Viewer
/// settings (autodetect encoding, word wrap, tab size).
fn internal_viewer_dialog(app: *mut App, entry_name: &str, file: &Path,
    identity: Option<(u64, u64)>,) {
    unsafe {
        use std::io::Read;
        // Read the file the identity was captured from,
        // proven by the opened handle, with the viewer
        // settings from one extra snapshot.
        let extra = extra_snapshot();
        let flag = |key: &str| {
            crate::wizard_settings::flag_or_default(extra.get(key).map(|v| v.as_str()), key)
        };
        let mut bytes = Vec::new();
        let read = std::fs::File::open(file).and_then(|f| { {
            if crate::handle_file_identity(&f) != identity || crate::is_reparse_point(file) {
                return Err(io::Error::other(
                    "the viewed file changed before it could be opened",
                ));
            }
            f.take(4 * 1024 * 1024).read_to_end(&mut bytes)
        }
        });
        if let Err(e) = read {
            err_box((*app).hwnd, &format!("View failed: {e}"));
            return;
        }
        let text = crate::wizard_settings::decode_viewer_text(
            &bytes,
            flag("viewer_autodetect_encoding")
        );
        let tab_size: usize = extra
            .get("viewer_tab_size")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(8);
        let text = crate::wizard_settings::expand_tabs(&text, tab_size);
        let mut spec = DlgSpec::new(entry_name, 420, 300);
        let mut edit = ctl(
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
            252,
            "",
        );
        edit.no_wrap = !flag("viewer_word_wrap");
        spec.controls = vec![edit];
        spec.ok_text = "Close";
        spec.cancel_text = None;
        let mut initial = DlgResult::default();
        initial
            .text
            .insert(101, text.replace('\n', "\r\n").replace("\r\r\n", "\r\n"));
        let _ = run_dialog((*app).hwnd, spec, initial, HashMap::new(), None);
    }
}
fn do_view(app: *mut App) {
    unsafe {
        use crate::wizard_settings::ViewerAction;
        let Some(archive) = require_archive(app) else { return };
        let Some(entry) = selected_file(app) else { return };
        // Viewer program, type, and the unpack/ignore
        // lists decide together from one extra snapshot.
        let extra = extra_snapshot();
        let viewer = extra.get("viewer_program").cloned().unwrap_or_default();
        // viewer_type is the persisted radio; internal_viewer is
        // its legacy mirror for older config files.
        let kind = extra.get("viewer_type").cloned().unwrap_or_else(|| {
            if extra.get("internal_viewer").map(|v| v.as_str()) == Some("0") {
                "external".to_string()
            } else {
                "internal".to_string()
            }
        });
        let mut action = crate::wizard_settings::viewer_action(
            &kind,
            &entry.name,
            extra
                .get("unpack_everything_for").map(|v| v.as_str())
                .unwrap_or_default(),
            extra
                .get("ignore_modifications_for").map(|v| v.as_str())
                .unwrap_or_default(),
        );
        if action == ViewerAction::Ask {
            // "Ask": choose the viewer for this file.
            let choice = std::rc::Rc::new(std::cell::Cell::new(0i32));
            let choice_cb = choice.clone();
            let mut spec = DlgSpec::new("View file", 300, 90);
            spec.controls = vec![
                label(ALWAYS, 8, 8, 284, "Open this file with:"),
                button(101, ALWAYS, 8, 24, 90, "&Internal viewer"),
                button(102, ALWAYS, 102, 24, 90, "&External viewer"),
                button(103, ALWAYS, 196, 24, 96, "&Associated program"),
            ];
            spec.cancel_text = Some("Cancel");
            let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> =
                Box::new(move |_ctx, id| {
                    if (101..=103).contains(&id) {
                        choice_cb.set(id);
                        DlgAction::CloseOk
                    } else {
                        DlgAction::Stay
                    }
                });
            if run_dialog(
                (*app).hwnd,
                spec,
                DlgResult::default(),
                HashMap::new(),
                Some(callback),
            )
            .is_none()
            {
                return;
            }
            action = match choice.get() {
                102 => ViewerAction::External,
                103 => ViewerAction::Associated,
                _ => ViewerAction::Internal,
            };
        }
        if action == ViewerAction::UnpackAll {
            // "Unpack everything for": extract the whole archive
            // to a temp folder (so relative references resolve),
            // then open the entry from there.
            let owner = (*app).hwnd;
            let archive_worker = archive.clone();
            let slot = std::sync::Arc::new(std::sync::Mutex::new(
                None::<Result<PathBuf, String>>,
            ));
            let slot_worker = slot.clone();
            let outcome = run_worker(owner, "Opening file", move |_cancel| {
                let _guard = EnvGuard::new();
                let result = unique_temp_dir("view-all")
                    .map_err(|e| e.to_string())
                    .and_then(|dir| {
                        crate::extract_user(&archive_worker, dir.clone(), true)
                            .map(|_| dir)
                            .map_err(|e| e.to_string())
                    });
                if let Ok(mut s) = slot_worker.lock() {
                    *s = Some(result);
                }
                Ok(String::new())
            });
            if outcome.is_none() {
                return;
            }
            match slot.lock().ok().and_then(|mut s| s.take()) {
                Some(Ok(dir)) => {
                    let out = dir.join(entry.name.replace('\\', "/"));
                    let dir_identity = crate::stable_file_identity(&dir);
                    (*app).view_temp_dirs.push((dir, dir_identity));
                    (*app).last_view_file = Some(out.clone());
                    let identity = crate::stable_file_identity(&out);
                    if crate::file_identity_matches(&out, identity)
                        && shell_open(owner, "open", &out) {
                        log_line(&format!("Viewed {} -> {}", entry.name, out.display()));
                    } else {
                        err_box(owner, &format!("cannot open {}", out.display()));
                    }
                }
                Some(Err(e)) => err_box(owner, &format!("View failed: {e}")),
                None => {}
            }
            return;
        }
        if action == ViewerAction::External && !viewer.is_empty() {
            match view_entry_worker(app, archive, entry.clone(), false) {
                Some(Ok((out, identity))) => {
                    if crate::file_identity_matches(&out, identity)
                        && shell_execute_params(
                            (*app).hwnd,
                            &viewer,
                            &format!("\"{}\"", out.display()),
                        )
                    {
                        log_line(&format!("Viewed {} -> {}", entry.name, out.display()));
                    } else {
                        err_box(
                            (*app).hwnd,
                            &format!("Cannot start viewer program {viewer}."),
                        );
                    }
                }
                Some(Err(e)) => err_box((*app).hwnd, &format!("View failed: {e}")),
                None => {}
            }
            return;
        }
        if action == ViewerAction::Internal {
            match view_entry_worker(app, archive, entry.clone(), false) {
                Some(Ok(
                        ( out, identity))) => {
                    log_line(&format!("Viewed {} -> {}", entry.name, out.display()));
                    internal_viewer_dialog(app, &entry.name, &out, identity);
                }
                Some(Err(e)) => err_box((*app).hwnd, &format!("View failed: {e}")),
                None => {}
            }
            return;
        }
        // Associated program, and "ignore modifications" types:
        // open with the shell association; modifications to the
        // temp copy are never watched or repacked.
        match view_entry_worker(app, archive, entry.clone(), true) {
            Some(Ok((out, _identity))) => {
                log_line(&format!("Viewed {} -> {}", entry.name, out.display()));
            }
            Some(Err(e)) => err_box((*app).hwnd, &format!("View failed: {e}")),
            None => {}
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
        let mut seen: HashSet<String> = HashSet::new();
        let names: Vec<String> = rows
            .iter()
            .map(|r| r.info.name.clone())
            .filter(|n| seen.insert(n.clone()))
            .collect();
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
        let extra = (*app).name_op_extra(&names);
        let warning = if extra > 0 {
            format!(
                "\n\nWarning: delete acts by name and will also delete {extra} unselected duplicate/subtree entries."
            )
        } else {
            String::new()
        };
        // The confirmation names entries of the listed
        // version; if the file changed under the dialog,
        // deleting by name would act on a different one.
        let delete_identity = (*app).archive_identity;
        if archive_identity(&archive) != delete_identity {
            err_box(
                (*app).hwnd,
                "The archive changed since it was opened; reopen it before deleting.",
            );
            return;
        }
        if !confirm(
            (*app).hwnd,
            &format!(
                "Delete {} entr{} from {}?\n\n{listing}{more}{warning}",
                rows.len(),
                if rows.len() == 1 { "y" } else { "ies" },
                archive.display()
            ),
        ) {
            return;
        }
        let owner = (*app).hwnd;
        let archive_worker = archive.clone();
        let names_worker = names.clone();
        let outcome = run_worker(owner, "Deleting entries", move |_cancel| {
            let _guard = EnvGuard::new();
            if archive_identity(&archive_worker) != delete_identity {
                return Err(
                    "Delete failed: the archive changed since it was opened; reopen it and delete again"
                        .to_string(),
                );
            }
            crate::delete_entries(&archive_worker, &names_worker)
                .map(|()| {
                    format!(
                        "Deleted {} entries from {}",
                        names_worker.len(),
                        archive_worker.display()
                    )
                })
                .map_err(|e| format!("Delete failed: {e}"))
        });
        match outcome {
            Some(Ok(message)) => {
                log_line(&message);
                open_archive(app, archive);
            }
            Some(Err(e)) => err_box((*app).hwnd, &e),
            None => {}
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
        // The dialog renames an entry of the archive version
        // that was listed: if the file changed since it was
        // opened, the row may name a different entry now.
        let rename_identity = (*app).archive_identity;
        if archive_identity(&archive) != rename_identity {
            err_box(
                (*app).hwnd,
                "The archive changed since it was opened; reopen it before renaming.",
            );
            return;
        }
        // RENAMEDLG 221x92.
        let mut spec = DlgSpec::new("Rename", 221, 92);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 205, "New name:"),
            edit(101, ALWAYS, 8, 20, 205),
        ];
        let mut initial = DlgResult::default();
        initial
            .text
            .insert(101, row.info.name.trim_end_matches('/').to_string());
        spec.validate = Some(Box::new(|ctx: &DlgCtx| {
            let name = ctx.get(101);
            let name = name.trim();
            let ok = !name.is_empty()
                && name
                    .replace('\\', "/")
                    .split('/')
                    .all(|p| p == "." || safe_component(p));
            if !ok {
                err_box(ctx.hwnd, "Enter a valid entry name (no .., trailing dot/space, or reserved names).");
            }
            ok
        }));
        if let Some(result) = run_dialog((*app).hwnd, spec, initial, HashMap::new(), None) {
            let new_name = result.get(101).trim().to_string();
            if new_name.is_empty() || new_name == row.info.name.trim_end_matches('/') {
                return;
            }
            let extra = (*app).name_op_extra(&[row.info.name.clone()]);
            if extra > 0
                && !confirm(
                    (*app).hwnd,
                    &format!(
                        "Rename acts by name and will also rename {extra} unselected duplicate/subtree entries. Continue?"
                    ),
                )
            {
                return;
            }
            let owner = (*app).hwnd;
            let archive_worker = archive.clone();
            let old_name = row.info.name.clone();
            let new_worker = new_name.clone();
            let outcome = run_worker(owner, "Renaming entry", move |_cancel| {
                // A rename repacks the archive; the Add dialog's
                // compression choices (and any carried elevated
                // options, solid/overwrite/threads included)
                // must not silently recompress it. The neutral
                // guard clears the whole canonical set and
                // layers nothing back on; cleared values fall
                // back to the saved settings in the core.
                let _guard = EnvGuard::neutral();
                // Revalidate in the worker: the archive may
                // have changed while the dialog was open.
                if archive_identity(&archive_worker) != rename_identity {
                    return Err(
                        "Rename failed: the archive changed since it was opened; reopen it and rename again"
                            .to_string(),
                    );
                }
                crate::rename_entry(&archive_worker, &old_name, &new_worker)
                    .map(|()| format!("Renamed {old_name} -> {new_worker}"))
                    .map_err(|e| format!("Rename failed: {e}"))
            });
            match outcome {
                Some(Ok(message)) => {
                    log_line(&message);
                    open_archive(app, archive);
                }
                Some(Err(e)) => err_box((*app).hwnd, &e),
                None => {}
            }
        }
    }
}
fn do_print(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let Some(entry) = selected_file(app) else { return };
        match view_entry_worker(app, archive, entry.clone(), false) {
            Some(Ok((out, identity))) => {
                if crate::file_identity_matches(&out, identity)
                    && shell_open((*app).hwnd, "print", &out) {
                    log_line(&format!("Printed {}", entry.name));
                } else {
                    err_box(
                        (*app).hwnd,
                        &format!("Cannot print {}: no print handler for this file type.", entry.name),
                    );
                }
            }
            Some(Err(e)) => err_box((*app).hwnd, &format!("Print failed: {e}")),
            None => {}
        }
    }
}

/// Archive comment through the core, which dispatches on
/// the detected format and hides the ZIP lock marker. A raw
/// tail scan for an end record would forge a comment for
/// other formats from appended or inner ZIP data, and saving
/// that prefill would write the forged text into the archive.
fn archive_comment_text(path: &Path) -> String {
    crate::get_comment(path)
        .ok()
        .flatten()
        .unwrap_or_default()
}
/// Settings > Interface "Show archive comment": present a
/// non-empty archive comment read-only on open. Word wrap follows
/// "Word wrap in comment".
fn show_archive_comment(app: *mut App, archive: &Path) {
    unsafe {
        // Optional display: never block the UI on the env lock
        // behind a backgrounded operation.
        if env_op_active() {
            return;
        }
        let _guard = EnvGuard::new();
        let comment = crate::get_comment(archive)
            .ok()
            .flatten()
            .filter(|c| !c.trim().is_empty())
            .unwrap_or_default();
        if comment.trim().is_empty() {
            return;
        }
        let mut spec = DlgSpec::new("Archive comment", 320, 200);
        let mut edit = ctl(
            101,
            ALWAYS,
            CtlKind::Edit {
                password: false,
                multiline: true,
                readonly: true,
            },
            8,
            8,
            304,
            152,
            "",
        );
        edit.no_wrap = !setting_flag("comment_word_wrap");
        spec.controls = vec![edit];
        spec.ok_text = "Close";
        spec.cancel_text = None;
        let mut initial = DlgResult::default();
        initial
            .text
            .insert(101, comment.replace('\n', "\r\n").replace("\r\r\n", "\r\n"));
        let _ = run_dialog((*app).hwnd, spec, initial, HashMap::new(), None);
    }
}
fn comment_dialog(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        // The prefill is the listed version's comment;
        // saving it onto a changed file would overwrite
        // that version's comment with this one's.
        let comment_identity = (*app).archive_identity;
        if archive_identity(&archive) != comment_identity {
            err_box(
                (*app).hwnd,
                "The archive changed since it was opened; reopen it before editing the comment.",
            );
            return;
        }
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
            button(104, ALWAYS, 176, 166, 80, "&Find..."),
        ];
        if let Some(edit) = spec.controls.iter_mut().find(|c| c.id == 101) {
            edit.no_wrap = !setting_flag("comment_word_wrap");
        }
        let mut initial = DlgResult::default();
        initial.text.insert(101, archive_comment_text(&archive));
        let find_from = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            // Nested dialogs/boxes are owned by this dialog, so it is
            // disabled while they are up (not the main window).
            let owner = ctx.hwnd;
            match id {
                102 => {
                    if let Some(p) = open_file_dialog(owner, "Load comment", &[("Text files", "*.txt"), ("All files", "*.*")], None) {
                        match read_comment_file(&p) {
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
                104 => {
                    // FINDDLG in the comment text; repeated use
                    // continues after the previous match, wrapping.
                    if let Some((needle, whole, case)) = find_text_dialog(owner) {
                        let text = ctx.get(101);
                        match crate::find_in_text(
                            &text,
                            &needle,
                            whole,
                            case,
                            find_from.get(),
                        ) {
                            Some((start, end)) => {
                                find_from.set(end);
                                if let Some(edit) = ctx.controls.get(&101) {
                                    let to_utf16 = |byte: usize| {
                                        text[..byte.min(text.len())]
                                            .encode_utf16()
                                            .count()
                                    };
                                    ctx.focus(101);
                                    send(
                                        *edit,
                                        0x00B1, // EM_SETSEL
                                        to_utf16(start),
                                        to_utf16(end) as isize,
                                    );
                                    send(*edit, 0x00B7, 0, 0); // EM_SCROLLCARET
                                }
                            }
                            None => {
                                find_from.set(0);
                                err_box(
                                    owner,
                                    &format!("Cannot find \"{needle}\"."),
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
            DlgAction::Stay
        });
        if let Some(result) = run_dialog((*app).hwnd, spec, initial, HashMap::new(), Some(callback)) {
            let owner = (*app).hwnd;
            let archive_worker = archive.clone();
            let text = result.get(101).to_string();
            let outcome = run_worker(owner, "Setting comment", move |_cancel| {
                let _guard = EnvGuard::new();
                if archive_identity(&archive_worker) != comment_identity {
                    return Err(
                        "Comment failed: the archive changed since it was opened; reopen it and edit the comment again"
                            .to_string(),
                    );
                }
                crate::comment(&archive_worker, Some(&text))
                    .map(|()| format!("Comment set on {}", archive_worker.display()))
                    .map_err(|e| format!("Comment failed: {e}"))
            });
            match outcome {
                Some(Ok(message)) => {
                    log_line(&message);
                    open_archive(app, archive);
                }
                Some(Err(e)) => err_box((*app).hwnd, &e),
                None => {}
            }
        }
    }
}

fn sfx_dialog(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        // The script prefill reads the archive comment through
        // the core; refuse rather than freeze the UI on the env
        // lock or silently lose the existing script options.
        if env_op_active() {
            err_box(
                (*app).hwnd,
                "An operation is running; wait for it to finish before converting to SFX.",
            );
            return;
        }
        if archive_identity(&archive) != (*app).archive_identity {
            err_box(
                (*app).hwnd,
                "The archive changed since it was opened; reopen it before converting to SFX.",
            );
            return;
        }
        let src_identity = (*app).archive_identity;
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
        if same_file(&out, &archive) {
            err_box((*app).hwnd, "The SFX destination is the archive itself.");
            return;
        }
        if let Ok(exe) = std::env::current_exe() {
            if same_file(&out, &exe) {
                err_box(
                    (*app).hwnd,
                    "The SFX destination is the running program itself.",
                );
                return;
            }
        }
        if archive_identity(&archive) != src_identity {
            err_box(
                (*app).hwnd,
                "The archive changed while the SFX dialog was open; reopen it and convert again.",
            );
            return;
        }
        let out_identity = archive_identity(&out);
        let out_exists = std::fs::symlink_metadata(&out).is_ok();
        // SFX options, prefilled from any script already stored
        // in the archive comment; cancel aborts the conversion.
        let existing = {
            let _guard = EnvGuard::new();
            crate::get_comment(&archive)
        }
            .ok()
            .flatten()
            .map(|c| crate::SfxOptions::parse(&c))
            .unwrap_or_default();
        let Some(sfx_opts) = sfx_options_dialog((*app).hwnd, &existing) else {
            return;
        };
        // Shared conversion on a copy: ZIP/RAR payloads convert
        // as-is, anything else is converted to ZIP first; the
        // script/icon are applied and the payload verified
        // before the result is renamed over the destination, so
        // cancel/failure destroys neither destination nor archive.
        let owner = (*app).hwnd;
        let out_worker = out.clone();
        let outcome = run_worker(owner, "Creating SFX archive", move |cancel| {
            let mut guard = EnvGuard::new();
            let pairs = sfx_opts.env_pairs();
            let refs: Vec<(&str, Option<&str>)> =
                pairs.iter().map(|(k, v)| (*k, v.as_deref())).collect();
            guard.set(&refs);
            guard.set(&[
                ("RUSTAR_SFX", None),
                ("RUSTAR_SFX_FORMAT", None),
                ("RUSTAR_SFX_CLEAR", Some("1")),
                ("RUSTAR_AF", None),
                ("RUSTAR_COMMENT_TEXT", None),
                ("RUSTAR_COMMENT_FILE", None),
                ("RUSTAR_COMMENT_STDIN", None),
                ("RUSTAR_COMMENT_BYTES_FILE", None),
                ("RUSTAR_RR", None),
                ("RUSTAR_LOCK", None),
                ("RUSTAR_TEST_AFTER", None),
                ("RUSTAR_FORCE", Some("0")),
            ]);
            let result = (|| -> io::Result<PathBuf> {
                if archive_identity(&archive) != src_identity
                    || std::fs::symlink_metadata(&out_worker).is_ok() != out_exists
                    || archive_identity(&out_worker) != out_identity
                {
                    return Err(io::Error::other(
                        "the archive or destination changed before conversion started",
                    ));
                }
                let format = crate::detect(&archive)?;
                let payload = match format {
                    crate::Format::Zip | crate::Format::Rar => {
                        let ext = if matches!(format, crate::Format::Rar) {
                            "rar"
                        } else {
                            "zip"
                        };
                        let payload = unique_sibling_named(
                            &out_worker.with_extension(ext),
                            "sfx-payload",
                        );
                        let copy = (|| -> io::Result<()> {
                            let mut src = std::fs::File::open(&archive)?;
                            let mut dst = std::fs::File::create_new(&payload)?;
                            crate::copy_cancel(&mut src, &mut dst)?;
                            use std::io::Write;
                            dst.flush()
                        })();
                        if let Err(e) = copy {
                            let _ = std::fs::remove_file(&payload);
                            return Err(e);
                        }
                        payload
                    }
                    _ => {
                        let payload = unique_sibling_named(
                            &out_worker.with_extension("zip"),
                            "sfx-payload",
                        );
                        if let Err(e) = crate::convert(&archive, &payload) {
                            let _ = std::fs::remove_file(&payload);
                            return Err(e);
                        }
                        payload
                    }
                };
                if archive_identity(&archive) != src_identity {
                    let _ = std::fs::remove_file(&payload);
                    return Err(io::Error::other(
                        "the archive changed during conversion",
                    ));
                }
                if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = std::fs::remove_file(&payload);
                    return Err(io::Error::other("Cancelled."));
                }
                let exe_tmp = match crate::convert_to_sfx(&payload) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = std::fs::remove_file(&payload);
                        return Err(e);
                    }
                };
                if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = std::fs::remove_file(&exe_tmp);
                    return Err(io::Error::other("Cancelled."));
                }
                if std::fs::symlink_metadata(&out_worker).is_ok() != out_exists
                    || archive_identity(&out_worker) != out_identity
                {
                    let _ = std::fs::remove_file(&exe_tmp);
                    return Err(io::Error::other(
                        "the destination changed during conversion",
                    ));
                }
                crate::rename_preserving_mode(&exe_tmp, &out_worker).map_err(|e| {
                    let _ = std::fs::remove_file(&exe_tmp);
                    e
                })?;
                Ok(out_worker.clone())
            })();
            result
                .map(|p| format!("Created {}", p.display()))
                .map_err(|e| {
                    if e.to_string() == "Cancelled." {
                        "Cancelled.".to_string()
                    } else {
                        format!("SFX conversion failed: {e}")
                    }
                })
        });
        match outcome {
            Some(Ok(message)) => {
                log_line(&message);
                info_box((*app).hwnd, &message);
            }
            Some(Err(e)) => err_box((*app).hwnd, &e),
            None => {}
        }
    }
}

fn open_favorite(app: *mut App, fav: &str) {
    unsafe {
        let path = path_from_storage(fav);
        if path.is_dir() {
            (*app).archive = None;
            (*app).entries.clear();
            (*app).current_dir.clear();
            (*app).last_dir = path;
            (*app).refresh_rows();
        } else {
            open_archive(app, path);
        }
    }
}
fn favorites_add(app: *mut App) {
    unsafe {
        // Archive when inside one, current folder on disk.
        let target = match &(*app).archive {
            Some(p) => p.clone(),
            None => (*app).last_dir.clone(),
        };
        let key = path_to_storage(&target);
        if (*app).favorites.contains(&key) {
            info_box((*app).hwnd, "This is already in favorites.");
            return;
        }
        if (*app).favorites.len() >= 100 {
            err_box((*app).hwnd, "Favorites is full (100 entries).");
            return;
        }
        (*app).favorites.push(key);
        match save_lines(&favorites_path(), &(*app).favorites) {
            Ok(()) => info_box(
                (*app).hwnd,
                &format!("Added to favorites:\n{}", target.display()),
            ),
            Err(e) => err_box((*app).hwnd, &format!("Cannot save favorites: {e}")),
        }
    }
}
fn passwords_dialog(app: *mut App) {
    unsafe {
        let pw_edit = |id: i32, x: i32, y: i32, w: i32| {
            ctl(
                id,
                ALWAYS,
                CtlKind::Edit { password: true, multiline: false, readonly: false },
                x,
                y,
                w,
                13,
                "",
            )
        };
        let mut spec = DlgSpec::new("Password manager", 360, 286);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 90, "Master password:"),
            pw_edit(101, 100, 6, 160),
            button(102, ALWAYS, 266, 5, 60, "Unlock"),
            label(ALWAYS, 8, 26, 90, "Confirm master:"),
            pw_edit(111, 100, 24, 160),
            label(ALWAYS, 8, 44, 324, "Saved passwords (names only):"),
            ctl(103, ALWAYS, CtlKind::ListBox { multi: false }, 8, 56, 324, 70, ""),
            button(104, ALWAYS, 8, 130, 70, "Use"),
            button(105, ALWAYS, 82, 130, 70, "Delete"),
            label(ALWAYS, 8, 154, 90, "New name:"),
            edit(106, ALWAYS, 100, 152, 160),
            label(ALWAYS, 8, 172, 90, "Password:"),
            pw_edit(107, 100, 170, 160),
            button(108, ALWAYS, 266, 161, 66, "Save"),
            label(ALWAYS, 8, 194, 90, "New master:"),
            pw_edit(109, 100, 192, 160),
            label(ALWAYS, 8, 212, 90, "Confirm new:"),
            pw_edit(112, 100, 210, 160),
            button(110, ALWAYS, 266, 201, 86, "Change master"),
            label(
                ALWAYS,
                8,
                234,
                324,
                if crate::vault_exists() {
                    "Unlock with the master password. Use sets the saved password for this archive."
                } else {
                    "No vault yet: enter and confirm a master password, a name and a password, then Save to create it."
                },
            ),
        ];
        spec.ok_text = "Close";
        spec.cancel_text = None;
        let names = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
        let names_cb = names.clone();
        let app_ptr = app;
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            let owner = ctx.hwnd;
            let master = ctx.get(101);
            match id {
                102 => match crate::vault_list(&master) {
                    Ok(list) => {
                        ctx.list_items(103, &list);
                        *names_cb.borrow_mut() = list;
                        info_box(owner, "Password vault unlocked.");
                    }
                    Err(e) => err_box(owner, &format!("{e}")),
                },
                104 => {
                    if let Some(&sel) = ctx.list_sel(103).first() {
                        if let Some(name) = names_cb.borrow().get(sel).cloned() {
                            match crate::vault_get(&master, &name) {
                                Ok(pw) => {
                                    crate::set_password(Some(pw));
                                    crate::remove_carrier_env(
                                        "RUSTAR_PASSWORD",
                                    );
                                    (*app_ptr).password_bound = (*app_ptr).archive.clone();
                                    info_box(
                                        owner,
                                        &format!("Saved password {name:?} set for this archive."),
                                    );
                                }
                                Err(e) => err_box(owner, &format!("{e}")),
                            }
                        }
                    }
                }
                105 => {
                    if let Some(&sel) = ctx.list_sel(103).first() {
                        if let Some(name) = names_cb.borrow().get(sel).cloned() {
                            match crate::vault_delete(&master, &name) {
                                Ok(()) => {
                                    let list = crate::vault_list(&master).unwrap_or_default();
                                    ctx.list_items(103, &list);
                                    *names_cb.borrow_mut() = list;
                                }
                                Err(e) => err_box(owner, &format!("{e}")),
                            }
                        }
                    }
                }
                108 => {
                    let name = ctx.get(106);
                    // Creating the vault sets its master, so
                    // creation needs the confirmation to
                    // match; the locked add re-judges
                    // creation under the update lock.
                    let creation_confirmed = !master.is_empty()
                        && master == ctx.get(111);
                    if !crate::vault_exists() && !creation_confirmed {
                        err_box(
                            owner,
                            "Master passwords do not match; vault not created.",
                        );
                    } else {
                        match crate::vault_add_confirmed(
                            &master,
                            name.trim(),
                            &ctx.get(107),
                            creation_confirmed,
                        ) {
                        Ok(replaced) => {
                            ctx.set(107, "");
                            ctx.set(111, "");
                            let list = crate::vault_list(&master).unwrap_or_default();
                            ctx.list_items(103, &list);
                            *names_cb.borrow_mut() = list;
                            info_box(
                                owner,
                                if replaced {
                                    "Replaced the saved password in the vault."
                                } else {
                                    "Saved password stored in vault."
                                },
                            );
                        }
                            Err(e) => err_box(owner, &format!("{e}")),
                        }
                    }
                }
                110 => {
                    if ctx.get(109).is_empty() || ctx.get(109) != ctx.get(112) {
                        err_box(
                            owner,
                            "New master passwords do not match; master password not changed.",
                        );
                    } else {
                        match crate::vault_change_master(&master, &ctx.get(109)) {
                            Ok(()) => {
                                ctx.set(101, &ctx.get(109));
                                ctx.set(109, "");
                                ctx.set(112, "");
                                info_box(owner, "Master password changed.");
                            }
                            Err(e) => err_box(owner, &format!("{e}")),
                        }
                    }
                }
                _ => {}
            }
            DlgAction::Stay
        });
        let _ = run_dialog((*app).hwnd, spec, DlgResult::default(), HashMap::new(), Some(callback));
    }
}
fn favorites_organize(app: *mut App) {
    unsafe {
        // ORGFAVORITESDLG 280x172.
        let mut spec = DlgSpec::new("Organize favorites", 280, 196);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 264, "Favorites:"),
            ctl(101, ALWAYS, CtlKind::ListBox { multi: false }, 8, 20, 264, 96, ""),
            button(102, ALWAYS, 8, 122, 70, "Open"),
            button(103, ALWAYS, 82, 122, 70, "Remove"),
            button(104, ALWAYS, 156, 122, 90, "Add current"),
            button(105, ALWAYS, 8, 146, 70, "Rename"),
            button(106, ALWAYS, 82, 146, 34, "Up"),
            button(107, ALWAYS, 120, 146, 40, "Down"),
            ctl(108, ALWAYS, CtlKind::Edit { password: false, multiline: false, readonly: false }, 164, 146, 108, 14, ""),
        ];
        spec.ok_text = "Close";
        spec.cancel_text = None;
        let favorites = std::rc::Rc::new(std::cell::RefCell::new((*app).favorites.clone()));
        let fav_cb = favorites.clone();
        let app_ptr = app;
        // Opening is deferred until after this dialog closes: opening
        // (and its worker modal) under this modal would nest modals
        // with the wrong owner and mutate the main window beneath it.
        let to_open = std::rc::Rc::new(std::cell::RefCell::new(None::<PathBuf>));
        let to_open_cb = to_open.clone();
        let display = |favs: &[String]| -> Vec<String> {
            favs.iter()
                .map(|f| path_from_storage(f).display().to_string())
                .collect()
        };
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            match id {
                101 | 102 => {
                    if let Some(&sel) = ctx.list_sel(101).first() {
                        if let Some(path) = fav_cb.borrow().get(sel).cloned() {
                            *to_open_cb.borrow_mut() = Some(path_from_storage(&path));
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
                            ctx.list_items(101, &display(&favs.clone()));
                        }
                    }
                }
                104 => {
                    if let Some(archive) = (*app_ptr).archive.clone() {
                        let key = path_to_storage(&archive);
                        let mut favs = fav_cb.borrow_mut();
                        if !favs.contains(&key) && favs.len() < 100 {
                            favs.push(key);
                            let _ = save_lines(&favorites_path(), &favs);
                            ctx.list_items(101, &display(&favs.clone()));
                        }
                    }
                }
                105 => {
                    if let Some(&sel) = ctx.list_sel(101).first() {
                        let new_name = ctx.get(108).trim().to_string();
                        let mut favs = fav_cb.borrow_mut();
                        if crate::batch2::favorite_rename(&mut favs, sel, &new_name).is_ok() {
                            let _ = save_lines(&favorites_path(), &favs);
                            ctx.list_items(101, &display(&favs.clone()));
                        }
                    }
                }
                106 | 107 => {
                    if let Some(&sel) = ctx.list_sel(101).first() {
                        let mut favs = fav_cb.borrow_mut();
                        let _ = crate::batch2::favorite_move(&mut favs, sel, if id == 106 { -1 } else { 1 });
                        let _ = save_lines(&favorites_path(), &favs);
                        ctx.list_items(101, &display(&favs.clone()));
                    }
                }
                _ => {}
            }
            DlgAction::Stay
        });
        let mut lists = HashMap::new();
        lists.insert(101, display(&(*app).favorites.clone()));
        let _ = run_dialog((*app).hwnd, spec, DlgResult::default(), lists, Some(callback));
        (*app).favorites = favorites.borrow().clone();
        let path = to_open.borrow_mut().take();
        if let Some(path) = path {
            open_archive(app, path);
        }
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
            // Full bundle: [core] toml-ish + [extra] +
            // [favorites]. Legacy-decoded like the core
            // settings, so a non-UTF-8 value cannot drop
            // the bundle half; a malformed bundle refuses
            // whole instead of importing partially. Core
            // lands first, so a failed core save leaves the
            // current extra/favorites untouched.
            // One bounded read is the whole import: core
            // and bundle parse from the same bytes.
            let (settings, bundle) = match crate::read_settings_import(&p) {
                Ok(import) => import,
                Err(e) => {
                    err_box((*app).hwnd, &format!("Import failed: {e}"));
                    return;
                }
            };
            match crate::persist_imported_settings(&settings) {
                Ok(()) => {
                    let mut failure: Option<String> = None;
                    if let Some(bundle) = bundle {
                        // An empty section clears; an absent
                        // one leaves current values alone.
                        if let Some(extra) = bundle.get("extra") {
                            let map: HashMap<String, String> =
                                crate::batch2::bundle_extra(extra)
                                    .into_iter()
                                    .collect();
                            if let Err(e) = save_kv(&extra_path(), &map) {
                                failure = Some(e.to_string());
                            }
                        }
                        if failure.is_none() {
                            if let Some(favs) = bundle.get("favorites") {
                                let lines = crate::batch2::bundle_favorites(favs);
                                match save_lines(&favorites_path(), &lines) {
                                    Ok(()) => (*app).favorites = lines,
                                    Err(e) => failure = Some(e.to_string()),
                                }
                            }
                        }
                    }
                    apply_settings_env(&settings);
                    match failure {
                        Some(e) => err_box(
                            (*app).hwnd,
                            &format!("Core settings imported, bundle failed: {e}"),
                        ),
                        None => info_box(
                            (*app).hwnd,
                            &format!("Settings imported from {}", p.display()),
                        ),
                    }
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
            let path = dir.join("RustRAR.ini");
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
            if ini {
                // The ini form is the [RustRAR] key spelling
                // the importer reads back, not the core file
                // with a bundle appended: importing it must
                // restore these values, not defaults.
                let text = format!(
                    "[RustRAR]\nLevel={}\nMethod={}\nSolid={}\nOverwriteMode={}\nDictionaryBytes={}\nThreads={}\nUpdateMode={}\nDefaultProfile={}\nDefaultFormat={}\n",
                    settings.level.clamp(0, 9),
                    crate::ini_settings_value(&settings.method),
                    settings.solid as u8,
                    crate::ini_settings_value(&settings.overwrite_mode),
                    settings.dictionary,
                    settings.threads.min(64),
                    settings.update_mode.min(3),
                    crate::ini_settings_value(&settings.default_profile),
                    crate::ini_settings_value(&settings.default_format),
                );
                if crate::config_text_carries_secret_or_held(&text) {
                    err_box((*app).hwnd, "Export failed: the settings carry a secret");
                    return;
                }
                // The fixed ini name still gets the
                // live-file and alias-spelling refusal: a
                // config redirected onto this path must not
                // be replaced by the export subset.
                match crate::check_ini_export_target(&path)
                    .and_then(|()| crate::atomic_write(&path, text.as_bytes()))
                {
                    Ok(()) => info_box(
                        (*app).hwnd,
                        &format!("Settings exported to {}", path.display()),
                    ),
                    Err(e) => {
                        err_box((*app).hwnd, &format!("Export failed: {e}"))
                    }
                }
                return;
            }
            // One atomic write of core + bundle: reading
            // the file back and rewriting it in place
            // truncated the export on a read failure and
            // followed a planted symlink at the target.
            let bundle_result = (|| -> io::Result<()> {
                let mut sections = std::collections::BTreeMap::new();
                let extra: std::collections::BTreeMap<String,String> = load_kv(&extra_path()).into_iter().collect();
                sections.insert("extra".to_string(), extra);
                let favs: std::collections::BTreeMap<String,String> = (*app).favorites.iter().enumerate().map(|(i,f)|(format!("fav{i}"), f.clone())).collect();
                sections.insert("favorites".to_string(), favs);
                crate::save_settings_bundle_to(&settings, &path, &sections)
            })();
            match bundle_result {
                Ok(()) => info_box((*app).hwnd, &format!("Settings exported to {}", path.display())),
                Err(e) => err_box((*app).hwnd, &format!("Export failed: {e}")),
            }
        }
    }
}
/// Apply persisted settings to the process env, unless an
/// operation is running on another thread (a backgrounded
/// worker): then defer, and the outermost EnvGuard applies the
/// latest deferred settings when it drops. Settings themselves
/// are already persisted by the caller; only the env projection
/// waits, so it cannot change under the running operation.
fn apply_settings_env(s: &crate::Settings) {
    if env_guard_depth() > 0 {
        // The operating thread itself (EnvGuard re-application).
        apply_settings_env_locked(s);
        return;
    }
    match crate::env_try_lock() {
        Some(_lock) => apply_settings_env_locked(s),
        None => {
            *PENDING_SETTINGS_ENV
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(s.clone());
        }
    }
}
fn apply_settings_env_locked(s: &crate::Settings) {
    // Session defaults from persisted settings. Operation-specific
    // values (dialog password, force, volume, ...) are layered with
    // One extra snapshot for the whole projection: the
    // viewer, temp-folder, log, and remaining choices
    // come from one version of the file, never a mixture
    // a swap between per-key rereads could pair.
    let extra = extra_snapshot();
    // EnvGuard and restored to these afterwards.
    let threads = if s.threads > 0 {
        Some(s.threads.to_string())
    } else {
        extra
            .get("threads")
            .filter(|t| !t.trim().is_empty())
            .cloned()
    };
    let dictionary = if s.dictionary > 0 {
        s.dictionary.to_string()
    } else {
        let index = extra
            .get("dictionary")
            .and_then(|v| v.parse().ok())
            .unwrap_or(9usize)
            .min(DICTIONARY_LABELS.len() - 1);
        DICTIONARY_BYTES[index].to_string()
    };
    let encoding = extra
        .get("name_encoding")
        .cloned()
        .unwrap_or_else(|| "auto".into());
    set_env(&[
        ("RUSTAR_DICTIONARY", Some(&dictionary)),
        ("RUSTAR_NAME_ENCODING", Some(&encoding)),
        ("RUSTAR_LEVEL", Some(&s.level.to_string())),
        (
            "RUSTAR_METHOD",
            Some(if s.method.is_empty() { "default" } else { &s.method }),
        ),
        ("RUSTAR_SOLID", Some(if s.solid { "1" } else { "0" })),
        ("RUSTAR_OVERWRITE", Some(&s.overwrite_mode)),
        ("RUSTAR_THREADS", threads.as_deref()),
    ]);
    // Settings consumers: paths/compression/filelist/viewer/
    // integration/interface/security/system -> env for core
    // ops, through the shared core projection table.
    for &(key, env_key) in SETTINGS_ENV_PROJECTION {
        match extra.get(key) {
            Some(v) => std::env::set_var(env_key, v),
            None => std::env::remove_var(env_key),
        }
    }
}
fn clear_history(app: *mut App, owner: HWND) {
    unsafe {
        // CLEARHISTORY 270x62.
        let mut spec = DlgSpec::new("Clear history", 270, 62);
        spec.controls = vec![
            check(101, ALWAYS, 8, 2, 254, "Clear archive history"),
            check(102, ALWAYS, 8, 14, 254, "Clear favorites"),
            check(103, ALWAYS, 8, 26, 254, "Clear log file"),
        ];
        let mut initial = DlgResult::default();
        initial.checked.insert(101, true);
        let log = log_path();
        let log_identity = log_file_identity(&log);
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
                let _ = clear_log_at(&log, log_identity);
            }
            info_box(owner, "History cleared.");
        }
    }
}
fn view_log(app: *mut App) {
    unsafe {
        let path = log_path();
        if std::fs::symlink_metadata(&path).is_err() {
            let _ = crate::atomic_write(&path, b"");
        }
        let identity = log_file_identity(&path);
        let text = match crate::read_small_config(&path) {
            Some(raw) => crate::decode_config_text(&raw),
            None => "(log is too large to display)".to_string(),
        };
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
        let path_cb = path.clone();
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            match id {
                102 => {
                    if log_file_identity(&path_cb) != identity
                        || !shell_open(ctx.hwnd, "open", &path_cb) {
                        err_box(ctx.hwnd, "Cannot open the log file.");
                    }
                }
                103 => {
                    if clear_log_at(&path_cb, identity).is_ok() {
                    ctx.set(101, "");
                }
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
        // Cached totals pair only with the archive version
        // they were listed from.
        if crate::archive_identity(&archive).ok() != (*app).archive_identity {
            return None;
        }
        let (files, total, packed) = (*app).totals();
        let disk = std::fs::metadata(&archive).map(|m| m.len()).unwrap_or(0);
        let ratio = if total > 0 {
            format!("{:.1}%", packed as f64 * 100.0 / total as f64)
        } else {
            "-".to_string()
        };
        let comment = archive_comment_text(&archive);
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
            if crate::archive_locked(&archive) { "yes" } else { "no" },
            if comment.is_empty() { "(none)".to_string() } else { comment },
        ))
    }
}
/// Disk cluster size for the INFOFILE statistics, 0 when unknown.
fn cluster_size(path: &Path) -> u64 {
    let text = path.to_string_lossy().into_owned();
    let bytes = text.as_bytes();
    if bytes.len() < 3 || bytes[1] != b':' {
        return 0;
    }
    let root = wide(&format!("{}:\\", &text[..2]));
    let (mut sectors, mut bytes_per_sector, mut free, mut total) = (0u32, 0u32, 0u32, 0u32);
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceW(
            root: *const u16,
            sectors_per_cluster: *mut u32,
            bytes_per_sector: *mut u32,
            free_clusters: *mut u32,
            total_clusters: *mut u32,
        ) -> i32;
    }
    let ok = unsafe {
        GetDiskFreeSpaceW(
            root.as_ptr(),
            &mut sectors,
            &mut bytes_per_sector,
            &mut free,
            &mut total,
        )
    };
    if ok == 0 {
        0
    } else {
        sectors as u64 * bytes_per_sector as u64
    }
}

/// File identity for snapshot revalidation, from the core:
/// stable file identity, size, and modification/change
/// times, so a same-size replacement with restored
/// timestamps is still a change.
fn archive_identity(path: &Path) -> Option<crate::ArchiveIdentity> {
    crate::archive_identity(path).ok()
}

/// Advanced SFX options (INFOSFX button): the script fields the
/// built-in stub honors, persisted and applied on SFX conversion.
/// Archive information: the five original 225x227 pages
/// INFO / INFOCMT / INFOFILE / INFOOPT / INFOSFX at template
/// coordinates (original layout), sheet 225x273 with the framework
/// tab strip + OK/Cancel/Help row. Tab labels use the page names
/// from the templates (INFO and INFOFILE both caption "Info", so
/// they are shown as Archive / File to tell them apart).
/// Comment, Options and SFX pages are editable actions, applied
/// on OK through the core operations.
/// SFX script options as environment pairs, read from
/// the persisted settings at one moment. A dialog
/// captures them when it opens (and again only when its
/// own Advanced options page returns), so a settings
/// change underneath the open dialog is never applied
/// on the strength of a confirmation that never saw it.
fn sfx_env_snapshot() -> Vec<(&'static str, Option<String>)> {
    // One extra snapshot: the Setup command and the
    // fields around it come from one version, never a
    // mixture a swap between per-key rereads could pair.
    let extra = extra_snapshot();
    let non_empty = |key: &str| extra.get(key).filter(|v| !v.is_empty()).cloned();
    vec![
        ("RUSTAR_SFX_TITLE", non_empty("sfx_title")),
        ("RUSTAR_SFX_TEXT", non_empty("sfx_text")),
        ("RUSTAR_SFX_PATH", non_empty("sfx_path")),
        ("RUSTAR_SFX_SETUP", non_empty("sfx_setup")),
        (
            "RUSTAR_SFX_SILENT",
            Some(if extra.get("sfx_silent").map(|v| v.as_str()) == Some("1") { "1" } else { "0" }.to_string(),),
        ),
        (
            "RUSTAR_SFX_OVERWRITE",
            non_empty("sfx_overwrite").filter(|v| v != "0"),
        ),
    ]
}

fn info_dialog(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        // The prefill reads the archive through the core, whose
        // env and password store a backgrounded operation may
        // hold while it rewrites this archive. Refuse rather
        // than race it or freeze the UI on the env lock, and
        // read under the guard so the values are one snapshot.
        if env_op_active() {
            err_box(
                (*app).hwnd,
                "An operation is running; wait for it to finish before showing archive information.",
            );
            return;
        }
        let entries = (*app).entries.clone();
        let selected = (*app).selected_entries();
        // Pending-snapshot identity: the dialog edits are
        // computed against this snapshot (comment, recovery
        // percent, lock, SFX size), so applying them after
        // the archive changed underneath the open dialog
        // would overwrite the newer state with stale
        // decisions. The identity carries the content
        // digest, and a single archive is read from a
        // digest-proven snapshot copy: bracketing path
        // reads with identity checks would pair values
        // from a version swapped in for the reads and
        // back before the second check with the original's
        // identity. The worker revalidates the digest
        // before applying, with rollback on failure. The
        // neutral guard keeps dialog/carried operation
        // options out of the reads.
        let snapshot_copy = {
            let _guard = EnvGuard::neutral();
            crate::archive_snapshot_copy(&archive)
        };
        let (snapshot_identity, meta, comment) = match snapshot_copy {
            Ok(Some((copy, identity))) => {
                let read = {
                    let _guard = EnvGuard::neutral();
                    (
                        crate::archive_meta(&copy),
                        crate::get_comment(&copy)
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                    )
                };
                crate::remove_snapshot_copy(&copy);
                if crate::snapshot_set_recheck(&archive, 1).is_err()
                    || archive_identity(&archive) != Some(identity)
                {
                    err_box(
                        (*app).hwnd,
                        "The archive changed while its information was being read; nothing was shown. Try again.",
                    );
                    return;
                }
                (Some(identity), read.0, read.1)
            }
            Ok(None) => {
                // A set is bracketed by every part's
                // digest, not only the first file's
                // identity: an extra or swapped neighbour
                // during the reads refuses.
                let identity = archive_identity(&archive);
                let snapshot = crate::convert_snapshot_for_dialog(&archive);
                let read = {
                    let _guard = EnvGuard::neutral();
                    (
                        crate::archive_meta(&archive),
                        crate::get_comment(&archive)
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                    )
                };
                let verified = snapshot
                    .and_then(|snapshot| crate::convert_snapshot_verify_for_dialog(&snapshot))
                    .is_ok();
                if !verified || archive_identity(&archive) != identity {
                    err_box(
                        (*app).hwnd,
                        "The archive changed while its information was being read; nothing was shown. Try again.",
                    );
                    return;
                }
                (identity, read.0, read.1)
            }
            Err(_) => {
                err_box(
                    (*app).hwnd,
                    "The archive changed while its information was being read; nothing was shown. Try again.",
                );
                return;
            }
        };
        let snapshot_digest =
            snapshot_identity.and_then(|identity| identity.digest);
        // The cached entries and totals pair only with the
        // archive version they were listed from; an external
        // replacement since opening must not mix its fresh
        // metadata with the old listing.
        if snapshot_identity != (*app).archive_identity {
            err_box(
                (*app).hwnd,
                "The archive changed since it was opened; reopen it before showing archive information.",
            );
            return;
        }
        let (files, total, packed) = (*app).totals();
        let folders = entries.iter().filter(|e| e.is_dir).count();
        let ratio = if total > 0 {
            format!("{:.1}%", packed as f64 * 100.0 / total as f64)
        } else {
            String::new()
        };
        let yes_no = |v: Option<bool>| match v {
            Some(true) => "Yes".to_string(),
            Some(false) => "No".to_string(),
            None => String::new(),
        };
        // INFOFILE basis: the selection, or every entry.
        let basis: Vec<crate::EntryInfo> = if selected.is_empty() {
            entries.clone()
        } else {
            selected
        };
        let basis_files: Vec<&crate::EntryInfo> =
            basis.iter().filter(|e| !e.is_dir).collect();
        let basis_total: u64 = basis_files.iter().map(|e| e.size).sum();
        let basis_packed: u64 = basis_files.iter().filter_map(|e| e.packed).sum();
        let basis_archives = basis_files
            .iter()
            .filter(|e| {
                let n = e.name.to_lowercase();
                [".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".zst"]
                    .iter()
                    .any(|ext| n.ends_with(ext))
            })
            .count();
        let cluster = cluster_size(&archive);
        let (real_size, slack) = if cluster > 0 {
            let real: u64 = basis_files
                .iter()
                .map(|e| e.size.div_ceil(cluster) * cluster)
                .sum();
            (thousands(real), thousands(real.saturating_sub(basis_total)))
        } else {
            (String::new(), String::new())
        };
        let prognosis_ratio = if basis_total > 0 {
            format!("{:.1}%", basis_packed as f64 * 100.0 / basis_total as f64)
        } else {
            String::new()
        };
        let estimate_auto = extra_flag("info_estimate_auto");
        let archive_name = archive
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let archive_time = snapshot_identity
            .and_then(|identity| identity.modified)
            .filter(|(secs, _)| *secs >= 0)
            .map(|(secs, _)| crate::fmt_unix_time(secs as u64))
            .unwrap_or_default();
        let original_items = vec![archive_name.clone(), archive_time];
        let sfx_module = std::env::current_exe()
            .ok()
            .and_then(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "RustRAR".to_string());
        let current_recovery = meta.recovery_percent.unwrap_or(0);

        let mut spec = DlgSpec::new("Archive information", 225, 273);
        spec.tabs = vec!["Archive", "Comment", "File", "Options", "SFX"];
        spec.help_button = true;
        let logo = png_to_hbitmap(LOGO_PNG);
        // INFO (tab 0): icon left, rows start at x=51.
        let mut controls = vec![
            ctl(
                0,
                0,
                CtlKind::Bitmap(logo.map(|(b, _, _)| b).unwrap_or_default()),
                4,
                6,
                43,
                43,
                "",
            ),
            ctl(0, 0, CtlKind::CenterLabel, 51, 6, 169, 8, &archive_name),
        ];
        let info_row = |controls: &mut Vec<Ctl>, y: i32, name: &str, value: String| {
            controls.push(label(0, 51, y, 93, name));
            controls.push(value_label(0, 145, y, 75, &value));
        };
        info_row(
            &mut controls,
            17,
            "Version to extract",
            meta.version_to_extract.clone().unwrap_or_default(),
        );
        info_row(
            &mut controls,
            26,
            "Original OS",
            meta.original_os.clone().unwrap_or_default(),
        );
        controls.push(ctl(0, 0, CtlKind::Etched, 51, 41, 170, 1, ""));
        info_row(&mut controls, 47, "Total folders", folders.to_string());
        info_row(&mut controls, 56, "Total files", files.to_string());
        info_row(&mut controls, 65, "Total size", thousands(total));
        info_row(&mut controls, 74, "Packed size", thousands(packed));
        info_row(&mut controls, 83, "Ratio", ratio);
        controls.push(ctl(0, 0, CtlKind::Etched, 51, 97, 170, 1, ""));
        controls.push(label(0, 51, 104, 104, "SFX module size"));
        // A hybrid file has no single module size: naming
        // the layers keeps a forced zero from reading as a
        // plain archive with no module to remove.
        let sfx_size_text = if meta.hybrid_sfx {
            "ZIP+RAR layers".to_string()
        } else {
            thousands(meta.sfx_size)
        };
        controls.push(value_label(0, 155, 104, 65, &sfx_size_text));
        info_row(
            &mut controls,
            113,
            "Main comment",
            yes_no(Some(meta.has_comment)),
        );
        controls.push(label(0, 51, 122, 74, "Encryption"));
        controls.push(value_label(0, 125, 122, 95, &yes_no(meta.encryption)));
        controls.push(ctl(0, 0, CtlKind::Etched, 51, 137, 170, 1, ""));
        info_row(
            &mut controls,
            143,
            "Dictionary size",
            meta.dictionary_size.map(thousands).unwrap_or_default(),
        );
        info_row(
            &mut controls,
            152,
            "Recovery record",
            meta.recovery_percent
                .map(|p| format!("{p}%"))
                .unwrap_or_default(),
        );
        info_row(
            &mut controls,
            161,
            "Archive lock",
            yes_no(Some(meta.locked)),
        );
        controls.push(ctl(0, 0, CtlKind::Etched, 51, 175, 170, 1, ""));
        // Original name/time are stored by neither ZIP nor our RAR
        // writer; the rows stay blank instead of showing the
        // current file name as if it were the original.
        info_row(&mut controls, 182, "Original name", String::new());
        info_row(&mut controls, 191, "Original time", String::new());
        // INFOCMT (tab 1)
        controls.extend([
            label(1, 8, 7, 208, "Archive &comment"),
            ctl(
                2102,
                1,
                CtlKind::Edit {
                    password: false,
                    multiline: true,
                    readonly: false,
                },
                8,
                18,
                208,
                183,
                "",
            ),
            button(2103, 1, 8, 207, 119, "Load comment from &file"),
        ]);
        // INFOFILE (tab 2)
        controls.push(group(2, 8, 8, 208, 109, "File statistics"));
        let file_row = |controls: &mut Vec<Ctl>, y: i32, name: &str, value: String| {
            controls.push(label(2, 18, y, 115, name));
            controls.push(value_label(2, 137, y, 70, &value));
        };
        controls.push(label(2, 18, 22, 105, "Status"));
        controls.push(value_label(2, 127, 22, 80, "Done"));
        controls.push(ctl(0, 2, CtlKind::Etched, 9, 33, 208, 1, ""));
        file_row(&mut controls, 37, "Files", basis_files.len().to_string());
        file_row(
            &mut controls,
            46,
            "Folders",
            basis.iter().filter(|e| e.is_dir).count().to_string(),
        );
        file_row(&mut controls, 55, "Archives", basis_archives.to_string());
        controls.push(ctl(0, 2, CtlKind::Etched, 9, 66, 208, 1, ""));
        file_row(&mut controls, 70, "Total size", thousands(basis_total));
        controls.push(ctl(0, 2, CtlKind::Etched, 9, 81, 208, 1, ""));
        file_row(
            &mut controls,
            86,
            "Cluster size",
            if cluster > 0 {
                thousands(cluster)
            } else {
                String::new()
            },
        );
        file_row(&mut controls, 95, "Real files size", real_size);
        file_row(&mut controls, 104, "Files slack", slack);
        controls.push(group(2, 8, 126, 208, 92, "Compression prognosis"));
        controls.push(ctl(
            0,
            2,
            CtlKind::Bitmap(logo.map(|(b, _, _)| b).unwrap_or_default()),
            20,
            139,
            48,
            48,
            "",
        ));
        controls.push(button(3117, 2, 12, 200, 50, "&Estimate"));
        let prog_row =
            |controls: &mut Vec<Ctl>, id: i32, y: i32, name: &str, value: &str| {
                controls.push(label(2, 66, y, 90, name));
                controls.push(ctl(id, 2, CtlKind::RightLabel, 157, y, 50, 8, value));
            };
        prog_row(
            &mut controls,
            3111,
            139,
            "Status",
            if estimate_auto { "Done" } else { "Idle" },
        );
        controls.push(ctl(0, 2, CtlKind::Etched, 66, 150, 151, 1, ""));
        prog_row(
            &mut controls,
            3112,
            154,
            "Ratio",
            if estimate_auto { &prognosis_ratio } else { "" },
        );
        let prognosis_packed = thousands(basis_packed);
        prog_row(
            &mut controls,
            3113,
            163,
            "Packed size",
            if estimate_auto { &prognosis_packed } else { "" },
        );
        prog_row(
            &mut controls,
            3114,
            172,
            "Estimated time",
            if estimate_auto { "0:00" } else { "" },
        );
        controls.push(ctl(0, 2, CtlKind::Etched, 66, 184, 151, 1, ""));
        controls.push(check(3118, 2, 65, 186, 142, "Start &automatically"));
        controls.push(ctl(0, 2, CtlKind::Etched, 66, 199, 151, 1, ""));
        controls.push(ctl(3115, 2, CtlKind::Progress, 66, 203, 142, 9, ""));
        // INFOOPT (tab 3)
        controls.extend([
            group(3, 8, 8, 208, 45, "Protect archive"),
            label(3, 14, 20, 192, "Set the &recovery record size to"),
            ctl(
                4101,
                3,
                CtlKind::Edit {
                    password: false,
                    multiline: false,
                    readonly: false,
                },
                22,
                34,
                31,
                12,
                "",
            ),
            updown(4102, 3, 43, 34, 4101, 0, 100),
            label(3, 57, 35, 153, "percent of the archive size"),
            group(3, 8, 63, 208, 34, "Create recovery volumes"),
            ctl(
                4103,
                3,
                CtlKind::Edit {
                    password: false,
                    multiline: false,
                    readonly: false,
                },
                22,
                77,
                35,
                12,
                "",
            ),
            updown(4104, 3, 47, 77, 4103, 0, 100),
            label(3, 61, 78, 149, "recovery &volumes"),
            group(3, 8, 106, 208, 29, "Lock archive"),
            check(4106, 3, 14, 118, 192, "Disable archive &modifications"),
            group(3, 8, 144, 208, 30, "Original archive name and time"),
            combo_h(
                4113,
                3,
                14,
                156,
                95,
                75,
                &[
                    original_items[0].as_str(),
                    original_items[1].as_str(),
                ],
            ),
            button(4114, 3, 115, 155, 95, "&Copy to clipboard"),
        ]);
        // INFOSFX (tab 4). The module list is a ListBox at the
        // template SysListView32 rect; the only module RustRAR
        // can add is its own stub.
        controls.extend([
            group(4, 8, 8, 208, 51, "Select command"),
            radio(5104, 4, 14, 19, 192, "Do &not change SFX module", true),
            radio(5105, 4, 14, 31, 192, "&Add a new SFX module", false),
            radio(
                5106,
                4,
                14,
                43,
                192,
                "&Remove the already existing module from the archive",
                false,
            ),
            label(4, 8, 68, 208, "Select SFX &module"),
            ctl(
                5103,
                4,
                CtlKind::ListBox { multi: false },
                8,
                79,
                208,
                114,
                "",
            ),
            button(5107, 4, 8, 203, 117, "Ad&vanced SFX options..."),
        ]);
        spec.controls = controls;
        let sfx_size = meta.sfx_size;
        let hybrid_sfx = meta.hybrid_sfx;
        spec.validate = Some(Box::new(move |ctx| {
            let percent: u32 = match ctx.get(4101).trim().parse() {
                Ok(p) => p,
                Err(_) => {
                    err_box(ctx.hwnd, "Enter a recovery record size in percent.");
                    return false;
                }
            };
            if percent > 1000 {
                err_box(ctx.hwnd, "Recovery record size must be 0-1000 percent.");
                return false;
            }
            if percent == 0 && current_recovery > 0 {
                err_box(
                    ctx.hwnd,
                    "Removing an existing recovery record is not supported.",
                );
                return false;
            }
            match ctx.get(4103).trim().parse::<u32>() {
                Ok(v) if v <= 100 => {}
                _ => {
                    err_box(ctx.hwnd, "Enter 0-100 recovery volumes.");
                    return false;
                }
            }
            if hybrid_sfx && (ctx.checked(5105) || ctx.checked(5106)) {
                err_box(
                    ctx.hwnd,
                    "This file carries more than one archive layer; its SFX module cannot be added or removed as one archive.",
                );
                return false;
            }
            if ctx.checked(5105) && sfx_size > 0 {
                err_box(ctx.hwnd, "This archive already has an SFX module.");
                return false;
            }
            if ctx.checked(5106) && sfx_size == 0 {
                err_box(ctx.hwnd, "This archive has no SFX module to remove.");
                return false;
            }
            true
        }));
        let mut initial = DlgResult::default();
        initial
            .text
            .insert(2102, comment.replace('\n', "\r\n"));
        initial
            .text
            .insert(4101, current_recovery.to_string());
        initial.text.insert(4103, "0".to_string());
        initial.checked.insert(4106, meta.locked);
        initial.checked.insert(3118, estimate_auto);
        initial.checked.insert(5104, true);
        if estimate_auto {
            initial.progress.insert(3115, 100);
        }
        let mut initial_lists = HashMap::new();
        initial_lists.insert(5103, vec![sfx_module]);
        initial.list_sel.insert(5103, vec![0]);
        let estimate_values = (
            prognosis_ratio.clone(),
            prognosis_packed.clone(),
        );
        let copy_items = original_items.clone();
        // SFX options captured at open; only this
        // dialog's Advanced page refreshes the capture.
        let sfx_capture = std::rc::Rc::new(std::cell::RefCell::new(
            sfx_env_snapshot(),
        ));
        let sfx_capture_cb = sfx_capture.clone();
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> =
            Box::new(move |ctx, id| {
                match id {
                    2103 => {
                        if let Some(p) = open_file_dialog(
                            ctx.hwnd,
                            "Load comment",
                            &[("Text files", "*.txt"), ("All files", "*.*")],
                            None,
                        ) {
                            match read_comment_file(&p) {
                                Ok(text) => {
                                    ctx.set(2102, &text.replace('\n', "\r\n"))
                                }
                                Err(e) => err_box(
                                    ctx.hwnd,
                                    &format!("Cannot read {}: {e}", p.display()),
                                ),
                            }
                        }
                    }
                    3117 => {
                        // The archive already exists, so the
                        // prognosis is its actual packed size and
                        // ratio for the selected entries.
                        ctx.set(3111, "Done");
                        ctx.set(3112, &estimate_values.0);
                        ctx.set(3113, &estimate_values.1);
                        ctx.set(3114, "0:00");
                        ctx.set_progress(3115, 100);
                    }
                    4114 => {
                        let item = copy_items
                            .get(ctx.combo_sel(4113))
                            .cloned()
                            .unwrap_or_default();
                        if !clipboard_set_text(ctx.hwnd, &item) {
                            err_box(ctx.hwnd, "Cannot access the clipboard.");
                        }
                    }
                    5107 => {
                        sfx_options_kv_dialog(ctx.hwnd);
                        *sfx_capture_cb.borrow_mut() =
                            sfx_env_snapshot();
                    }
                    _ => {}
                }
                DlgAction::Stay
            });
        let Some(result) =
            run_dialog((*app).hwnd, spec, initial, initial_lists, Some(callback))
        else {
            return;
        };
        // Persist only an actual change from the value
        // the dialog opened with, so confirming does not
        // overwrite a settings change made underneath it.
        if result.is_checked(3118) != estimate_auto {
            extra_set(&[(
                "info_estimate_auto",
                if result.is_checked(3118) { "1" } else { "0" },
            )]);
        }
        let new_comment = result.get(2102).replace("\r\n", "\n");
        let comment_changed = new_comment != comment;
        let percent: u32 = result.get(4101).trim().parse().unwrap_or(0);
        let volumes: u32 = result.get(4103).trim().parse().unwrap_or(0);
        let lock_changed = result.is_checked(4106) != meta.locked;
        let sfx_add = result.is_checked(5105);
        let sfx_remove = result.is_checked(5106);
        if !comment_changed
            && percent == current_recovery
            && volumes == 0
            && !lock_changed
            && !sfx_add
            && !sfx_remove
        {
            return;
        }
        // SFX script options travel through the
        // environment, as in the Add flow, from the
        // capture taken when the dialog opened (refreshed
        // only by its Advanced page), never reread from
        // settings after the confirmation. The guard is
        // created inside the worker: holding it (and the
        // env lock) on the UI thread across run_worker
        // would deadlock against the worker's own guard.
        let sfx_env: Vec<(&'static str, Option<String>)> = if sfx_add {
            sfx_capture.borrow().clone()
        } else {
            Vec::new()
        };
        let Some(snapshot_digest) = snapshot_digest else {
            err_box(
                (*app).hwnd,
                "The archive changed since it was opened; reopen it before applying archive information.",
            );
            return;
        };
        let actions = crate::ArchiveInfoActions {
            unlock: lock_changed && !result.is_checked(4106),
            comment: comment_changed.then(|| new_comment.clone()),
            sfx_add,
            sfx_remove,
            protect_percent: (percent != current_recovery
                && percent > 0)
                .then_some(percent),
            recovery_volumes: volumes,
            lock: lock_changed && result.is_checked(4106),
        };
        let owner = (*app).hwnd;
        let archive_worker = archive.clone();
        let slot = std::sync::Arc::new(std::sync::Mutex::new(None::<PathBuf>));
        let slot_worker = slot.clone();
        let outcome = run_worker(owner, "Applying archive options", move |_cancel| {
            // Neutral guard: only the SFX options chosen in
            // this dialog layer over the cleared set; dialog
            // or carried operation options never reach the
            // comment/lock/protect steps.
            let mut guard = EnvGuard::neutral();
            let refs: Vec<(&str, Option<&str>)> =
                sfx_env.iter().map(|(k, v)| (*k, v.as_deref())).collect();
            guard.set(&refs);
            // Digest-bound application with rollback: the
            // edits run only on the exact version the
            // dialog showed, rechecked before every step,
            // and a failed step restores the original.
            let (current, done) = crate::apply_archive_info_actions(
                &archive_worker,
                snapshot_digest,
                &actions,
            )?;
            if let Ok(mut s) = slot_worker.lock() {
                *s = Some(current.clone());
            }
            Ok(format!(
                "{}: {}",
                current.display(),
                done.join(", ")
            ))
        });
        match outcome {
            Some(Ok(message)) => {
                log_line(&message);
                if let Some(path) = slot.lock().ok().and_then(|mut s| s.take()) {
                    open_archive(app, path);
                }
            }
            Some(Err(e)) => {
                err_box((*app).hwnd, &e);
                open_archive(app, archive);
            }
            None => {}
        }
    }
}
fn generate_report(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        if archive_identity(&archive) != (*app).archive_identity {
            err_box(
                (*app).hwnd,
                "The archive changed since it was opened; reopen it before generating a report.",
            );
            return;
        }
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
        let info = archive_info_text(app);
        let entries = (*app).entries.clone();
        let owner = (*app).hwnd;
        let out_worker = out.clone();
        let outcome = run_worker(owner, "Generating report", move |cancel| {
            let mut text = String::new();
            text.push_str(&format!(
                "RustRAR report\r\nArchive: {}\r\n\r\n",
                archive.display()
            ));
            if let Some(info) = info {
                text.push_str(&info);
                text.push_str("\r\n\r\n");
            }
            text.push_str(&format!(
                "{:<60} {:>14} {:>14} {:<18} {}\r\n",
                "Name", "Size", "Packed", "Modified", "CRC32"
            ));
            for e in &entries {
                if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err("Cancelled.".to_string());
                }
                text.push_str(&format!(
                    "{:<60} {:>14} {:>14} {:<18} {}\r\n",
                    e.name,
                    thousands(e.size),
                    e.packed.map(thousands).unwrap_or_default(),
                    e.modified,
                    e.crc.map(|c| format!("{c:08X}")).unwrap_or_default()
                ));
            }
            if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("Cancelled.".to_string());
            }
            std::fs::write(&out_worker, text)
                .map(|()| format!("Report written to {}", out_worker.display()))
                .map_err(|e| format!("Report failed: {e}"))
        });
        match outcome {
            Some(Ok(message)) => {
                log_line(&message);
                if confirm(
                    (*app).hwnd,
                    &format!("Report written to {}.\n\nOpen it now?", out.display()),
                ) {
                    let _ = shell_open((*app).hwnd, "open", &out);
                }
            }
            Some(Err(e)) => err_box((*app).hwnd, &e),
            None => {}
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
        // Extract the selection to a unique temp folder (never a
        // predictable path, never recursively deleted) and put
        // CF_HDROP on the clipboard, like Explorer copy.
        let dir = match unique_temp_dir("clip") {
            Ok(d) => d,
            Err(e) => {
                err_box((*app).hwnd, &format!("Cannot create temp folder: {e}"));
                return;
            }
        };
        let entries: Vec<crate::EntryInfo> = (*app).selected_entries();
        let slot = std::sync::Arc::new(std::sync::Mutex::new(
            None::<(Vec<PathBuf>, Vec<String>)>,
        ));
        let slot_worker = slot.clone();
        let dir_worker = dir.clone();
        let owner = (*app).hwnd;
        let outcome = run_worker(owner, "Copying files", move |cancel| {
            let _guard = EnvGuard::new();
            let mut files: Vec<PathBuf> = Vec::new();
            let mut errors: Vec<String> = Vec::new();
            for e in &entries {
                if cancel.load(std::sync::atomic::Ordering::SeqCst)
                    || crate::cancel_requested()
                {
                    return Err("Cancelled.".to_string());
                }
                let Some(mut target) = safe_target(&dir_worker, &e.name, true) else {
                    errors.push(format!("{}: unsafe path", e.name));
                    continue;
                };
                if std::fs::symlink_metadata(&target).is_ok() {
                    target = unique_target(&target);
                }
                match stream_entry_to(&archive, e.index, &dir_worker, &target, false) {
                    Ok(()) => files.push(target),
                    Err(err) => errors.push(format!("{}: {err}", e.name)),
                }
            }
            if let Ok(mut s) = slot_worker.lock() {
                *s = Some((files, errors));
            }
            Ok(String::new())
        });
        if outcome.is_none() {
            return;
        }
        let Some((files, errors)) = slot.lock().ok().and_then(|mut s| s.take()) else {
            return;
        };
        if files.is_empty() {
            remove_temp_tree(&dir, wipe_temp_now(crate::password().is_some()));
            err_box(
                (*app).hwnd,
                &format!("Nothing copied.\n{}", errors.join("\n")),
            );
            return;
        }
        let identity = crate::stable_file_identity(&dir);
        (*app).view_temp_dirs.push((dir.clone(), identity));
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
        // Benchmark the real compression path in memory on a worker;
        // cancellation is honored between passes via check_cancel.
        let owner = (*app).hwnd;
        let outcome = run_worker(owner, "Benchmark", move |_cancel| {
            let _guard = EnvGuard::new();
            match crate::run_benchmark(128 * 1024 * 1024) {
                Ok(r) => Ok(format!(
                    "Benchmark\r\n\r\nDictionary: {} KiB\r\nThreads: {}\r\nProcessed: {} bytes\r\nPacked: {} bytes\r\nTime: {:.2} s\r\nResult: {:.0} KB/s",
                    thousands(r.dictionary / 1024),
                    r.threads,
                    thousands(r.processed),
                    thousands(r.compressed),
                    r.secs,
                    r.kb_per_sec()
                )),
                Err(e) => Err(format!("Benchmark failed: {e}")),
            }
        });
        match outcome {
            Some(Ok(message)) => {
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
            Some(Err(e)) => err_box((*app).hwnd, &e),
            None => {}
        }
    }
}
fn do_scan(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let identity = (*app).archive_identity;
        if archive_identity(&archive) != identity {
            err_box(
                (*app).hwnd,
                "The archive changed since it was opened; reopen it before scanning.",
            );
            return;
        }
        if crate::load_settings().scan_cmd.trim().is_empty() {
            // Settings > Security "Propose to select virus
            // scanner": offer Settings, or just report it.
            if setting_flag("propose_virus_scanner") {
                if confirm(
                    (*app).hwnd,
                    "No virus scan command is configured.\n\nOpen Settings to configure one?",
                ) {
                    settings_dialog(app, crate::wizard_settings::TAB_SECURITY);
                }
            } else {
                err_box(
                    (*app).hwnd,
                    "No virus scan command is configured.",
                );
            }
            return;
        }
        let owner = (*app).hwnd;
        let outcome = run_worker(owner, "Scanning archive", move |_cancel| {
            let _guard = EnvGuard::neutral();
            if archive_identity(&archive) != identity {
                return Err(
                    "the archive changed before scanning started".to_string()
                );
            }
            crate::scan_archive(&archive)
                .map(|()| "Scan finished: no threats reported.".to_string())
                .map_err(|e| format!("Scan: {e}"))
        });
        match outcome {
            Some(Ok(message)) => info_box((*app).hwnd, &message),
            Some(Err(e)) => err_box((*app).hwnd, &e),
            None => {}
        }
    }
}
fn convert_dialog(app: *mut App) {
    unsafe {
        // The dialog converts the archive version that is
        // open, not whatever later replaces it at the same
        // path: a changed archive must be reopened first,
        // as with archive information.
        if let Some(p) = &(*app).archive {
            if archive_identity(p) != (*app).archive_identity {
                err_box(
                    (*app).hwnd,
                    "The archive changed since it was opened; reopen it before converting.",
                );
                return;
            }
        }
        let src = match (*app).archive.clone() {
            Some(p) => Some(p),
            None => open_file_dialog((*app).hwnd, "Convert archives", ARCHIVE_FILTER, None),
        };
        let Some(src) = src else { return };
        let src_identity = archive_identity(&src);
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
        if same_file(&out, &src) {
            err_box((*app).hwnd, "The converted archive would overwrite the source.");
            return;
        }
        if archive_identity(&src) != src_identity {
            err_box(
                (*app).hwnd,
                "The archive changed while the convert dialog was open; reopen it and convert again.",
            );
            return;
        }
        let out_identity = archive_identity(&out);
        let out_exists = std::fs::symlink_metadata(&out).is_ok();
        // The save dialog confirmed overwrite; convert needs force for
        // an existing target. The neutral guard keeps the
        // Add dialog's and settings' operation choices from
        // binding this conversion; it restores afterwards.
        let owner = (*app).hwnd;
        let src_worker = src.clone();
        let out_worker = out.clone();
        let outcome = run_worker(owner, "Converting archive", move |_cancel| {
            let mut guard = EnvGuard::neutral();
            guard.set(&[("RUSTAR_FORCE", Some("1"))]);
            if archive_identity(&src_worker) != src_identity
                || std::fs::symlink_metadata(&out_worker).is_ok() != out_exists
                || archive_identity(&out_worker) != out_identity
            {
                return Err(
                    "Convert failed: the archive or destination changed before conversion started"
                        .into(),
                );
            }
            crate::convert(&src_worker, &out_worker)
                .map(|()| {
                    format!(
                        "Converted {} -> {}",
                        src_worker.display(),
                        out_worker.display()
                    )
                })
                .map_err(|e| format!("Convert failed: {e}"))
        });
        match outcome {
            Some(Ok(message)) => {
                log_line(&message);
                if confirm(
                    (*app).hwnd,
                    &format!("Converted to {}.\n\nOpen the converted archive?", out.display()),
                ) {
                    open_archive(app, out);
                }
            }
            Some(Err(e)) => err_box((*app).hwnd, &e),
            None => {}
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
        // Exact reconstruction defaults to fixed.<name>;
        // salvage into a new ZIP defaults to rebuilt.<stem>.zip.
        let stem = src.file_stem().unwrap_or_default().to_string_lossy();
        let name = src.file_name().unwrap_or_default().to_string_lossy();
        let is_rar =
            name.to_lowercase().ends_with(".rar") || name.to_lowercase().ends_with(".exe");
        let default_out = if is_rar {
            format!("fixed.{name}")
        } else {
            format!("rebuilt.{stem}.zip")
        };
        let Some(out) = save_file_dialog(
            (*app).hwnd,
            "Repair archive",
            SAVE_ARCHIVE_FILTER,
            &default_out,
            if is_rar { "rar" } else { "zip" },
        ) else {
            return;
        };
        if same_file(&out, &src) {
            err_box((*app).hwnd, "The repaired archive would overwrite the source.");
            return;
        }
        // The confirmation binds to these exact versions
        // (digest included): a source or destination
        // swapped after the dialog is not repaired over.
        let src_identity = archive_identity(&src);
        let out_identity = archive_identity(&out);
        let out_exists = std::fs::symlink_metadata(&out).is_ok();
        let owner = (*app).hwnd;
        let src_worker = src.clone();
        let out_worker = out.clone();
        let outcome = run_worker(owner, "Repairing archive", move |_cancel| {
            // Neutral guard: carried dialog operation
            // options never bind a fixed repair action.
            let mut guard = EnvGuard::neutral();
            guard.set(&[("RUSTAR_FORCE", Some("1"))]);
            if archive_identity(&src_worker) != src_identity
                || std::fs::symlink_metadata(&out_worker).is_ok()
                    != out_exists
                || archive_identity(&out_worker) != out_identity
            {
                return Err(
                    "Repair failed: the archive or destination changed before repair started"
                        .into(),
                );
            }
            crate::repair(&src_worker, Some(&out_worker))
                .map(|()| {
                    format!(
                        "Repaired {} -> {}",
                        src_worker.display(),
                        out_worker.display()
                    )
                })
                .map_err(|e| format!("Repair failed: {e}"))
        });
        match outcome {
            Some(Ok(message)) => {
                log_line(&message);
                if confirm(
                    (*app).hwnd,
                    &format!("Repaired archive written to {}.\n\nOpen it?", out.display()),
                ) {
                    open_archive(app, out);
                }
            }
            Some(Err(e)) => err_box((*app).hwnd, &e),
            None => {}
        }
    }
}
fn protect_dialog(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let archive_identity_open = archive_identity(&archive);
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
            extra_get("recovery_percent").unwrap_or_else(|| "3".into()),
        );
        if let Some(result) = run_dialog((*app).hwnd, spec, initial, HashMap::new(), None) {
            let percent: u32 = match result.get(101).trim().parse() {
                Ok(p) if (1..=50).contains(&p) => p,
                _ => {
                    err_box((*app).hwnd, "Enter a recovery record size from 1 to 50 percent.");
                    return;
                }
            };
            if extra_get("recovery_percent").as_deref()
                != Some(percent.to_string().as_str())
            {
                extra_set(&[("recovery_percent", &percent.to_string())]);
            }
            let owner = (*app).hwnd;
            let archive_worker = archive.clone();
            let outcome = run_worker(owner, "Adding recovery record", move |_cancel| {
                let _guard = EnvGuard::neutral();
                if archive_identity(&archive_worker)
                    != archive_identity_open
                {
                    return Err(
                        "Protect failed: the archive changed while the dialog was open"
                            .into(),
                    );
                }
                crate::protect(&archive_worker, percent)
                    .map(|()| {
                        format!(
                            "Recovery record added to {}",
                            archive_worker.display()
                        )
                    })
                    .map_err(|e| format!("Protect failed: {e}"))
            });
            match outcome {
                Some(Ok(message)) => {
                    log_line(&message);
                    info_box((*app).hwnd, "Recovery record added.");
                    open_archive(app, archive);
                }
                Some(Err(e)) => err_box((*app).hwnd, &e),
                None => {}
            }
        }
    }
}
fn lock_dialog(app: *mut App) {
    unsafe {
        let Some(archive) = require_archive(app) else { return };
        let archive_identity_open = archive_identity(&archive);
        let locked = crate::archive_locked(&archive);
        if archive_identity(&archive) != archive_identity_open {
            err_box(
                (*app).hwnd,
                "The archive changed while it was being read; try again.",
            );
            return;
        }
        let question = if locked {
            format!(
                "{} is locked. Unlock it so it can be modified again?",
                archive.display()
            )
        } else {
            format!(
                "Lock {}?\n\nA locked archive cannot be modified by RustRAR.",
                archive.display()
            )
        };
        if !confirm((*app).hwnd, &question) {
            return;
        }
        let owner = (*app).hwnd;
        let archive_worker = archive.clone();
        let outcome = run_worker(owner, "Locking archive", move |_cancel| {
            let _guard = EnvGuard::neutral();
            if archive_identity(&archive_worker)
                != archive_identity_open
                || crate::archive_locked(&archive_worker) != locked
            {
                return Err(
                    "Lock failed: the archive changed while the dialog was open"
                        .into(),
                );
            }
            crate::lock_archive(&archive_worker, !locked)
                .map(|()| {
                    format!(
                        "{} {}",
                        if locked { "Unlocked" } else { "Locked" },
                        archive_worker.display()
                    )
                })
                .map_err(|e| format!("Lock failed: {e}"))
        });
        match outcome {
            Some(Ok(message)) => {
                log_line(&message);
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
            Some(Err(e)) => err_box((*app).hwnd, &e),
            None => {}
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
        // FILELISTCOLUMNS 363x171: Outside (101-110) and Inside
        // (111-120) groups, OK/Cancel/Default.
        let mut spec = DlgSpec::new("Select file list columns", 363, 171);
        spec.controls.push(group(ALWAYS, 7, 6, 170, 134, "Outside of archives"));
        spec.controls.push(group(ALWAYS, 185, 6, 170, 134, "Inside of archives"));
        for (i, name) in crate::mainui::COLUMNS.iter().enumerate() {
            let label = if i == crate::mainui::COL_PATH {
                "Path in flat folders view"
            } else {
                name
            };
            spec.controls.push(check(
                101 + i as i32,
                ALWAYS,
                14,
                16 + i as i32 * 12,
                160,
                label,
            ));
            spec.controls.push(check(
                111 + i as i32,
                ALWAYS,
                192,
                16 + i as i32 * 12,
                160,
                label,
            ));
        }
        spec.controls.push(button(121, ALWAYS, 226, 148, 80, "De&fault"));
        let mut initial = DlgResult::default();
        for i in 0..10 {
            initial.checked.insert(101 + i as i32, (*app).col_sets[0].visible[i]);
            initial.checked.insert(111 + i as i32, (*app).col_sets[1].visible[i]);
        }
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> =
            Box::new(|ctx, id| {
                if id == 121 {
                    for i in 0..10 {
                        let v = crate::mainui::DEFAULT_VISIBLE[i];
                        ctx.set_checked(101 + i as i32, v);
                        ctx.set_checked(111 + i as i32, v);
                    }
                }
                DlgAction::Stay
            });
        if let Some(result) =
            run_dialog(owner, spec, initial, HashMap::new(), Some(callback))
        {
            for i in 0..10 {
                (*app).col_sets[0].visible[i] =
                    result.is_checked(101 + i as i32);
                (*app).col_sets[1].visible[i] =
                    result.is_checked(111 + i as i32);
            }
            (*app).col_sets[0].visible[0] = true; // Name always stays
            (*app).col_sets[1].visible[0] = true;
            (*app).persist_columns();
            (*app).apply_column_visibility();
        }
    }
}
fn themes_dialog(app: *mut App) {
    unsafe {
        let themes_dir = config_dir().join("themes");
        let mut spec = DlgSpec::new("Organize themes", 300, 196);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 284, "Themes:"),
            ctl(101, ALWAYS, CtlKind::ListBox { multi: false }, 8, 20, 284, 100, ""),
            button(102, ALWAYS, 8, 126, 90, "&Install..."),
            button(103, ALWAYS, 104, 126, 90, "&Remove"),
            label(ALWAYS, 8, 146, 284, "Install a theme package (.zip with theme.txt, or a theme .txt); select to apply."),
        ];
        spec.ok_text = "Close";
        spec.cancel_text = None;
        fn names(dir: &Path) -> Vec<String> {
            let mut v = vec!["Default theme".to_string(), "Dark theme".to_string()];
            v.extend(crate::batch2::theme_list(dir));
            v
        }
        let mut lists = HashMap::new();
        let theme_names = names(&themes_dir);
        let selected_pkg = extra_get("theme_package").unwrap_or_default();
        let initial_sel = theme_names.iter().position(|n| *n == selected_pkg)
            .unwrap_or(if dark_theme() { 1 } else { 0 });
        lists.insert(101, theme_names);
        let mut initial = DlgResult::default();
        initial.list_sel.insert(101, vec![initial_sel]);
        let owner = (*app).hwnd;
        let dir_cb = themes_dir.clone();
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            if id == 102 {
                if let Some(path) = open_file_dialog(
                    owner,
                    "Install theme package",
                    &[("Theme packages", "*.zip;*.txt"), ("All files", "*.*")],
                    None,
                ) {
                    match crate::batch2::theme_install_package(&dir_cb, &path) {
                        Ok(name) => {
                            let v = names(&dir_cb);
                            let pos = v.iter().position(|n| *n == name).unwrap_or(0);
                            ctx.list_items(101, &v);
                            if let Some(h) = ctx.controls.get(&101) {
                                send(*h, LB_SETCURSEL, pos, 0);
                            }
                        }
                        Err(e) => {
                            msg_box(owner, &format!("Cannot install theme: {e}"), "Organize themes", 0x10);
                        }
                    }
                }
            } else if id == 103 {
                if let Some(&sel) = ctx.list_sel(101).first() {
                    if sel >= 2 {
                        if let Some(name) = ctx.list_text(101, sel) {
                            match crate::batch2::theme_remove(&dir_cb, &name) {
                                Ok(()) => {
                                    if extra_get("theme_package").as_deref() == Some(&name) {
                                        extra_set(&[("theme_package", "")]);
                                    }
                                    ctx.list_items(101, &names(&dir_cb));
                                    if let Some(h) = ctx.controls.get(&101) {
                                        send(*h, LB_SETCURSEL, 0, 0);
                                    }
                                }
                                Err(e) => {
                                    msg_box(owner, &format!("Cannot remove theme: {e}"), "Organize themes", 0x10);
                                }
                            }
                        }
                    }
                }
            }
            DlgAction::Stay
        });
        if let Some(result) = run_dialog(owner, spec, initial, lists, Some(callback)) {
            let sel = result.list_sel.get(&101).and_then(|v| v.first()).copied().unwrap_or(0);
            // Re-read names: Install/Remove may have changed the list.
            let current = names(&themes_dir);
            match sel {
                0 => extra_set(&[("theme", "default"), ("theme_package", "")]),
                1 => extra_set(&[("theme", "dark"), ("theme_package", "")]),
                i => {
                    if let Some(name) = current.get(i) {
                        extra_set(&[("theme_package", name.as_str())]);
                        if let Ok(kv) = crate::batch2::theme_load(&themes_dir, name) {
                            if let Some(v) = kv.get("toolbar_size_set") {
                                extra_set(&[("toolbar_size_set", v.as_str())]);
                            }
                        }
                    }
                }
            }
            (*app).apply_theme_colors();
        }
        (*app).update_enablement();
    }
}

// ---------------------------------------------------------------------------
// Add dialog: "Archive name and parameters", 288x200 dialog units, tabs
// General / Advanced / Options / Files / Backup / Time / Comment.
// ---------------------------------------------------------------------------
const LEVEL_NAMES: &[&str] = &["Store", "Fastest", "Fast", "Normal", "Good", "Best"];
// Internal levels for Store/Fastest/Fast/Normal/Good/Best, matching
// CLI -m0..-m5 mapping (Normal = 5 = -m3).
const LEVEL_VALUES: [i64; 6] = [0, 1, 3, 5, 7, 9];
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
// Original combo items (string table): When done 1790-1795, File
// paths 1090-1093, Include files 890-902, Archive time 910-913.
// Defaults are the original first/default entries: Keep PC running,
// Store relative paths, Of any time, Current system time, and
// compression Normal (LEVEL_NAMES[3], settings default level 5).
const WHEN_DONE_NAMES: &[&str] = &[
    "Keep PC running",
    "Turn PC off",
    "Hibernate",
    "Sleep",
    "Restart PC",
    "Close RustRAR",
];
const FILE_PATH_NAMES: &[&str] = &[
    "Store relative paths",
    "Store full paths",
    "Do not store paths",
    "Store full paths including the drive letter",
];
const INCLUDE_FILE_NAMES: &[&str] = &[
    "Of any time",
    "Modification older than",
    "Modification newer than",
    "Modified before",
    "Modified after",
    "Creation older than",
    "Creation newer than",
    "Created before",
    "Created after",
    "Access older than",
    "Access newer than",
    "Accessed before",
    "Accessed after",
];
const ARCHIVE_TIME_NAMES: &[&str] = &[
    "Current system time",
    "Original archive time",
    "Latest file time",
    "Specified time",
];
const DICT_PRESETS: &[&str] = &[
    "64", "128", "256", "512", "1", "2", "4", "8", "16", "32", "64", "128", "256", "512", "1",
];
const SPLIT_PRESETS: &[&str] = &["", "10", "100", "700", "1", "4"];

/// Advanced tab "Compression...": PACKDETAILS template layout
/// (275x226) for the filter radios, plus the algorithm/threads/
/// encrypt-names controls this core actually honors, below them.
/// Choices persist in extra kv; create_from_add reads them.
fn compression_options_dialog(owner: HWND) {
    unsafe {
        let extra = load_kv(&extra_path());
        let get = |k: &str| extra.get(k).cloned().unwrap_or_default();
        let mut spec = DlgSpec::new("Advanced compression parameters", 275, 300);
        spec.help_button = true;
        // Filter radios are stored but the core has no RAR filter
        // writer switches for them yet: disabled, never faked.
        spec.disabled_ids = vec![102, 103, 104, 106, 107, 108, 110, 111, 112, 113];
        spec.controls = vec![
            group(ALWAYS, 10, 7, 253, 53, "Long range search"),
            radio(102, ALWAYS, 17, 18, 101, "Auto", true),
            radio(103, ALWAYS, 17, 30, 101, "Always on", false),
            radio(104, ALWAYS, 17, 42, 101, "Disable", false),
            group(ALWAYS, 10, 66, 253, 53, "Delta compression"),
            radio(106, ALWAYS, 17, 77, 101, "Auto", true),
            radio(107, ALWAYS, 17, 89, 101, "Always on", false),
            radio(108, ALWAYS, 17, 101, 101, "Disable", false),
            group(ALWAYS, 10, 125, 253, 53, "Executable compression"),
            radio(110, ALWAYS, 17, 136, 200, "Auto", true),
            radio(111, ALWAYS, 17, 148, 200, "Always on", false),
            radio(112, ALWAYS, 17, 160, 200, "Disable", false),
            check(113, ALWAYS, 10, 184, 253, "&Exhaustive search"),
            label(ALWAYS, 10, 204, 120, "Compression algorithm"),
            combo(114, ALWAYS, 10, 214, 120, METHOD_NAMES),
            label(ALWAYS, 140, 204, 120, "Number of threads"),
            edit(115, ALWAYS, 140, 214, 60),
            check(116, ALWAYS, 10, 238, 253, "Encrypt file names"),
        ];
        let settings = crate::load_settings();
        let mut initial = DlgResult::default();
        for id in [102, 106, 110] {
            initial.checked.insert(id, true);
        }
        initial.combo.insert(114, method_index(&settings.method));
        initial.text.insert(115, get("threads"));
        initial.checked.insert(116, get("encrypt_names") == "1");
        if let Some(result) = run_dialog(owner, spec, initial, HashMap::new(), None) {
            let method = METHOD_VALUES[result.combo_sel(114).min(6)];
            let mut s = crate::load_settings();
            s.method = method.to_string();
            let _ = crate::save_settings(&s);
            extra_set(&[
                ("threads", result.get(115).trim()),
                ("encrypt_names", if result.is_checked(116) { "1" } else { "0" }),
            ]);
        }
    }
}

/// Advanced tab "SFX options...": title/text/path/setup/silent/
/// overwrite, persisted and passed to the SFX payload script env.
fn sfx_options_kv_dialog(owner: HWND) {
    unsafe {
        let extra = load_kv(&extra_path());
        let get = |k: &str| extra.get(k).cloned().unwrap_or_default();
        let mut spec = DlgSpec::new("Advanced SFX options", 275, 226);
        spec.help_button = true;
        spec.controls = vec![
            label(ALWAYS, 10, 7, 253, "SFX &title"),
            edit(101, ALWAYS, 10, 17, 253),
            label(ALWAYS, 10, 35, 253, "SFX &text"),
            ctl(102, ALWAYS, CtlKind::Edit { password: false, multiline: true, readonly: false }, 10, 45, 253, 48, ""),
            label(ALWAYS, 10, 99, 253, "Default &path"),
            edit(103, ALWAYS, 10, 109, 253),
            label(ALWAYS, 10, 127, 253, "&Setup program"),
            edit(104, ALWAYS, 10, 137, 253),
            check(105, ALWAYS, 10, 157, 253, "Si&lent mode"),
            label(ALWAYS, 10, 173, 120, "&Overwrite mode"),
            combo(106, ALWAYS, 140, 171, 123, &["Ask", "Overwrite", "Skip"]),
        ];
        let mut initial = DlgResult::default();
        initial.text.insert(101, get("sfx_title"));
        initial.text.insert(102, get("sfx_text"));
        initial.text.insert(103, get("sfx_path"));
        initial.text.insert(104, get("sfx_setup"));
        initial.checked.insert(105, get("sfx_silent") == "1");
        initial.combo.insert(
            106,
            match get("sfx_overwrite").as_str() {
                "overwrite" => 1,
                "skip" => 2,
                _ => 0,
            },
        );
        if let Some(result) = run_dialog(owner, spec, initial, HashMap::new(), None) {
            extra_set(&[
                ("sfx_title", result.get(101)),
                ("sfx_text", result.get(102)),
                ("sfx_path", result.get(103)),
                ("sfx_setup", result.get(104)),
                ("sfx_silent", if result.is_checked(105) { "1" } else { "0" }),
                (
                    "sfx_overwrite",
                    ["ask", "overwrite", "skip"][result.combo_sel(106).min(2)],
                ),
            ]);
        }
    }
}

/// Grey Add-dialog options the chosen format cannot honor, and
/// uncheck them so a stale check never reaches the worker:
/// solid/dictionary RAR+7z, SFX/recovery/lock/comment RAR+ZIP,
/// password anything but TAR, compression level anything but
/// plain TAR. Indices follow crate::ADD_FORMATS.
fn add_format_from_ctx(ctx: &DlgCtx) -> usize {
    if ctx.checked(105) {
        1
    } else if ctx.checked(123) {
        2
    } else if ctx.checked(124) {
        3 + ctx.combo_sel(125).min(4)
    } else {
        0
    }
}
fn add_format_from_result(result: &DlgResult) -> usize {
    if result.is_checked(105) {
        1
    } else if result.is_checked(123) {
        2
    } else if result.is_checked(124) {
        3 + result.combo_sel(125).min(4)
    } else {
        0
    }
}
fn add_format_enable(ctx: &DlgCtx, format: usize) {
    let rar = format == 0;
    let zip = format == 1;
    let seven = format == 2;
    let tar = format >= 3;
    ctx.enable(125, tar);
    ctx.enable(106, format != 3);
    ctx.enable(107, rar || seven);
    ctx.enable(121, rar || seven);
    for (id, on) in [
        (111, rar || zip),
        (112, rar || seven),
        (113, rar || zip),
        (115, rar || zip),
    ] {
        ctx.enable(id, on);
        if !on {
            ctx.set_checked(id, false);
        }
    }
    ctx.enable(116, !tar);
    ctx.enable(205, rar || zip);
    ctx.enable(207, rar);
    ctx.enable(209, rar || zip);
    for id in [701, 702, 703] {
        ctx.enable(id, rar || zip);
    }
}

fn add_dialog(app: *mut App, files: Vec<PathBuf>) {
    unsafe {
        // Default profile: its full snapshot seeds the dialog.
        let default_profile = crate::load_settings().default_profile;
        if !default_profile.is_empty() {
            let _ = crate::profile_apply(&default_profile, true);
        }
        let settings = crate::load_settings();
        let extra = load_kv(&extra_path());
        let get = |k: &str| extra.get(k).cloned().unwrap_or_default();
        // Initial format: open archive's extension, else the
        // persisted default_format setting.
        let initial_format = if std::env::var_os("RUSTRAR_GUI_EVIDENCE").is_some() {
            std::env::var("RUSTRAR_EVIDENCE_FORMAT")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|f| *f < crate::ADD_FORMATS.len())
        } else {
            None
        }
        .or_else(|| {
            (*app)
                .archive
                .as_ref()
                .and_then(|a| crate::add_format_index_for_name(&a.to_string_lossy()))
        })
        .unwrap_or_else(|| crate::add_format_index(&get("default_format")));
        // 288x200 tab page + tab strip + OK/Cancel/Help row.
        let mut spec = DlgSpec::new("Archive name and parameters", 288, 246);
        spec.tabs = vec![
            "General", "Advanced", "Options", "Files", "Backup", "Time", "Comment",
        ];
        spec.help_button = true;
        // Tabs 2-7 use the original 288x200 template layouts
        // (GETARCADV/OPT/FILES/BACKUP/TIME/CMT coordinates and
        // mnemonics). Controls wired to the same env switches the
        // CLI uses (-ow/-os/-ol/-oh/-dr/-dw/-x/-ms/-ieml/-ao/-ac/
        // -dh/-ver/-ts/-tl/-tk). Disabled, never faked, where the
        // core has no writer support: Background archiving (211),
        // Wait if other copies are active (212), Quick open
        // information (305-307), BLAKE2 (308), identical-file
        // references (309), original name/time (310), Erase
        // destination disk contents (501), High precision time
        // (604) and Preserve source access time (605).
        spec.disabled_ids = vec![211, 212, 305, 306, 307, 308, 309, 310, 501, 604, 605];
        // Format-incompatible options start greyed (add_format_enable
        // keeps them in sync when the format radios change).
        {
            let f = initial_format;
            let mut off: Vec<i32> = Vec::new();
            if f == 3 { off.push(106); }
            if f != 0 && f != 2 { off.extend([107, 121, 112]); }
            if f != 0 && f != 1 { off.extend([111, 113, 115, 205, 209, 701, 702, 703]); }
            if f >= 3 { off.push(116); } else { off.push(125); }
            if f != 0 { off.push(207); }
            spec.disabled_ids.extend(off);
        }
        let profile_label = if settings.default_profile.is_empty() {
            "Default Profile".to_string()
        } else {
            format!("Default Profile: {}", settings.default_profile)
        };
        spec.controls = vec![
            // General: resource coordinates, 288x200 page.
            label(0, 10, 9, 170, "&Archive name"),
            edit_combo(
                101,
                0,
                10,
                20,
                269,
                // Archive history in the combo, unless Settings >
                // Interface "Allow history in dialogs" is off.
                if setting_flag("history_in_dialogs") {
                    (*app)
                        .history
                        .iter()
                        .map(|h| path_from_storage(h).display().to_string())
                        .collect()
                } else {
                    Vec::new()
                },
                false,
            ),
            button(102, 0, 229, 4, 50, "&Browse..."),
            label(0, 10, 38, 112, &profile_label),
            button(103, 0, 10, 47, 112, "Pro&files..."),
            group(0, 10, 70, 112, 53, "Archive format"),
            radio(104, 0, 21, 80, 35, "&RAR", true),
            radio(105, 0, 83, 80, 32, "&ZIP", false),
            radio(123, 0, 21, 92, 35, "&7z", false),
            radio(124, 0, 83, 92, 32, "&TAR", false),
            // TAR subtype, enabled only while TAR is selected.
            combo(125, 0, 21, 104, 94, &["tar", "tar.gz", "tar.bz2", "tar.xz", "tar.zst"]),
            label(0, 10, 125, 112, "&Compression method"),
            combo(106, 0, 10, 134, 112, LEVEL_NAMES),
            label(0, 10, 148, 112, "D&ictionary size"),
            // Editable CBS_DROPDOWN (template style 0x50210042):
            // presets plus a typed custom size, e.g. 1536 KB.
            edit_combo(107, 0, 10, 157, 80, DICT_PRESETS.iter().map(|s| s.to_string()).collect(), false),
            combo(121, 0, 92, 157, 30, &["KB", "MB", "GB"]),
            label(0, 10, 171, 112, "Split to &volumes, size"),
            edit_combo(108, 0, 10, 180, 80, SPLIT_PRESETS.iter().map(|s| s.to_string()).collect(), false),
            combo(122, 0, 92, 180, 30, &["MB", "GB", "KB"]),
            label(0, 133, 38, 146, "&Update mode"),
            combo(109, 0, 133, 47, 146, &["Add and replace files", "Add and update files", "Freshen existing files only", "Synchronize archive contents"]),
            group(0, 133, 70, 146, 88, "Archiving options"),
            check(110, 0, 140, 81, 134, "&Delete files after archiving"),
            check(111, 0, 140, 93, 134, "Create SF&X archive"),
            check(112, 0, 140, 105, 134, "Create &solid archive"),
            check(113, 0, 140, 117, 134, "Add r&ecovery record"),
            check(114, 0, 140, 129, 134, "&Test archived files"),
            check(115, 0, 140, 141, 134, "&Lock archive"),
            button(116, 0, 133, 172, 146, "Set &password..."),
            // Advanced (GETARCADV template coordinates)
            group(1, 10, 7, 160, 64, "NTFS options"),
            check(201, 1, 17, 18, 150, "Save file &security"),
            check(202, 1, 17, 30, 150, "Save file s&treams"),
            check(203, 1, 17, 42, 150, "Store symbolic &links as links"),
            check(204, 1, 17, 54, 150, "Store &hard links as links"),
            group(1, 179, 7, 99, 35, "Recovery &record"),
            edit(205, 1, 185, 20, 35),
            label(1, 222, 22, 54, "percent"),
            group(1, 10, 77, 160, 44, "Volumes"),
            check(206, 1, 17, 88, 150, "Pause after each &volume"),
            edit(207, 1, 17, 103, 35),
            label(1, 54, 105, 113, "r&ecovery volumes"),
            button(208, 1, 179, 57, 99, "&Compression..."),
            button(209, 1, 179, 81, 99, "SF&X options..."),
            label(1, 179, 100, 99, "When &done"),
            combo(210, 1, 179, 110, 99, WHEN_DONE_NAMES),
            group(1, 10, 127, 268, 40, "System"),
            check(211, 1, 17, 138, 255, "&Background archiving"),
            check(212, 1, 17, 150, 255, "&Wait if other RustRAR copies are active"),
            // Options (GETARCOPT)
            group(2, 10, 7, 128, 68, "Delete mode"),
            radio(301, 2, 17, 18, 118, "&Delete files", true),
            radio(302, 2, 17, 30, 118, "Move files to &Recycle Bin", false),
            radio(303, 2, 17, 42, 118, "&Wipe files", false),
            check(304, 2, 17, 58, 118, "Wipe &encrypted files"),
            group(2, 150, 7, 128, 68, "Quick open information"),
            radio(305, 2, 157, 18, 118, "Do &not add", true),
            radio(306, 2, 157, 30, 118, "Add for &larger files", false),
            radio(307, 2, 157, 42, 118, "Add for all &files", false),
            group(2, 10, 81, 268, 52, "Archive features"),
            check(308, 2, 17, 92, 255, "Use &BLAKE2 file checksum"),
            check(309, 2, 17, 104, 255, "Save &identical files as references"),
            check(310, 2, 17, 116, 255, "Save &original archive name and time"),
            label(2, 10, 138, 268, "Additional &switches"),
            edit(311, 2, 10, 147, 268),
            // Files (GETARCFILES)
            label(3, 10, 11, 206, "Files to &add"),
            edit(401, 3, 10, 20, 206),
            button(402, 3, 219, 19, 60, "A&ppend..."),
            label(3, 10, 35, 206, "Files to e&xclude"),
            edit(403, 3, 10, 44, 206),
            button(404, 3, 219, 43, 60, "Appe&nd..."),
            label(3, 10, 59, 206, "Files to s&tore without compression"),
            edit(405, 3, 10, 68, 206),
            label(3, 10, 87, 206, "&File paths"),
            combo(406, 3, 10, 97, 206, FILE_PATH_NAMES),
            group(3, 10, 116, 269, 76, "Archive"),
            check(407, 3, 16, 126, 257, "Put each file to &separate archive"),
            check(408, 3, 26, 138, 247, "Use d&ouble extensions for archives"),
            check(409, 3, 26, 150, 247, "C&reate separate archives in subfolders"),
            check(410, 3, 16, 162, 257, "Send archive by &email to"),
            edit_combo(411, 3, 26, 175, 117, Vec::new(), false),
            check(412, 3, 152, 175, 121, "and then &delete"),
            // Backup (GETARCBACKUP)
            group(4, 10, 7, 269, 88, "Backup options"),
            check(501, 4, 17, 18, 254, "&Erase destination disk contents before archiving"),
            check(502, 4, 17, 30, 254, "Add &only files with attribute \"Archive\" set"),
            check(503, 4, 17, 42, 254, "Clear attr&ibute \"Archive\" after compressing"),
            check(504, 4, 17, 54, 254, "Open &shared files"),
            check(505, 4, 17, 66, 200, "&Generate archive name by mask"),
            edit(506, 4, 217, 67, 54),
            check(507, 4, 17, 78, 254, "Keep previous file &versions"),
            // Time (GETARCTIME)
            group(5, 10, 7, 269, 76, "File time"),
            check(601, 5, 17, 18, 255, "Store &modification time"),
            check(602, 5, 17, 30, 255, "Store &creation time"),
            check(603, 5, 17, 42, 255, "Store &last access time"),
            check(604, 5, 17, 54, 255, "High &precision time format"),
            check(605, 5, 17, 66, 255, "P&reserve source files last access time"),
            group(5, 10, 90, 269, 42, "Files to process"),
            label(5, 17, 102, 133, "Include &files"),
            combo(606, 5, 17, 111, 133, INCLUDE_FILE_NAMES),
            label(5, 159, 102, 30, "days"),
            edit(607, 5, 159, 111, 24),
            label(5, 192, 102, 29, "hours"),
            edit(608, 5, 192, 111, 24),
            label(5, 225, 102, 30, "minutes"),
            edit(609, 5, 225, 111, 24),
            group(5, 10, 139, 269, 42, "Archive time"),
            label(5, 17, 151, 133, "Set &archive time to"),
            combo(610, 5, 17, 160, 133, ARCHIVE_TIME_NAMES),
            // Template SysDateTimePick32 at 159,160,57x12 and
            // 222,160,49x12; edits at the same coordinates
            // (YYYY-MM-DD / HH:MM) for "Specified time".
            edit(611, 5, 159, 160, 57),
            edit(612, 5, 222, 160, 49),
            // Comment (GETARCCMT)
            label(6, 10, 9, 207, "Load a comment from the &file"),
            edit_combo(701, 6, 10, 20, 269, Vec::new(), false),
            button(702, 6, 219, 4, 60, "&Browse..."),
            label(6, 10, 38, 269, "Enter a &comment manually"),
            ctl(703, 6, CtlKind::Edit { password: false, multiline: true, readonly: false }, 10, 49, 269, 140, ""),
        ];
        // Default archive name, honoring the persisted default
        // format. Unset = RAR, as original.
        let default_ext = crate::ADD_FORMATS[initial_format].1;
        let default_name = if let Some(archive) = &(*app).archive {
            archive.to_string_lossy().into_owned()
        } else if let Some(first) = files.first() {
            let stem = first.file_stem().unwrap_or_default().to_string_lossy();
            // Settings > Paths "Default folder for archives" wins
            // over the first input's folder when set.
            let default_folder = get("default_archive_folder");
            let parent = if !default_folder.trim().is_empty() {
                PathBuf::from(default_folder.trim())
            } else {
                first.parent().map(|p| p.to_path_buf()).unwrap_or_default()
            };
            parent
                .join(format!("{stem}.{default_ext}"))
                .to_string_lossy()
                .into_owned()
        } else {
            let default_folder = get("default_archive_folder");
            if default_folder.trim().is_empty() {
                format!("archive.{default_ext}")
            } else {
                PathBuf::from(default_folder.trim())
                    .join(format!("archive.{default_ext}"))
                    .to_string_lossy()
                    .into_owned()
            }
        };
        let mut initial = DlgResult::default();
        initial.text.insert(101, default_name);
        initial.checked.insert(104, initial_format == 0);
        initial.checked.insert(105, initial_format == 1);
        initial.checked.insert(123, initial_format == 2);
        initial.checked.insert(124, initial_format >= 3);
        initial
            .combo
            .insert(125, initial_format.saturating_sub(3).min(4));
        initial.combo.insert(106, level_index(settings.level));
        // Editable dictionary/split: preset text + unit combo.
        // Default dictionary is the persisted preset (32 MB fresh).
        let dict_idx = dictionary_index();
        initial.text.insert(
            107,
            if get("dictionary_text").is_empty() {
                DICT_PRESETS[dict_idx].to_string()
            } else {
                get("dictionary_text")
            },
        );
        initial.combo.insert(
            121,
            get("dictionary_unit").parse().unwrap_or(match dict_idx {
                0..=3 => 0,
                14 => 2,
                _ => 1,
            }),
        );
        initial.text.insert(108, String::new());
        initial.combo.insert(122, 0);
        initial.combo.insert(109, settings.update_mode.min(3));
        initial.checked.insert(112, settings.solid);
        // Advanced: NTFS/links off by default (original), recovery
        // record 5 percent, no recovery volumes, Keep PC running.
        for (id, key) in [
            (201, "store_security"),
            (202, "store_ads"),
            (203, "store_symlinks"),
            (204, "store_hardlinks"),
            (206, "pause_volume"),
        ] {
            initial.checked.insert(id, get(key) == "1");
        }
        initial.text.insert(
            205,
            if get("recovery_percent").is_empty() {
                "3".into()
            } else {
                get("recovery_percent")
            },
        );
        initial.text.insert(207, get("recovery_volumes"));
        initial.combo.insert(210, get("when_done").parse().unwrap_or(0));
        // Options: Delete files / Do not add quick open defaults.
        let delete_mode = get("delete_mode");
        initial.checked.insert(301, delete_mode != "recycle" && delete_mode != "wipe");
        initial.checked.insert(302, delete_mode == "recycle");
        initial.checked.insert(303, delete_mode == "wipe");
        initial.checked.insert(304, get("wipe_encrypted") == "1");
        initial.checked.insert(305, true);
        initial.text.insert(311, get("additional_switches"));
        // Files: masks empty, relative paths, separate/email off.
        initial.text.insert(
            401,
            files
                .iter()
                .map(|f| f.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("; "),
        );
        initial.text.insert(403, get("exclude_masks"));
        initial.text.insert(405, get("store_masks"));
        initial.combo.insert(
            406,
            match get("path_mode").as_str() {
                "3" => 1,
                "1" => 2,
                "4" => 3,
                _ => 0,
            },
        );
        for (id, key) in [
            (407, "separate_archive"),
            (408, "double_extensions"),
            (409, "separate_subfolders"),
            (410, "email_archive"),
            (412, "email_delete"),
        ] {
            initial.checked.insert(id, get(key) == "1");
        }
        initial.text.insert(411, get("email_address"));
        // Backup
        for (id, key) in [
            (502, "add_archive_attr"),
            (503, "clear_archive_attr"),
            (504, "open_shared"),
            (505, "name_by_mask"),
            (507, "keep_versions"),
        ] {
            initial.checked.insert(id, get(key) == "1");
        }
        initial.text.insert(506, {
            let m = get("name_mask");
            if m.is_empty() { "backup-%Y-%M-%D".into() } else { m }
        });
        // Time: modification time on, creation/access off (original).
        initial.checked.insert(601, get("time_modified") != "0");
        initial.checked.insert(602, get("time_created") == "1");
        initial.checked.insert(603, get("time_accessed") == "1");
        initial.combo.insert(606, get("include_files").parse().unwrap_or(0));
        initial.text.insert(607, get("include_days"));
        initial.text.insert(608, get("include_hours"));
        initial.text.insert(609, get("include_minutes"));
        // Old combo order was Current/Latest/Original; new template
        // order is Current/Original/Latest/Specified.
        initial.combo.insert(
            610,
            match get("archive_time").as_str() {
                "1" => 2,
                "2" => 1,
                "3" => 3,
                _ => 0,
            },
        );
        initial.text.insert(611, get("archive_date"));
        initial.text.insert(612, get("archive_clock"));
        let lists = HashMap::new();

        let files_rc = std::rc::Rc::new(std::cell::RefCell::new(files));
        let password_rc = std::rc::Rc::new(std::cell::RefCell::new(None::<String>));
        let sfx_rc = std::rc::Rc::new(std::cell::RefCell::new(
            crate::SfxOptions::default(),
        ));
        let files_cb = files_rc.clone();
        let password_cb = password_rc.clone();
        let sfx_cb = sfx_rc.clone();
        let app_ptr = app;
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            // Nested dialogs/boxes owned by this dialog.
            let owner = ctx.hwnd;
            match id {
                104 | 105 | 123 | 124 | 125 => {
                    let format = add_format_from_ctx(ctx);
                    let name = ctx.get(101);
                    if !name.trim().is_empty() {
                        ctx.set(101, &crate::with_add_format_extension(name.trim(), format));
                    }
                    add_format_enable(ctx, format);
                }
                208 => compression_options_dialog(owner),
                209 => {
                    let current = sfx_cb.borrow().clone();
                    if let Some(opts) = sfx_options_dialog(owner, &current) {
                        *sfx_cb.borrow_mut() = opts;
                    }
                }
                102 => {
                    let current = ctx.get(101);
                    let name = Path::new(&current)
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned();
                    let ext = crate::ADD_FORMATS[add_format_from_ctx(ctx)].1;
                    if let Some(p) = save_file_dialog(owner, "Archive name and parameters", SAVE_ARCHIVE_FILTER, &name, ext) {
                        match p.to_str() {
                            Some(s) => {
                                ctx.set(101, s);
                                if let Some(f) = crate::add_format_index_for_name(s) {
                                    ctx.set_checked(104, f == 0);
                                    ctx.set_checked(105, f == 1);
                                    ctx.set_checked(123, f == 2);
                                    ctx.set_checked(124, f >= 3);
                                    ctx.set_combo(125, f.saturating_sub(3).min(4));
                                    add_format_enable(ctx, f);
                                }
                            }
                            None => err_box(
                                owner,
                                "That archive path is not valid UTF-8 and cannot be used.",
                            ),
                        }
                    }
                }
                103 => {
                    profiles_dialog(app_ptr, ctx.hwnd);
                    let s = crate::load_settings();
                    ctx.set_combo(106, level_index(s.level));
                    ctx.set_checked(112, s.solid);
                }
                116 => {
                    if let Some(pw) = password_prompt(owner, "Enter password", true) {
                        *password_cb.borrow_mut() = if pw.is_empty() { None } else { Some(pw) };
                    }
                }
                402 => {
                    // Append...: pick files, add to Files to add.
                    let picked = open_files_dialog(owner, "Select files to add", &[("All files", "*.*")], true, None);
                    if !picked.is_empty() {
                        files_cb.borrow_mut().extend(picked.iter().cloned());
                        let mut text = ctx.get(401);
                        for p in &picked {
                            if !text.trim().is_empty() {
                                text.push_str("; ");
                            }
                            text.push_str(&p.to_string_lossy());
                        }
                        ctx.set(401, &text);
                    }
                }
                404 => {
                    // Append...: pick files, add their names as
                    // exclude masks.
                    let picked = open_files_dialog(owner, "Select files to exclude", &[("All files", "*.*")], true, None);
                    if !picked.is_empty() {
                        let mut text = ctx.get(403);
                        for p in &picked {
                            if !text.trim().is_empty() {
                                text.push_str("; ");
                            }
                            text.push_str(
                                &p.file_name()
                                    .unwrap_or_default()
                                    .to_string_lossy(),
                            );
                        }
                        ctx.set(403, &text);
                    }
                }
                702 => {
                    if let Some(p) = open_file_dialog(owner, "Load a comment from the file", &[("Text files", "*.txt"), ("All files", "*.*")], None) {
                        ctx.set(701, &p.to_string_lossy());
                        match read_comment_file(&p) {
                            Ok(text) => ctx.set(703, &text),
                            Err(e) => err_box(owner, &format!("Cannot read {}: {e}", p.display())),
                        }
                    }
                }
                _ => {}
            }
            DlgAction::Stay
        });
        let Some(result) = run_dialog((*app).hwnd, spec, initial, lists, Some(callback)) else {
            log_line("Add dialog cancelled");
            return;
        };
        log_line(&format!(
            "Add dialog OK: name={:?} files={:?}",
            result.get(101),
            result.get(401)
        ));
        // Files to add text is authoritative when edited
        // (semicolon-separated paths); untouched text keeps the
        // exact picked paths (which may contain semicolons).
        let picked = files_rc.borrow().clone();
        let picked_text = picked
            .iter()
            .map(|f| f.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("; ");
        let inputs: Vec<PathBuf> = if result.get(401).trim() == picked_text.trim() {
            picked
        } else {
            result
                .get(401)
                .split(';')
                .map(|s| s.trim().trim_matches('"'))
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect()
        };
        if inputs.is_empty() {
            err_box((*app).hwnd, "No files to add.");
            return;
        }
        create_from_add(
            app,
            &result,
            inputs,
            password_rc.borrow().clone(),
            sfx_rc.borrow().clone(),
        );
    }
}

/// Archive entry base name for an input, mirroring crate collect:
/// absolute inputs under cwd store the cwd-relative path, absolute
/// inputs elsewhere store the final component, relative inputs store
/// their components (drive/./.. dropped).
fn archive_base_name(input: &Path) -> String {
    if input.is_absolute() {
        let canon = std::fs::canonicalize(input).unwrap_or_else(|_| input.to_path_buf());
        if let Ok(cwd) = std::env::current_dir() {
            let cwd = std::fs::canonicalize(&cwd).unwrap_or(cwd);
            if let Ok(rel) = canon.strip_prefix(&cwd) {
                if !rel.as_os_str().is_empty() {
                    return rel
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                }
                return String::new();
            }
        }
        return input
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
    }
    input
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}
/// Expected entry-name set (lowercase, no trailing slash) for sync:
/// walk inputs like crate collect, including nested files, so stale
/// nested entries are deleted and nested inputs are kept.
fn expected_entry_names(inputs: &[PathBuf], ep_mode: &str) -> HashSet<String> {
    fn transform(name: &str, ep_mode: &str) -> String {
        match ep_mode {
            "1" => name.rsplit('/').next().unwrap_or(name).to_string(),
            "2" => match name.split_once('/') {
                Some((_, rest)) if !rest.is_empty() => rest.to_string(),
                _ => name.to_string(),
            },
            _ => name.to_string(),
        }
    }
    let mut keep: HashSet<String> = HashSet::new();
    let add = |keep: &mut HashSet<String>, name: &str| {
        let name = transform(name.trim_end_matches('/'), ep_mode);
        if name.is_empty() {
            return;
        }
        // Keep structural ancestors too.
        let mut acc = String::new();
        for part in name.split('/') {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(part);
            keep.insert(acc.to_lowercase());
        }
    };
    for input in inputs {
        let base = archive_base_name(input);
        let Ok(meta) = std::fs::metadata(input) else {
            continue;
        };
        if !meta.is_dir() {
            if !base.is_empty() {
                add(&mut keep, &base);
            }
            continue;
        }
        if !base.is_empty() {
            add(&mut keep, &base);
        }
        let mut stack: Vec<(PathBuf, String, Vec<PathBuf>)> = vec![(
            input.clone(),
            base,
            vec![std::fs::canonicalize(input).unwrap_or_else(|_| input.clone())],
        )];
        while let Some((dir, dir_name, ancestors)) = stack.pop() {
            let Ok(read) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut children: Vec<PathBuf> =
                read.filter_map(|e| e.ok().map(|e| e.path())).collect();
            children.sort();
            for child in children {
                let fname = child
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let child_name = if dir_name.is_empty() {
                    fname
                } else {
                    format!("{dir_name}/{fname}")
                };
                add(&mut keep, &child_name);
                if let Ok(m) = std::fs::metadata(&child) {
                    if m.is_dir() {
                        let canon =
                            std::fs::canonicalize(&child).unwrap_or_else(|_| child.clone());
                        if !ancestors.contains(&canon) {
                            let mut anc = ancestors.clone();
                            anc.push(canon);
                            stack.push((child, child_name, anc));
                        }
                    }
                }
            }
        }
    }
    keep
}
/// Unique sibling temp whose name still ends with the target file
/// name, so crate format detection by extension works.
fn unique_sibling_named(target: &Path, tag: &str) -> PathBuf {
    let tmp = unique_sibling_temp(target, tag);
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive.zip".to_string());
    let parent = tmp
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let stem = tmp
        .file_stem()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".rustrar-tmp".to_string());
    parent.join(format!("{stem}-{file_name}"))
}

fn create_from_add(
    app: *mut App,
    result: &DlgResult,
    inputs: Vec<PathBuf>,
    password: Option<String>,
    sfx_opts: crate::SfxOptions,
) {
    unsafe {
        // Files tab: Put each file to separate archive. One archive
        // per input, named after the input in the archive folder
        // (or in each input's own subfolder when that option is
        // on), double extensions keeping the file extension.
        if result.is_checked(407) {
            let ext = crate::ADD_FORMATS[add_format_from_result(result)].1;
            let archive_dir = Path::new(result.get(101).trim().trim_matches('"'))
                .parent()
                .map(|p| p.to_path_buf())
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| (*app).last_dir.clone());
            let total = inputs.len();
            for (i, input) in inputs.into_iter().enumerate() {
                let dir = if result.is_checked(409) {
                    input
                        .parent()
                        .map(|p| p.to_path_buf())
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| archive_dir.clone())
                } else {
                    archive_dir.clone()
                };
                let target = crate::separate_archive_name(
                    &input,
                    &dir,
                    result.is_checked(408),
                    ext,
                );
                let mut one = result.clone();
                one.checked.insert(407, false);
                one.checked.insert(505, false);
                if i + 1 < total {
                    // When done applies once, after the last archive.
                    one.combo.insert(210, 0);
                }
                one.text
                    .insert(101, target.to_string_lossy().into_owned());
                create_from_add(app, &one, vec![input], password.clone(), crate::SfxOptions::default());
            }
            return;
        }
        let mut name = result.get(101).trim().trim_matches('"').to_string();
        if name.is_empty() {
            err_box((*app).hwnd, "Enter an archive name.");
            return;
        }
        // Format radios drive the extension.
        let format = add_format_from_result(result);
        name = crate::with_add_format_extension(&name, format);
        let mut target = PathBuf::from(&name);
        if target.parent().map(|p| p.as_os_str().is_empty()).unwrap_or(true) {
            target = (*app).last_dir.join(&target);
        }
        // Backup tab: generate the archive name by mask (%Y %M %D %H
        // %N %S), keeping the chosen folder and extension.
        if result.is_checked(505) {
            let mask = result.get(506).trim().to_string();
            if mask.is_empty() {
                err_box((*app).hwnd, "Enter an archive name mask first.");
                return;
            }
            let stem = crate::expand_name_mask(&mask);
            if stem.is_empty()
                || stem.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
            {
                err_box((*app).hwnd, "The archive name mask produced an invalid name.");
                return;
            }
            let ext = crate::ADD_FORMATS[format].1;
            let parent = target.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            target = parent.join(format!("{stem}.{ext}"));
        }
        let update_mode = result.combo_sel(109);
        let sfx = result.is_checked(111);
        let level = LEVEL_VALUES[result.combo_sel(106).min(5)];
        // Algorithm/threads live in Compression... (persisted).
        let method_owned = crate::load_settings().method;
        let method = METHOD_VALUES[method_index(&method_owned)];
        let solid = result.is_checked(112);
        // Editable dictionary/split combos: typed number + unit.
        let dict_unit = ["KB", "MB", "GB"][result.combo_sel(121).min(2)];
        let dictionary_bytes = match crate::parse_unit_size(result.get(107), dict_unit) {
            Ok(Some(v)) if (64 << 10..=64 << 30).contains(&v) => v,
            Ok(_) => {
                err_box((*app).hwnd, "Dictionary size must be between 64 KB and 64 GB.");
                return;
            }
            Err(e) => {
                err_box((*app).hwnd, &format!("Bad dictionary size: {e}"));
                return;
            }
        };
        let split_unit = ["MB", "GB", "KB"][result.combo_sel(122).min(2)];
        let volume = match crate::parse_unit_size(result.get(108), split_unit) {
            Ok(v) => v,
            Err(e) => {
                err_box((*app).hwnd, &format!("Bad volume size: {e}"));
                return;
            }
        };
        let threads = extra_get("threads").unwrap_or_default();
        // Additional switches: parsed now so a bad switch is an
        // error before any work, applied in the worker env below.
        let additional = match crate::parse_additional_switches(result.get(311)) {
            Ok(v) => v,
            Err(e) => {
                err_box((*app).hwnd, &format!("Additional switches: {e}"));
                return;
            }
        };
        // Comment: manual text wins; otherwise load from the file.
        let comment_text = if !result.get(703).trim().is_empty() {
            result.get(703).to_string()
        } else if !result.get(701).trim().is_empty() {
            match read_comment_file(std::path::Path::new(
                result.get(701).trim(),
            )) {
                Ok(text) => text,
                Err(e) => {
                    err_box(
                        (*app).hwnd,
                        &format!("Cannot read comment file {}: {e}", result.get(701).trim()),
                    );
                    return;
                }
            }
        } else {
            String::new()
        };
        // Time tab include filter: age in days/hours/minutes for
        // older/newer, or a date for before/after (days field holds
        // YYYYMMDD there is no room for; use the archive date edit
        // format in the days field is wrong, so before/after uses
        // the specified date/time edits 611/612).
        let include_mode = result.combo_sel(606).min(12);
        let (include_ta, include_tb, include_sel) = if include_mode == 0 {
            (None, None, "m")
        } else {
            let sel = match include_mode {
                1..=4 => "m",
                5..=8 => "c",
                _ => "a",
            };
            let newer = matches!(include_mode, 2 | 6 | 10);
            let after = matches!(include_mode, 4 | 8 | 12);
            if newer || matches!(include_mode, 1 | 5 | 9) {
                let parse_part = |id: i32| -> Option<u64> {
                    let t = result.get(id).trim();
                    if t.is_empty() {
                        Some(0)
                    } else {
                        t.parse().ok()
                    }
                };
                let (Some(d), Some(h), Some(m)) =
                    (parse_part(607), parse_part(608), parse_part(609))
                else {
                    err_box((*app).hwnd, "Include files age must be numbers (days, hours, minutes).");
                    return;
                };
                let age = d * 86400 + h * 3600 + m * 60;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let cutoff = now.saturating_sub(age).to_string();
                if newer {
                    (Some(cutoff), None, sel)
                } else {
                    (None, Some(cutoff), sel)
                }
            } else {
                // Before/after: specified date/time edits.
                let stamp = format!("{} {}", result.get(611).trim(), result.get(612).trim());
                match crate::parse_dialog_datetime(&stamp) {
                    Some(secs) => {
                        if after {
                            (Some(secs.to_string()), None, sel)
                        } else {
                            (None, Some(secs.to_string()), sel)
                        }
                    }
                    None => {
                        err_box(
                            (*app).hwnd,
                            "Set the date (YYYY-MM-DD) and time (HH:MM) for the include filter.",
                        );
                        return;
                    }
                }
            }
        };
        // Archive time: Specified time uses the date/time edits.
        let archive_time_mode = result.combo_sel(610).min(3);
        let specified_time = if archive_time_mode == 3 {
            let stamp = format!("{} {}", result.get(611).trim(), result.get(612).trim());
            match crate::parse_dialog_datetime(&stamp) {
                Some(secs) => Some(secs.to_string()),
                None => {
                    err_box(
                        (*app).hwnd,
                        "Set archive time to a date (YYYY-MM-DD) and time (HH:MM).",
                    );
                    return;
                }
            }
        } else {
            None
        };
        // Persist only supported options (disabled fake controls are
        // not saved as if they worked).
        let flag = |id: i32| if result.is_checked(id) { "1" } else { "0" };
        // Nearest preset index for the persisted dictionary label.
        let dictionary = DICTIONARY_BYTES
            .iter()
            .position(|b| *b >= dictionary_bytes)
            .unwrap_or(14);
        let delete_mode = if result.is_checked(302) {
            "recycle"
        } else if result.is_checked(303) {
            "wipe"
        } else {
            "delete"
        };
        extra_set(&[
            ("default_format", crate::ADD_FORMATS[format].2),
            ("store_security", flag(201)),
            ("store_ads", flag(202)),
            ("store_symlinks", flag(203)),
            ("store_hardlinks", flag(204)),
            ("pause_volume", flag(206)),
            ("recovery_volumes", result.get(207).trim()),
            ("when_done", &result.combo_sel(210).min(5).to_string()),
            ("delete_mode", delete_mode),
            ("wipe_encrypted", flag(304)),
            ("additional_switches", result.get(311)),
            ("exclude_masks", result.get(403)),
            ("store_masks", result.get(405)),
            ("separate_archive", flag(407)),
            ("double_extensions", flag(408)),
            ("separate_subfolders", flag(409)),
            ("email_archive", flag(410)),
            ("email_address", result.get(411)),
            ("email_delete", flag(412)),
            ("add_archive_attr", flag(502)),
            ("clear_archive_attr", flag(503)),
            ("open_shared", flag(504)),
            ("name_by_mask", flag(505)),
            ("name_mask", result.get(506)),
            ("keep_versions", flag(507)),
            ("time_modified", flag(601)),
            ("time_created", flag(602)),
            ("time_accessed", flag(603)),
            ("include_files", &include_mode.to_string()),
            ("include_days", result.get(607)),
            ("include_hours", result.get(608)),
            ("include_minutes", result.get(609)),
            // Stored in the old combo order (Current/Latest/
            // Original) so older builds read it back correctly;
            // Specified (3) is new in both orders.
            (
                "archive_time",
                match archive_time_mode {
                    1 => "2",
                    2 => "1",
                    3 => "3",
                    _ => "0",
                },
            ),
            ("archive_date", result.get(611)),
            ("archive_clock", result.get(612)),
            ("threads", &threads),
            ("recovery_percent", result.get(205).trim()),
            ("dictionary", &dictionary.to_string()),
            ("dictionary_bytes", &dictionary_bytes.to_string()),
            ("dictionary_text", result.get(107).trim()),
            ("dictionary_unit", &result.combo_sel(121).min(2).to_string()),
        ]);
        // Core settings mirror, so profile snapshots capture them.
        {
            let mut s = crate::load_settings();
            s.level = level;
            s.solid = solid;
            s.update_mode = update_mode.min(3);
            s.default_format = crate::ADD_FORMATS[format].2.to_string();
            s.dictionary = dictionary_bytes;
            s.threads = threads.parse().unwrap_or(0);
            let _ = crate::save_settings(&s);
        }
        let input_strings = match inputs_to_strings(&inputs) {
            Ok(v) => v,
            Err(e) => {
                err_box((*app).hwnd, &e);
                return;
            }
        };
        if sfx && volume.is_some() {
            err_box(
                (*app).hwnd,
                "SFX archives cannot be split to volumes.",
            );
            return;
        }
        // Format-incompatible options are greyed in the dialog;
        // these guard wizard/programmatic results too.
        if format >= 3 && password.is_some() {
            err_box((*app).hwnd, "TAR formats cannot be encrypted; use RAR, ZIP or 7z for password protection.");
            return;
        }
        if sfx && format != 0 && format != 1 {
            err_box((*app).hwnd, "SFX archives are only supported for RAR and ZIP formats.");
            return;
        }
        if format != 0 && format != 1
            && (result.is_checked(113) || result.is_checked(115) || !comment_text.trim().is_empty())
        {
            err_box((*app).hwnd, "Recovery record, lock, and comment are only supported for RAR and ZIP formats.");
            return;
        }
        if volume.is_some()
            && format != 0
            && (result.is_checked(113)
                || result.is_checked(115)
                || !comment_text.trim().is_empty())
        {
            err_box(
                (*app).hwnd,
                "Recovery record, lock, and comment combine with volumes only for RAR.",
            );
            return;
        }
        if inputs.iter().any(|input| same_file(input, &target)) {
            err_box(
                (*app).hwnd,
                "The archive target is one of the input files.",
            );
            return;
        }
        let same_as_open = (*app)
            .archive
            .as_ref()
            .map(|a| same_file(a, &target))
            .unwrap_or(false);
        let exe_target = target.with_extension("exe");
        let update_existing = !sfx
            && std::fs::symlink_metadata(&target).is_ok()
            && update_mode != 0;
        // Confirmations happen before the worker starts; the worker
        // never shows UI and cancel/failure cannot destroy a payload
        // or destination that was not confirmed for overwrite.
        let mut force = false;
        if sfx {
            if std::fs::symlink_metadata(&exe_target).is_ok()
                && !confirm(
                    (*app).hwnd,
                    &format!("{} already exists. Overwrite it?", exe_target.display()),
                )
            {
                return;
            }
        } else if !update_existing && std::fs::symlink_metadata(&target).is_ok() {
            let question = if same_as_open {
                format!(
                    "{} is the open archive. Replace it with a new archive containing only the selected files?",
                    target.display()
                )
            } else {
                format!("{} already exists. Overwrite it?", target.display())
            };
            if !confirm((*app).hwnd, &question) {
                return;
            }
            force = true;
        }
        // File paths combo: relative / full / none / full+drive.
        let ep_mode = ["0", "3", "1", "4"][result.combo_sel(406).min(3)];
        extra_set(&[("path_mode", ep_mode)]);
        let encrypt_names = extra_flag("encrypt_names") && (format == 0 || format == 2);
        // Delete mode applies to Delete-after-archiving; additional
        // -df/-dr/-dw fold into the same post-step (core deletion
        // would run before protect/comment/test post-steps).
        let mut delete_after = result.is_checked(110);
        let mut effective_delete_mode = delete_mode.to_string();
        let mut additional_worker: Vec<(String, String)> = Vec::new();
        for (k, v) in &additional {
            match k.as_str() {
                "RUSTAR_DF" => delete_after = true,
                "RUSTAR_DELETE_MODE" => {
                    delete_after = true;
                    effective_delete_mode = v.clone();
                }
                _ => additional_worker.push((k.clone(), v.clone())),
            }
        }
        if result.is_checked(304) && password.is_some() {
            // Wipe encrypted files instead of plain deletion.
            effective_delete_mode = "wipe".to_string();
        }
        if result.is_checked(410) && result.get(411).trim().is_empty() {
            err_box((*app).hwnd, "Enter an email address for Send archive by email.");
            return;
        }
        let recovery_volumes = {
            let t = result.get(207).trim();
            if t.is_empty() || t == "0" {
                None
            } else if t.chars().all(|c| c.is_ascii_digit()) {
                Some(t.to_string())
            } else {
                err_box((*app).hwnd, "Recovery volumes must be a number.");
                return;
            }
        };
        let masks_env = |text: &str| -> Option<String> {
            let masks: Vec<&str> = text
                .split([';', '\n'])
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            if masks.is_empty() {
                None
            } else {
                Some(masks.join("\n"))
            }
        };
        let exclude_env = masks_env(result.get(403));
        let store_env = masks_env(result.get(405)).map(|m| m.replace('\n', ";"));
        let email_env = if result.is_checked(410) {
            Some(result.get(411).trim().to_string())
        } else {
            None
        };
        let email_delete = result.is_checked(410) && result.is_checked(412);
        let when_done = result.combo_sel(210).min(5);
        let comment_worker = comment_text.clone();
        let include_ta_worker = include_ta.clone();
        let include_tb_worker = include_tb.clone();
        let specified_worker = specified_time.clone();
        // One extra snapshot: the Setup command and the
        // fields around it come from one version, never a
        // mixture a swap between per-key rereads could pair.
        let extra = extra_snapshot();
        let extra_value = |key: &str| {
            extra.get(key).filter(|v| !v.is_empty()).cloned()
        };
        let sfx_title = extra_value("sfx_title");
        let sfx_text = extra_value("sfx_text");
        let sfx_path = extra_value("sfx_path");
        let sfx_setup = extra_value("sfx_setup");
        let sfx_silent =
            extra.get("sfx_silent").map(|v| v.as_str()) == Some("1");
        let sfx_overwrite = extra_value("sfx_overwrite");
        let result_worker = result.clone();
        let inputs_worker = inputs.clone();
        let target_worker = target.clone();
        let exe_target_worker = exe_target.clone();
        let sfx_opts_worker = sfx_opts.clone();
        let slot = std::sync::Arc::new(std::sync::Mutex::new(
            None::<Result<PathBuf, String>>,
        ));
        let slot_worker = slot.clone();
        let owner = (*app).hwnd;
        if extra_flag("estimate_first") {
            let estimate_inputs = input_strings.clone();
            let estimate_outcome =
                run_worker(owner, "Estimating size", move |_cancel| {
                    let mut guard = EnvGuard::new();
                    guard.set(&[
                        ("RUSTAR_LEVEL", Some(&level.to_string())),
                        (
                            "RUSTAR_DICTIONARY",
                            Some(&dictionary_bytes.to_string()),
                        ),
                    ]);
                    crate::estimate_size(&estimate_inputs)
                        .map(|est| {
                            format!(
                                "{} files, {} raw, estimated {}",
                                est.files,
                                human_size(est.raw),
                                human_size(est.estimated)
                            )
                        })
                        .map_err(|e| format!("Estimate failed: {e}"))
                });
            match estimate_outcome {
                Some(Ok(text)) => {
                    if !confirm(
                        owner,
                        &format!("Estimate: {text}\n\nCreate the archive?"),
                    ) {
                        return;
                    }
                }
                Some(Err(e)) => {
                    err_box(owner, &e);
                    return;
                }
                None => return,
            }
        }
        let worker_outcome = run_worker(owner, "Creating archive", move |cancel| {
            let result = &result_worker;
            let inputs = &inputs_worker;
            let target = &target_worker;
            // EnvGuard: dialog password/level/method/solid/volume/
            // threads/HP/EP/force restored on every exit; a dialog
            // password never replaces the session default afterwards.
            let mut guard = EnvGuard::new();
            let mut password_guard = password
                .as_ref()
                .map(|pw| PasswordGuard::new(Some(pw.clone())));
            // Solid is a 7z/RAR feature; ZIP entries are
            // independent by spec, so the checkbox only takes
            // effect for those payload/archive formats.
            let effective_solid = solid
                && target
                    .extension()
                    .map(|e| {
                        let e = e.to_string_lossy();
                        e.eq_ignore_ascii_case("7z") || e.eq_ignore_ascii_case("rar")
                    })
                    .unwrap_or(false);
            let ts_value = format!(
                "{},{},{}",
                if result.is_checked(601) { 1 } else { 0 },
                if result.is_checked(602) { 1 } else { 0 },
                if result.is_checked(603) { 1 } else { 0 }
            );
            guard.set(&[
                ("RUSTAR_LEVEL", Some(&level.to_string())),
                (
                    "RUSTAR_DICTIONARY",
                    Some(&dictionary_bytes.to_string()),
                ),
                ("RUSTAR_METHOD", Some(method)),
                (
                    "RUSTAR_SOLID",
                    Some(if effective_solid { "1" } else { "0" }),
                ),
                ("RUSTAR_VOLUME", volume.map(|v| v.to_string()).as_deref()),
                (
                    "RUSTAR_THREADS",
                    if threads.is_empty() {
                        None
                    } else {
                        Some(threads.as_str())
                    },
                ),
                ("RUSTAR_HP", Some(if encrypt_names { "1" } else { "0" })),
                (
                    "RUSTAR_HT",
                    Some(if result.is_checked(308) { "b" } else { "c" }),
                ),
                ("RUSTAR_QO", None),
                ("RUSTAR_EP", Some(ep_mode)),
                ("RUSTAR_RECURSE", None),
                ("RUSTAR_WILDCARD_INPUTS", None),
                ("RUSTAR_XCL", exclude_env.as_deref()),
                ("RUSTAR_INCL", None),
                ("RUSTAR_SL", None),
                ("RUSTAR_SM", None),
                ("RUSTAR_TA", include_ta_worker.as_deref()),
                ("RUSTAR_TB", include_tb_worker.as_deref()),
                ("RUSTAR_TIME_SEL", Some(include_sel)),
                ("RUSTAR_AP", None),
                ("RUSTAR_ED", None),
                // Archive time: Latest file time = -tl, Original
                // archive time = -tk, Specified = -tk<date>.
                ("RUSTAR_TL", Some(if archive_time_mode == 2 { "1" } else { "0" })),
                ("RUSTAR_DF", None),
                ("RUSTAR_CASE", None),
                ("RUSTAR_TK", Some(if archive_time_mode == 1 { "1" } else { "0" })),
                ("RUSTAR_TK_DATE", specified_worker.as_deref()),
                ("RUSTAR_MS", store_env.as_deref()),
                ("RUSTAR_CFG_OFF", None),
                ("RUSTAR_QUIET", None),
                ("RUSTAR_INUL", None),
                ("RUSTAR_IDC", None),
                ("RUSTAR_ILOG", None),
                ("RUSTAR_WORKDIR", None),
                ("RUSTAR_RI", None),
                ("RUSTAR_RI_SLEEP", None),
                ("RUSTAR_SI", None),
                ("RUSTAR_SO", None),
                ("RUSTAR_C_OFF", None),
                (
                    "RUSTAR_OL",
                    if result.is_checked(203) { Some("link") } else { None },
                ),
                ("RUSTAR_OP", None),
                (
                    "RUSTAR_OH",
                    Some(if result.is_checked(204) { "1" } else { "0" }),
                ),
                ("RUSTAR_AD", None),
            ("RUSTAR_AS", None),
            ("RUSTAR_AI", None),
            ("RUSTAR_DS", None),
            (
                "RUSTAR_VER",
                if result.is_checked(507) { Some("0") } else { None },
            ),
            ("RUSTAR_TS", Some(ts_value.as_str())),
            ("RUSTAR_DELETE_MODE", None),
            ("RUSTAR_SC_G", None),
            ("RUSTAR_SC_L", None),
            ("RUSTAR_SC_C", None),
            ("RUSTAR_EN", None),
            ("RUSTAR_RV", recovery_volumes.as_deref()),
            ("RUSTAR_RR", None),
            ("RUSTAR_SOLID_PAR", None),
            (
                "RUSTAR_VP",
                Some(if result.is_checked(206) { "1" } else { "0" }),
            ),
            ("RUSTAR_VN", None),
            ("RUSTAR_ISND", None),
            ("RUSTAR_AC", Some(if result.is_checked(503) { "1" } else { "0" })),
            ("RUSTAR_AO", Some(if result.is_checked(502) { "1" } else { "0" })),
            ("RUSTAR_DH", Some(if result.is_checked(504) { "1" } else { "0" })),
            ("RUSTAR_OC", None),
            ("RUSTAR_IEML", email_env.as_deref()),
            ("RUSTAR_OI", None),
            ("RUSTAR_OI_MODE", None),
            ("RUSTAR_OI_MIN", None),
            ("RUSTAR_QO", None),
            (
                "RUSTAR_OS",
                Some(if result.is_checked(202) { "1" } else { "0" }),
            ),
            (
                "RUSTAR_OW",
                Some(if result.is_checked(201) { "1" } else { "0" }),
            ),
            ("RUSTAR_SFX_TITLE", sfx_title.as_deref()),
            ("RUSTAR_SFX_TEXT", sfx_text.as_deref()),
            ("RUSTAR_SFX_PATH", sfx_path.as_deref()),
            ("RUSTAR_SFX_SETUP", sfx_setup.as_deref()),
            (
                "RUSTAR_SFX_SILENT",
                Some(if sfx_silent { "1" } else { "0" }),
            ),
            ("RUSTAR_SFX_OVERWRITE", sfx_overwrite.as_deref()),
            ("RUSTAR_SFX_LICENSE", None),
            ("RUSTAR_SFX_LICENSE_TITLE", None),
            ("RUSTAR_SFX_SHORTCUTS", None),
            ("RUSTAR_SFX_ICON", None),
            ("RUSTAR_SFX_TEMPMODE", None),
            ("RUSTAR_SFX_TEMP_QUESTION", None),
            ("RUSTAR_SFX_TEMP_TITLE", None),
            ("RUSTAR_SFX_FORMAT", None),
            ("RUSTAR_SFX_CLEAR", None),
            ("RUSTAR_AF", None),
            ("RUSTAR_COMMENT_TEXT", None),
            ("RUSTAR_COMMENT_FILE", None),
            ("RUSTAR_COMMENT_STDIN", None),
            ("RUSTAR_COMMENT_BYTES_FILE", None),
            ("RUSTAR_RR", None),
            ("RUSTAR_LOCK", None),
            ("RUSTAR_TEST_AFTER", None),
            ("RUSTAR_UPDATE", None),
            ("RUSTAR_FRESHEN", None),
            ("RUSTAR_EXTRACT_GATE", None),
                ("RUSTAR_SFX", None),
                ("RUSTAR_FORCE", Some(if force { "1" } else { "0" })),
            ]);
            if sfx {
                // SFX script options + payload format (follows
                // Archive format), and the post-steps inside
                // create_archive on the payload: comment merges
                // with the script, recovery/lock/test run before
                // conversion. Applying them to the finished .exe
                // would clobber the script or fail on the stub.
                let pairs = sfx_opts_worker.env_pairs();
                let refs: Vec<(&str, Option<&str>)> = pairs
                    .iter()
                    .map(|(k, v)| (*k, v.as_deref()))
                    .collect();
                guard.set(&refs);
                let payload_format = if target
                    .extension()
                    .map(|e| e.to_string_lossy().eq_ignore_ascii_case("rar"))
                    .unwrap_or(false)
                {
                    "rar"
                } else {
                    "zip"
                };
                let comment_text = comment_worker.clone();
                let recovery_percent = result.get(205).trim().to_string();
                guard.set(&[
                    ("RUSTAR_SFX", Some("1")),
                    ("RUSTAR_SFX_FORMAT", Some(payload_format)),
                    (
                        "RUSTAR_COMMENT_TEXT",
                        if comment_text.trim().is_empty() {
                            None
                        } else {
                            Some(comment_text.as_str())
                        },
                    ),
                    ("RUSTAR_COMMENT_BYTES_FILE", None),
                    (
                        "RUSTAR_RR",
                        if result.is_checked(113) {
                            Some(if recovery_percent.is_empty() {
                                "5"
                            } else {
                                recovery_percent.as_str()
                            })
                        } else {
                            None
                        },
                    ),
                    (
                        "RUSTAR_LOCK",
                        if result.is_checked(115) { Some("1") } else { None },
                    ),
                    (
                        "RUSTAR_TEST_AFTER",
                        if result.is_checked(114) { Some("1") } else { None },
                    ),
                ]);
            }
            // Additional switches override dialog values, like the
            // CLI where later switches win.
            for (k, v) in &additional_worker {
                guard.set(&[(k.as_str(), Some(v.as_str()))]);
            }
            let cancelled = |cancel: &std::sync::atomic::AtomicBool| {
                cancel.load(std::sync::atomic::Ordering::SeqCst)
                    || crate::cancel_requested()
            };
            let mut outcome: Result<PathBuf, String> = (|| {
                if update_existing {
                    // All creatable formats: ZIP in place, RAR
                    // solid/encrypted/volume repack, 7z/TAR rebuild.
                    // Mode 3 synchronize deletes stale entries in core.
                    crate::add_update_archive(target, &input_strings, update_mode)
                        .map_err(|e| format!("Update failed: {e}"))?;
                    if cancelled(cancel) {
                        return Err("Cancelled.".to_string());
                    }
                    return Ok(target.clone());
                }
                if sfx {
                    // Payload built in a unique sibling temp (ZIP
                    // or RAR, following Archive format);
                    // create_archive's post-steps store the SFX
                    // script, apply the icon and verify the
                    // payload before converting it to the .exe
                    // temp, which is renamed over the confirmed
                    // destination only on success.
                    let payload_ext = if target
                        .extension()
                        .map(|e| e.to_string_lossy().eq_ignore_ascii_case("rar"))
                        .unwrap_or(false)
                    {
                        "rar"
                    } else {
                        "zip"
                    };
                    let payload = unique_sibling_named(
                        &target.with_extension(payload_ext),
                        "sfx-payload",
                    );
                    let build = (|| -> Result<PathBuf, String> {
                        guard.set(&[("RUSTAR_FORCE", Some("0"))]);
                        crate::create_archive(&payload, &input_strings)
                            .map_err(|e| format!("Create failed: {e}"))?;
                        let exe_tmp = payload.with_extension("exe");
                        if cancelled(cancel) {
                            let _ = std::fs::remove_file(&exe_tmp);
                            return Err("Cancelled.".to_string());
                        }
                        std::fs::rename(&exe_tmp, &exe_target_worker).map_err(|e| {
                            let _ = std::fs::remove_file(&exe_tmp);
                            format!("SFX failed: {e}")
                        })?;
                        Ok(exe_target_worker.clone())
                    })();
                    let _ = std::fs::remove_file(&payload);
                    return build;
                }
                // Volumes build in a sibling temp directory and move
                // into place with rollback; a target inside an input
                // is moved aside first. Cancel/failure preserves the
                // existing target and old volume set.
                let target_in_input = inputs
                    .iter()
                    .any(|input| input.is_dir() && path_is_within(target, input));
                if volume.is_some() || target_in_input {
                    guard.set(&[("RUSTAR_FORCE", Some("1"))]);
                    create_archive_preserving(
                        target,
                        &input_strings,
                        inputs,
                        volume.is_some(),
                    )
                    .map_err(|e| format!("Create failed: {e}"))?;
                    if cancelled(cancel) {
                        return Err("Cancelled.".to_string());
                    }
                    return Ok(target.clone());
                }
                let build_target = unique_sibling_named(target, "create");
                guard.set(&[("RUSTAR_FORCE", Some("0"))]);
                let build = crate::create_archive(&build_target, &input_strings)
                    .map_err(|e| format!("Create failed: {e}"))
                    .and_then(|()| {
                        if cancelled(cancel) {
                            Err("Cancelled.".to_string())
                        } else {
                            Ok(build_target.clone())
                        }
                    });
                match build {
                    Ok(tmp) => Ok(tmp),
                    Err(e) => {
                        let _ = std::fs::remove_file(&build_target);
                        Err(e)
                    }
                }
            })();
            // Post-steps on the built file (temp for replace/SFX is
            // already final for SFX; replace temp renamed after).
            let mut final_path: Option<PathBuf> = None;
            if let Ok(created) = &outcome {
                let created = created.clone();
                let mut post_error: Option<String> = None;
                if cancelled(cancel) {
                    post_error = Some("Cancelled.".to_string());
                }
                if post_error.is_none() && !sfx && result.is_checked(113) {
                    let percent: u32 =
                        result.get(205).trim().parse().unwrap_or(5).clamp(1, 50);
                    if let Err(e) = crate::protect(&created, percent) {
                        post_error = Some(format!("Recovery record failed: {e}"));
                    }
                }
                if post_error.is_none() && !sfx && !comment_worker.trim().is_empty() {
                    if let Err(e) = crate::comment(&created, Some(&comment_worker)) {
                        post_error = Some(format!("Comment failed: {e}"));
                    }
                }
                if post_error.is_none() && !sfx && result.is_checked(114) {
                    if let Err(e) = crate::test(&created) {
                        post_error =
                            Some(format!("Test of the new archive failed: {e}"));
                    }
                }
                if post_error.is_none() && !sfx && result.is_checked(115) {
                    if let Err(e) = crate::lock_archive(&created, true) {
                        post_error = Some(format!("Lock failed: {e}"));
                    }
                }
                if let Some(e) = post_error {
                    // Clean up a replace temp; never delete a final
                    // archive (update/SFX/volume/in-input) here.
                    if !update_existing
                        && !sfx
                        && volume.is_none()
                        && !inputs.iter().any(|i| path_is_within(target, i))
                        && created != *target
                    {
                        let _ = std::fs::remove_file(&created);
                    }
                    outcome = Err(e);
                } else if !update_existing
                    && !sfx
                    && volume.is_none()
                    && !inputs.iter().any(|i| path_is_within(target, i))
                    && created != *target
                {
                    match std::fs::rename(&created, target) {
                        Ok(()) => final_path = Some(target.clone()),
                        Err(e) => {
                            let _ = std::fs::remove_file(&created);
                            outcome = Err(format!("Create failed: {e}"));
                        }
                    }
                } else {
                    final_path = Some(created);
                }
            }
            let outcome = match (outcome, final_path) {
                (Ok(_), Some(p)) => Ok(p),
                (Ok(p), None) => Ok(p),
                (Err(e), _) => Err(e),
            };
            if outcome.is_ok() && extra_flag("reuse_password") {
                if let Some(g) = &mut password_guard {
                    g.keep = true;
                }
            }
            if let Ok(mut s) = slot_worker.lock() {
                *s = Some(outcome);
            }
            Ok(String::new())
        });
        let outcome = if worker_outcome.is_none() {
            Err("Cancelled.".to_string())
        } else {
            slot.lock()
                .ok()
                .and_then(|mut s| s.take())
                .unwrap_or_else(|| Err("Create failed.".to_string()))
        };
        match outcome {
            Ok(created) => {
                log_line(&format!("Created {}", created.display()));
                if delete_after {
                    // Delete after archiving: only on full success, and
                    // never an input that contains (or is) the created
                    // archive, which would delete the archive itself.
                    let mut failures: Vec<String> = Vec::new();
                    for input in &inputs {
                        if path_is_within(&created, input) {
                            continue;
                        }
                        // Delete mode (Options tab): plain delete,
                        // Recycle Bin, or wipe then delete.
                        let r = match effective_delete_mode.as_str() {
                            "recycle" => crate::recycle_file(input),
                            "wipe" => {
                                if input.is_dir() && !is_reparse_point(input) {
                                    remove_temp_tree(input, true);
                                    if input.exists() {
                                        Err(io::Error::other("wipe failed"))
                                    } else {
                                        Ok(())
                                    }
                                } else {
                                    crate::wipe_and_remove_temp(input, true);
                                    if input.exists() {
                                        Err(io::Error::other("wipe failed"))
                                    } else {
                                        Ok(())
                                    }
                                }
                            }
                            _ => {
                                if input.is_dir() && !is_reparse_point(input) {
                                    std::fs::remove_dir_all(input)
                                } else {
                                    std::fs::remove_file(input)
                                }
                            }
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
                if email_delete {
                    // Send archive by email ... and then delete:
                    // the mail step ran in the worker (-ieml).
                    let _ = std::fs::remove_file(&created);
                } else {
                    open_archive(app, created);
                }
                when_done_action((*app).hwnd, when_done);
            }
            Err(message) => {
                if message != "Cancelled." {
                    err_box((*app).hwnd, &message);
                }
            }
        }
    }
}

/// Advanced tab "When done": original items Keep PC running /
/// Turn PC off / Hibernate / Sleep / Restart PC / Close RustRAR.
/// Power actions confirm first; nothing runs on failure/cancel.
fn when_done_action(owner: HWND, mode: usize) {
    unsafe {
        let action = match mode {
            1 => "turn the PC off",
            2 => "hibernate the PC",
            3 => "put the PC to sleep",
            4 => "restart the PC",
            5 => {
                send(owner, WM_CLOSE, 0, 0);
                return;
            }
            _ => return,
        };
        if !confirm(owner, &format!("Archiving done. {action}?")) {
            return;
        }
        match mode {
            1 => {
                let mut cmd = std::process::Command::new("shutdown");
                let _ = crate::scrub_external_env(&mut cmd)
                    .args(["/s", "/t", "0"])
                    .spawn();
            }
            4 => {
                let mut cmd = std::process::Command::new("shutdown");
                let _ = crate::scrub_external_env(&mut cmd)
                    .args(["/r", "/t", "0"])
                    .spawn();
            }
            2 | 3 => {
                #[link(name = "powrprof")]
                extern "system" {
                    fn SetSuspendState(hibernate: i32, force: i32, wakeup_disabled: i32) -> i32;
                }
                let _ = SetSuspendState(if mode == 2 { 1 } else { 0 }, 0, 0);
            }
            _ => {}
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
            // Settings > Paths "Append archive name to path" (on by
            // default in the original).
            if extra.get("append_archive_name").map(|s| s.as_str()) == Some("0") {
                parent.to_string_lossy().into_owned()
            } else {
                let stem = archive.file_stem().unwrap_or_default().to_string_lossy();
                parent.join(stem.as_ref()).to_string_lossy().into_owned()
            }
        } else {
            default_dest
        };
        // Settings > Paths "Remove redundant folders from
        // extraction path" (…\foo\foo -> …\foo).
        let default_dest = if setting_flag("remove_redundant_folders") {
            crate::wizard_settings::collapse_redundant_dest(&default_dest)
        } else {
            default_dest
        };
        let selected = (*app).selected_rows();
        // GETEXTRPATH 340x230 / ADV 340x219 / OPT 340x230 pages
        // + tab strip + button row.
        let mut spec = DlgSpec::new("Extraction path and options", 340, 276);
        spec.tabs = vec!["General", "Advanced", "Options"];
        spec.help_button = true;
        // Timestamp setting wired to -ts. Wait/background stay
        // disabled with the reason in the label.
        spec.disabled_ids = vec![302, 303];
        spec.controls = vec![
            // General
            label(0, 5, 2, 258, "&Destination path (will be created if does not exist)"),
            edit_combo(101, 0, 5, 14, 258, Vec::new(), false),
            button(102, 0, 272, 3, 62, "Display"),
            button(103, 0, 272, 18, 62, "New folder"),
            ctl(104, 0, CtlKind::ListBox { multi: false }, 170, 38, 164, 187, ""),
            group(0, 5, 35, 157, 50, "Update mode"),
            radio(105, 0, 11, 47, 145, "Extract and &replace files", true),
            radio(106, 0, 11, 59, 145, "Extract and &update files", false),
            radio(107, 0, 11, 71, 145, "&Freshen existing files only", false),
            group(0, 5, 89, 157, 62, "Overwrite mode"),
            radio(108, 0, 11, 101, 145, "&Ask before overwrite", true),
            radio(109, 0, 11, 113, 145, "Overwrite &without prompt", false),
            radio(110, 0, 11, 125, 145, "&Skip existing files", false),
            radio(111, 0, 11, 137, 145, "Rename &automatically", false),
            group(0, 5, 155, 157, 50, "Miscellaneous"),
            check(112, 0, 11, 167, 145, "&Keep broken files"),
            check(113, 0, 11, 179, 145, "Display files in &Explorer"),
            check(115, 0, 11, 191, 145, "Extract &selected files only"),
            button(114, 0, 5, 211, 157, "&Save settings"),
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
            check(302, 2, 8, 18, 324, "Wait if another RustRAR copy is active"),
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
        let password_rc = std::rc::Rc::new(std::cell::RefCell::new(None::<String>));
        let password_cb = password_rc.clone();
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            let owner = ctx.hwnd;
            match id {
                102 => {
                    // Display: browse for the destination folder.
                    if let Some(folder) = browse_folder_dialog(owner, "Destination path") {
                        match folder.to_str() {
                            Some(s) => ctx.set(101, s),
                            None => err_box(
                                owner,
                                "That folder path is not valid UTF-8 and cannot be used.",
                            ),
                        }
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
        // File mask: matching entry indices, duplicates included.
        let mask = result.get(207).trim().to_string();
        let selected_only = result.is_checked(115);
        let selected_indices = if mask.is_empty() {
            None
        } else {
            Some(
                (*app)
                    .entries
                    .iter()
                    .filter(|e| !e.is_dir && wildcard_match(&mask, &e.name))
                    .map(|e| e.index)
                    .collect::<Vec<_>>(),
            )
        };
        if result.is_checked(203)
            && !result.is_checked(202)
            && !confirm(
                (*app).hwnd,
                "Extract absolute paths restores files to their original locations, outside the destination folder. Only do this for archives you trust. Continue?",
            )
        {
            return;
        }
        extra_set(&[
            ("keep_broken", if result.is_checked(112) { "1" } else { "0" }),
            ("display_explorer", if result.is_checked(113) { "1" } else { "0" }),
        ]);
        let extracted = do_extract(
            app,
            ExtractOpts {
                dest: PathBuf::from(&dest_text),
                update_mode,
                overwrite,
                keep_paths: !result.is_checked(202),
                absolute_paths: result.is_checked(203) && !result.is_checked(202),
                keep_broken: result.is_checked(112),
                display_explorer: result.is_checked(113),
                selected_only,
                selected_indices,
                password: password_rc.borrow().clone(),
                ts: format!(
                    "{},{},{}",
                    if result.is_checked(204) { 1 } else { 0 },
                    if result.is_checked(205) { 1 } else { 0 },
                    if result.is_checked(206) { 1 } else { 0 }
                ),
            },
        );
        // Delete archive only after a successful extraction.
        if extracted && result.is_checked(301) {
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
    // Resource layout 220x213 DU; extraction variant shrinks.
    let mut spec = DlgSpec::new(title, 220, if confirm_needed { 213 } else { 180 });
    spec.help_button = true;
    spec.wide_buttons = true;
    spec.controls = vec![
        ctl(
            0,
            ALWAYS,
            CtlKind::CenterLabel,
            2,
            8,
            217,
            8,
            if confirm_needed {
                "Archiving with password"
            } else {
                "Enter password for extraction"
            },
        ),
        group(
            ALWAYS,
            5,
            38,
            210,
            if confirm_needed { 148 } else { 115 },
            "",
        ),
        label(ALWAYS, 12, 49, 196, "&Enter password"),
        // Editable history combo like the resource layout. History
        // items stay empty: previous passwords are never stored in
        // plaintext just to fill a dropdown.
        edit_combo(101, ALWAYS, 12, 60, 196, Vec::new(), true),
    ];
    if confirm_needed {
        spec.controls
            .push(label(ALWAYS, 12, 78, 196, "&Reenter password for verification"));
        spec.controls.push(ctl(
            102,
            ALWAYS,
            CtlKind::Edit {
                password: true,
                multiline: false,
                readonly: false,
            },
            12,
            89,
            196,
            12,
            "",
        ));
        spec.controls.push(check(104, ALWAYS, 12, 110, 196, "&Show password"));
        spec.controls.push(check(103, ALWAYS, 12, 123, 196, "Encrypt file &names"));
        // No ZIP legacy (ZipCrypto) writer in core, ZIP uses AES:
        // the check is removed rather than shown unwired.
        spec.controls.push(check(106, ALWAYS, 12, 136, 196, "Use for &all archives"));
        spec.controls.push(button(107, ALWAYS, 12, 163, 196, "&Organize passwords..."));
    } else {
        spec.controls.push(check(104, ALWAYS, 12, 82, 196, "&Show password"));
        spec.controls.push(check(103, ALWAYS, 12, 95, 196, "Encrypt file &names"));
        spec.controls.push(button(107, ALWAYS, 12, 120, 196, "&Organize passwords..."));
    }
    // Show-password toggles ES_PASSWORD via EM_SETPASSWORDCHAR.
    let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
        if id == 107 {
            let app = main_app();
            if !app.is_null() {
                passwords_dialog(app);
            }
        }
        if id == 104 {
            let show = ctx.checked(104);
            for edit_id in [101, 102] {
                if let Some(h) = ctx.controls.get(&edit_id) {
                    // EM_SETPASSWORDCHAR = 0x00CC; 0 shows the text.
                    // 101 is a combo: message goes to its edit child.
                    send(*h, 0x00CC, if show { 0 } else { '●' as usize }, 0);
                    unsafe {
                        #[link(name = "user32")]
                        extern "system" {
                            fn GetWindow(hwnd: HWND, cmd: u32) -> HWND;
                        }
                        let child = GetWindow(*h, 5); // GW_CHILD
                        if !child.is_invalid() {
                            send(child, 0x00CC, if show { 0 } else { '●' as usize }, 0);
                            let _ = InvalidateRect(child, None, true);
                        }
                        let _ = InvalidateRect(*h, None, true);
                    }
                }
            }
        }
        DlgAction::Stay
    });
    if confirm_needed {
        spec.validate = Some(Box::new(|ctx: &DlgCtx| {
            let ok = ctx.get(101) == ctx.get(102);
            if !ok {
                err_box(ctx.hwnd, "The passwords do not match. Try again.");
            }
            ok
        }));
    }
    let mut initial = DlgResult::default();
    initial
        .checked
        .insert(103, extra_get("encrypt_names").as_deref() == Some("1"));
    initial
        .checked
        .insert(106, extra_get("reuse_password").as_deref() == Some("1"));
    let result = run_dialog(owner, spec, initial, HashMap::new(), Some(callback))?;
    let password = result.get(101).to_string();
    if confirm_needed {
        extra_set(&[
            (
                "encrypt_names",
                if result.is_checked(103) { "1" } else { "0" },
            ),
            // Use for all archives = session password reuse, the
            // same flag Settings and the archive flows already read.
            (
                "reuse_password",
                if result.is_checked(106) { "1" } else { "0" },
            ),
        ]);
    }
    Some(password)
}
fn password_dialog(app: *mut App, owner: HWND, set_default: bool) {
    unsafe {
        // The password store is process-global: changing it while
        // a backgrounded operation runs would swap the password
        // under that operation.
        if env_op_active() {
            err_box(
                owner,
                "An operation is running; wait for it to finish before changing the password.",
            );
            return;
        }
        if let Some(password) = password_prompt(owner, "Enter password", true) {
            if password.is_empty() {
                crate::set_password(None);
                crate::remove_carrier_env("RUSTAR_PASSWORD");
                (*app).password_bound = None;
                let mut s = crate::load_settings();
                s.has_password = false;
                let _ = crate::save_settings(&s);
                info_box(owner, "Default password cleared.");
            } else {
                crate::set_password(Some(password.clone()));
                crate::remove_carrier_env("RUSTAR_PASSWORD");
                (*app).password_bound = (*app).archive.clone();
                if set_default {
                    let mut s = crate::load_settings();
                    s.has_password = true;
                    match crate::save_settings(&s) {
                        Ok(()) => info_box(
                            owner,
                            "Default password set for this session. Only the fact that a password is set is saved, never the password itself.",
                        ),
                        Err(e) => err_box(owner, &format!("Cannot save settings: {e}")),
                    }
                }
            }
            let _ = app;
        }
    }
}

// ---------------------------------------------------------------------------
// Find files (FINDFILES 310x163, template coordinates/mnemonics)
// and the small Find dialog (FINDDLG 218x74) used in text.
// ---------------------------------------------------------------------------
fn find_history(key: &str) -> Vec<String> {
    // Settings > Interface "Allow history in dialogs".
    if !setting_flag("history_in_dialogs") {
        return Vec::new();
    }
    extra_get(key)
        .map(|v| {
            v.split('|')
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}
fn find_history_push(key: &str, value: &str) {
    if !setting_flag("history_in_dialogs") {
        return;
    }
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    let mut items = vec![value.to_string()];
    for item in find_history(key) {
        if item != value && items.len() < 10 {
            items.push(item);
        }
    }
    extra_set(&[(key, &items.join("|"))]);
}
/// Persist FINDFILES values as the defaults for the next open
/// (the template Save button; also done on OK).
fn find_save_defaults(
    names: &str,
    string: &str,
    area: &str,
    types: &str,
    checks: [(i32, bool); 7],
) {
    let flag = |id: i32| {
        if checks.iter().any(|(c, v)| *c == id && *v) {
            "1"
        } else {
            "0"
        }
    };
    extra_set(&[
        ("find_names", names),
        ("find_string", string),
        ("find_types", types),
        ("find_case", flag(109)),
        ("find_tables", flag(110)),
        ("find_hex", flag(111)),
        ("find_subfolders", flag(102)),
        ("find_files", flag(103)),
        ("find_archives", flag(104)),
        ("find_skip_encrypted", flag(105)),
    ]);
    find_history_push("find_names_hist", names);
    find_history_push("find_string_hist", string);
    find_history_push("find_area_hist", area);
    find_history_push("find_types_hist", types);
}
fn find_checks_from_ctx(ctx: &DlgCtx) -> [(i32, bool); 7] {
    [
        (109, ctx.checked(109)),
        (110, ctx.checked(110)),
        (111, ctx.checked(111)),
        (102, ctx.checked(102)),
        (103, ctx.checked(103)),
        (104, ctx.checked(104)),
        (105, ctx.checked(105)),
    ]
}
/// Select rows of the open archive by entry index, switching to
/// flat view when a hit is not a direct child of the shown folder.
fn select_entry_indices(app: *mut App, indices: &[usize]) {
    unsafe {
        if indices.is_empty() || (*app).archive.is_none() {
            return;
        }
        if !(*app).flat {
            let current_dir = (*app).current_dir.clone();
            let any_deep = (*app).entries.iter().any(|e| {
                if !indices.contains(&e.index) {
                    return false;
                }
                match e.name.strip_prefix(current_dir.as_str()) {
                    Some(rest) => rest.trim_end_matches('/').contains('/'),
                    None => true,
                }
            });
            if any_deep {
                (*app).flat = true;
                extra_set(&[("flat_view", "1")]);
                (*app).refresh_rows();
            }
        }
        (*app).select_all(false);
        let mut first: Option<usize> = None;
        (*app).notify_suppress += 1;
        for i in 0..(*app).rows.len() {
            let row = (&(*app).rows)[i].clone();
            if !row.synthetic && indices.contains(&row.info.index) {
                (*app).select_index(i, true, first.is_none());
                if first.is_none() {
                    first = Some(i);
                }
            }
        }
        (*app).notify_suppress -= 1;
        (*app).update_status();
        (*app).update_enablement();
        if let Some(first) = first {
            send((*app).list, LVM_ENSUREVISIBLE, first, 0);
            set_focus((*app).list);
        }
    }
}
fn find_dialog(app: *mut App) {
    unsafe {
        // Search area defaults to the open archive itself (the
        // pre-existing Find behavior: search its entries), or the
        // browsed folder when no archive is open. A folder area
        // walks the disk. Check defaults are the saved ones; first
        // run keeps the old behavior (subfolders on, case off)
        // with both files and archives enabled. The original
        // first-run defaults are not in the templates, so Save
        // makes them the user's own from then on.
        let area_default = match &(*app).archive {
            Some(archive) => archive.display().to_string(),
            None => (*app).last_dir.display().to_string(),
        };
        let saved = |key: &str, default: bool| match extra_get(key).as_deref() {
            Some("1") => true,
            Some("0") => false,
            _ => default,
        };
        let mut spec = DlgSpec::new("Find files", 310, 163);
        spec.no_buttons = true;
        spec.controls = vec![
            group(ALWAYS, 8, 7, 143, 131, "What to find"),
            label(ALWAYS, 15, 22, 127, "File &names to find"),
            edit_combo_h(
                101,
                ALWAYS,
                15,
                31,
                127,
                90,
                find_history("find_names_hist"),
                false,
            ),
            label(ALWAYS, 15, 50, 127, "&String to find"),
            edit_combo_h(
                108,
                ALWAYS,
                15,
                59,
                127,
                90,
                find_history("find_string_hist"),
                false,
            ),
            check(109, ALWAYS, 15, 83, 134, "Match &case"),
            check(110, ALWAYS, 15, 95, 134, "Use all &tables"),
            check(111, ALWAYS, 15, 107, 134, "&Hexadecimal search"),
            group(ALWAYS, 159, 7, 143, 131, "Where to find"),
            label(ALWAYS, 166, 22, 127, "Sea&rch area"),
            edit_combo_h(
                106,
                ALWAYS,
                166,
                31,
                127,
                90,
                find_history("find_area_hist"),
                false,
            ),
            label(ALWAYS, 166, 50, 127, "Arch&ive types"),
            edit_combo_h(
                107,
                ALWAYS,
                166,
                59,
                127,
                90,
                find_history("find_types_hist"),
                false,
            ),
            check(102, ALWAYS, 166, 83, 134, "Find in subfo&lders"),
            check(103, ALWAYS, 166, 95, 134, "Find in &files"),
            check(104, ALWAYS, 166, 107, 134, "Find in &archives"),
            check(105, ALWAYS, 166, 119, 134, "Skip &encrypted"),
            ctl(IDOK, ALWAYS, CtlKind::DefButton, 43, 143, 50, 14, "OK"),
            button(IDCANCEL, ALWAYS, 101, 143, 50, "Cancel"),
            button(112, ALWAYS, 159, 143, 50, "Sa&ve"),
            button(9, ALWAYS, 217, 143, 50, "Help"),
        ];
        spec.validate = Some(Box::new(|ctx| {
            if ctx.get(101).trim().is_empty() && ctx.get(108).trim().is_empty() {
                err_box(
                    ctx.hwnd,
                    "Enter file names to find, a string to find, or both.",
                );
                return false;
            }
            if ctx.get(106).trim().is_empty() {
                err_box(ctx.hwnd, "Enter a search area (folder or archive).");
                return false;
            }
            if !ctx.checked(103) && !ctx.checked(104) {
                err_box(
                    ctx.hwnd,
                    "Enable \"Find in files\", \"Find in archives\", or both.",
                );
                return false;
            }
            if ctx.checked(111) && !ctx.get(108).trim().is_empty() {
                if let Err(e) = crate::parse_hex_search(ctx.get(108).trim()) {
                    err_box(ctx.hwnd, &e);
                    return false;
                }
            }
            true
        }));
        let mut initial = DlgResult::default();
        initial
            .text
            .insert(101, extra_get("find_names").unwrap_or_default());
        initial
            .text
            .insert(108, extra_get("find_string").unwrap_or_default());
        initial.text.insert(106, area_default);
        initial
            .text
            .insert(107, extra_get("find_types").unwrap_or_default());
        initial.checked.insert(109, saved("find_case", false));
        initial.checked.insert(110, saved("find_tables", false));
        initial.checked.insert(111, saved("find_hex", false));
        initial.checked.insert(102, saved("find_subfolders", true));
        initial.checked.insert(103, saved("find_files", true));
        initial.checked.insert(104, saved("find_archives", true));
        initial
            .checked
            .insert(105, saved("find_skip_encrypted", false));
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> =
            Box::new(move |ctx, id| {
                match id {
                    112 => find_save_defaults(
                        ctx.get(101).trim(),
                        ctx.get(108).trim(),
                        ctx.get(106).trim(),
                        ctx.get(107).trim(),
                        find_checks_from_ctx(ctx),
                    ),
                    9 => help_dialog(ctx.hwnd),
                    _ => {}
                }
                DlgAction::Stay
            });
        let Some(result) =
            run_dialog((*app).hwnd, spec, initial, HashMap::new(), Some(callback))
        else {
            return;
        };
        let names = result.get(101).trim().to_string();
        let string = result.get(108).trim().to_string();
        let area = result.get(106).trim().to_string();
        let types = result.get(107).trim().to_string();
        let checks = [
            (109, result.is_checked(109)),
            (110, result.is_checked(110)),
            (111, result.is_checked(111)),
            (102, result.is_checked(102)),
            (103, result.is_checked(103)),
            (104, result.is_checked(104)),
            (105, result.is_checked(105)),
        ];
        find_save_defaults(&names, &string, &area, &types, checks);
        let search = if string.is_empty() {
            None
        } else if result.is_checked(111) {
            match crate::parse_hex_search(&string) {
                Ok(bytes) => Some(crate::ByteSearch::new_bytes(bytes)),
                Err(e) => {
                    err_box((*app).hwnd, &e);
                    return;
                }
            }
        } else {
            Some(crate::ByteSearch::new_string(
                &string,
                result.is_checked(109),
                result.is_checked(110),
            ))
        };
        let params = crate::FindParams {
            names,
            search,
            match_case: result.is_checked(109),
            archive_types: types,
            subfolders: result.is_checked(102),
            in_files: result.is_checked(103),
            in_archives: result.is_checked(104),
            skip_encrypted: result.is_checked(105),
        };
        let area_path = PathBuf::from(&area);
        let slot = std::sync::Arc::new(std::sync::Mutex::new(
            None::<crate::FindOutcome>,
        ));
        let slot_worker = slot.clone();
        let outcome = run_worker((*app).hwnd, "Find files", move |cancel| {
            let _guard = EnvGuard::new();
            let found = crate::find_search(&area_path, &params, cancel);
            if let Ok(mut s) = slot_worker.lock() {
                *s = Some(found);
            }
            Ok(String::new())
        });
        if outcome.is_none() {
            return;
        }
        let Some(found) = slot.lock().ok().and_then(|mut s| s.take()) else {
            return;
        };
        if found.hits.is_empty() {
            let mut message = "No matches found.".to_string();
            if found.errors > 0 {
                message.push_str(&format!(
                    "\n\n{} file(s) could not be read.",
                    found.errors
                ));
            }
            err_box((*app).hwnd, &message);
            return;
        }
        // Hits in the open archive are selected in the main list,
        // as the old Find did; the results list shows everything.
        if let Some(open) = (*app).archive.clone() {
            let indices: Vec<usize> = found
                .hits
                .iter()
                .filter(|h| h.archive.as_ref() == Some(&open))
                .filter_map(|h| h.entry_index)
                .collect();
            select_entry_indices(app, &indices);
        }
        find_results_dialog(app, &found);
    }
}
/// Search results list (the original shows CMDWNDFIND; this is a
/// plain list at no template size). Open navigates to the hit.
fn find_results_dialog(app: *mut App, found: &crate::FindOutcome) {
    unsafe {
        let mut spec = DlgSpec::new("Find files", 420, 300);
        let mut summary = format!(
            "Found {} match{}",
            found.hits.len(),
            if found.hits.len() == 1 { "" } else { "es" }
        );
        if found.truncated {
            summary.push_str(" (list truncated)");
        }
        if found.errors > 0 {
            summary.push_str(&format!(
                "; {} file(s) could not be read",
                found.errors
            ));
        }
        spec.controls = vec![
            label(ALWAYS, 8, 8, 404, &summary.replace('&', "&&")),
            ctl(
                101,
                ALWAYS,
                CtlKind::ListBox { multi: false },
                8,
                20,
                404,
                240,
                "",
            ),
        ];
        spec.ok_text = "Open";
        spec.cancel_text = Some("Close");
        let mut initial = DlgResult::default();
        initial.list_sel.insert(101, vec![0]);
        let mut lists = HashMap::new();
        lists.insert(
            101,
            found.hits.iter().map(|h| h.display.clone()).collect(),
        );
        let Some(result) = run_dialog((*app).hwnd, spec, initial, lists, None)
        else {
            return;
        };
        let Some(&sel) = result.list_sel.get(&101).and_then(|v| v.first())
        else {
            return;
        };
        let Some(hit) = found.hits.get(sel) else { return };
        match (&hit.archive, hit.entry_index) {
            (Some(archive), Some(index)) => {
                if (*app).archive.as_ref() != Some(archive) {
                    (*app).flat = true;
                    open_archive(app, archive.clone());
                }
                select_entry_indices(app, &[index]);
            }
            _ => {
                // Plain file: show its folder.
                let path = PathBuf::from(&hit.display);
                if let Some(parent) = path.parent() {
                    (*app).archive = None;
                    (*app).entries.clear();
                    (*app).current_dir.clear();
                    (*app).last_dir = parent.to_path_buf();
                    (*app).refresh_rows();
                    (*app).update_enablement();
                }
            }
        }
    }
}
/// FINDDLG 218x74: find in text (comment editor). Returns
/// (needle, whole word, case sensitive).
fn find_text_dialog(owner: HWND) -> Option<(String, bool, bool)> {
    let mut spec = DlgSpec::new("Find", 218, 74);
    spec.no_buttons = true;
    spec.controls = vec![
        group(ALWAYS, 5, 0, 150, 69, ""),
        label(ALWAYS, 14, 8, 136, "Fi&nd:"),
        edit_combo_h(
            101,
            ALWAYS,
            14,
            19,
            135,
            77,
            find_history("find_text_hist"),
            false,
        ),
        check(102, ALWAYS, 14, 40, 133, "Match &whole word only"),
        check(103, ALWAYS, 14, 52, 133, "&Case sensitive"),
        ctl(IDOK, ALWAYS, CtlKind::DefButton, 162, 3, 50, 14, "&Find"),
        button(IDCANCEL, ALWAYS, 162, 20, 50, "Cancel"),
    ];
    spec.validate = Some(Box::new(|ctx| {
        if ctx.get(101).is_empty() {
            err_box(ctx.hwnd, "Enter a string to find.");
            return false;
        }
        true
    }));
    let mut initial = DlgResult::default();
    initial
        .text
        .insert(101, extra_get("find_text").unwrap_or_default());
    initial.checked.insert(102, extra_flag("find_text_whole"));
    initial.checked.insert(103, extra_flag("find_text_case"));
    let result = run_dialog(owner, spec, initial, HashMap::new(), None)?;
    let needle = result.get(101).to_string();
    extra_set(&[
        ("find_text", &needle),
        (
            "find_text_whole",
            if result.is_checked(102) { "1" } else { "0" },
        ),
        (
            "find_text_case",
            if result.is_checked(103) { "1" } else { "0" },
        ),
    ]);
    find_history_push("find_text_hist", &needle);
    Some((needle, result.is_checked(102), result.is_checked(103)))
}

// ---------------------------------------------------------------------------
// Settings sub-dialogs opened from the CONFIG pages (profiles,
// predefined values, context menu items, toolbar buttons, list font).
// ---------------------------------------------------------------------------
fn define_dictionary_dialog(owner: HWND) {
    // "Define dictionary sizes..." - chooses the default dictionary
    // the Add dialog starts from (persisted dictionary keys).
    let mut spec = DlgSpec::new("Define dictionary sizes", 240, 86);
    spec.controls = vec![
        label(ALWAYS, 8, 8, 224, "Default &dictionary size"),
        combo(101, ALWAYS, 8, 20, 120, &DICTIONARY_LABELS),
    ];
    let mut initial = DlgResult::default();
    initial.combo.insert(101, dictionary_index());
    if let Some(result) = run_dialog(owner, spec, initial, HashMap::new(), None) {
        let dict = result.combo_sel(101).min(20);
        extra_set(&[
            ("dictionary", &dict.to_string()),
            ("dictionary_bytes", &DICTIONARY_BYTES[dict].to_string()),
        ]);
    }
}

fn define_volume_dialog(owner: HWND) {
    // "Define volume sizes..." - predefined split sizes offered by
    // the Wizard split combo, comma-separated with units.
    let mut spec = DlgSpec::new("Define volume sizes", 300, 86);
    spec.controls = vec![
        label(ALWAYS, 8, 8, 284, "Predefined &volume sizes"),
        edit(101, ALWAYS, 8, 20, 284),
    ];
    let mut initial = DlgResult::default();
    initial.text.insert(
        101,
        extra_get("volume_sizes")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "10 MB, 100 MB, 700 MB, 1 GB, 4 GB".into()),
    );
    if let Some(result) = run_dialog(owner, spec, initial, HashMap::new(), None) {
        extra_set(&[("volume_sizes", result.get(101).trim())]);
    }
}

fn context_items_dialog(owner: HWND) {
    // "Context menu items..." - which shell verbs are offered.
    // Persisted as ctx_* flags for the shell extension.
    // (key, label, default on). Add to ZIP defaults off: the
    // original shows one "Add to <name>" item, not both formats.
    let items: [(&str, &str, bool); 18] = [
        ("ctx_extract_files", "Extract &files...", true),
        ("ctx_extract_here", "Extract &here", true),
        ("ctx_extract_to", "Extract to &folder\\", true),
        ("ctx_extract_each", "Extract each archive to separate folder", true),
        ("ctx_open", "&Open with RustRAR", true),
        ("ctx_add", "&Add to archive...", true),
        ("ctx_add_rar", "Add to <archive name>.rar", true),
        ("ctx_add_zip", "Add to <archive name>.zip", false),
        ("ctx_compress_rar_email", "Compress to <archive name>.rar and email", true),
        ("ctx_compress_email", "Compress and email...", true),
        ("ctx_test", "&Test archive", false),
        ("ctx_convert", "Convert archive...", false),
        ("ctx_drag_add", "Drag and drop: display archiving items", true),
        ("ctx_drag_extract", "Drag and drop: display extraction items", true),
        ("ctx_sfx_local", "Check for SFX archives: local disks", true),
        ("ctx_sfx_network", "Check for SFX archives: network disks", true),
        ("ctx_sfx_other", "Check for SFX archives: other disks", true),
        ("ctx_sfx_cloud", "Check for SFX archives: cloud files", false),
    ];
    let mut spec = DlgSpec::new("Context menu items", 280, 316);
    spec.controls = items
        .iter()
        .enumerate()
        .map(|(i, (_, text, _))| check(101 + i as i32, ALWAYS, 8, 8 + 14 * i as i32, 264, text))
        .collect();
    spec.controls.push(label(
        ALWAYS,
        8,
        264,
        264,
        "Always display archiving items for (masks, * = all):",
    ));
    spec.controls.push(edit(201, ALWAYS, 8, 278, 264));
    let mut initial = DlgResult::default();
    for (i, (key, _, default_on)) in items.iter().enumerate() {
        initial.checked.insert(
            101 + i as i32,
            match extra_get(key).as_deref() {
                Some("0") => false,
                Some(_) => true,
                None => *default_on,
            },
        );
    }
    initial.text.insert(
        201,
        extra_get("ctx_always_archiving").unwrap_or_else(|| "*.iso".into()),
    );
    if let Some(result) = run_dialog(owner, spec, initial, HashMap::new(), None) {
        extra_set(&[("ctx_always_archiving", result.get(201).trim())]);
        let pairs: Vec<(&str, &str)> = items
            .iter()
            .enumerate()
            .map(|(i, (key, _, _))| {
                (
                    *key,
                    if result.is_checked(101 + i as i32) {
                        "1"
                    } else {
                        "0"
                    },
                )
            })
            .collect();
        extra_set(&pairs);
    }
}

fn toolbar_buttons_dialog(owner: HWND, show_text: bool, size_set: usize) -> Option<(bool, usize)> {
    // "Buttons..." - toolbar button text/size, mirrors Interface page.
    let mut spec = DlgSpec::new("Toolbar buttons", 240, 100);
    spec.controls = vec![
        label(ALWAYS, 8, 8, 224, "Button &size"),
        combo(
            101,
            ALWAYS,
            8,
            20,
            180,
            &[
                "Automatic (by DPI)",
                "24 x 18",
                "32 x 24",
                "48 x 36",
                "64 x 48",
                "128 x 96",
            ],
        ),
        check(102, ALWAYS, 8, 44, 224, "Show buttons te&xt"),
    ];
    let mut initial = DlgResult::default();
    initial.combo.insert(101, size_set.min(5));
    initial.checked.insert(102, show_text);
    run_dialog(owner, spec, initial, HashMap::new(), None)
        .map(|r| (r.is_checked(102), r.combo_sel(101).min(5)))
}

fn set_list_font_dialog(owner: HWND) {
    // "Set font..." - file list font name/size, persisted and
    // applied to the list when Settings is saved.
    let mut spec = DlgSpec::new("Set font", 260, 110);
    spec.controls = vec![
        label(ALWAYS, 8, 8, 244, "&Font name"),
        edit(101, ALWAYS, 8, 20, 244),
        label(ALWAYS, 8, 42, 244, "Font &size"),
        edit(102, ALWAYS, 8, 54, 60),
    ];
    let mut initial = DlgResult::default();
    initial.text.insert(
        101,
        extra_get("list_font")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Segoe UI".into()),
    );
    initial.text.insert(
        102,
        extra_get("list_font_size")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "9".into()),
    );
    if let Some(result) = run_dialog(owner, spec, initial, HashMap::new(), None) {
        let size = result
            .get(102)
            .trim()
            .parse::<i32>()
            .unwrap_or(9)
            .clamp(6, 32)
            .to_string();
        extra_set(&[
            ("list_font", result.get(101).trim()),
            ("list_font_size", &size),
        ]);
    }
}

// ---------------------------------------------------------------------------
// Settings: the original 8 CONFIG pages (Compression / Paths /
// File list / Viewer / Integration / Interface / Security / System),
// 309 DU wide, template coordinates and mnemonics, no General page.
// Control ids are page*1000 + template id. Values persist in the
// win32-extra key/value file; crate::Settings fields that the
// original keeps in profiles (level/method/solid/overwrite) and the
// virus-scan command are preserved untouched.
// ---------------------------------------------------------------------------
fn settings_dialog(app: *mut App, start_tab: usize) {
    unsafe {
        use crate::wizard_settings as ws;
        let extra = load_kv(&extra_path());
        let get = |k: &str| extra.get(k).cloned().unwrap_or_default();
        let flag = |k: &str| ws::flag_or_default(extra.get(k).map(|s| s.as_str()), k);
        // Tallest page Paths 309x216 + tab strip + button row.
        let mut spec = DlgSpec::new("Settings", 309, 262);
        spec.tabs = ws::SETTINGS_TABS.to_vec();
        spec.help_button = true;
        spec.start_tab = if start_tab == usize::MAX {
            get("settings_tab").parse().unwrap_or(0)
        } else {
            start_tab
        }
        .min(7);
        // Association checkboxes: template id/position per
        // ws::ASSOCIATIONS entry, Integration page (4).
        const ASSOC_POS: [(i32, i32, i32); 18] = [
            (101, 16, 21), (102, 16, 33), (106, 16, 45), (104, 16, 57),
            (110, 16, 69), (103, 16, 81), (108, 16, 93), (112, 16, 105),
            (111, 16, 117), (115, 48, 21), (105, 48, 33), (107, 48, 45),
            (109, 48, 57), (113, 48, 69), (114, 48, 81), (116, 48, 93),
            (117, 48, 105), (118, 48, 117),
        ];
        let integrate = flag("shell_integration");
        if !integrate {
            spec.disabled_ids = vec![5124, 5125, 5126, 5128];
        }
        let mut controls: Vec<Ctl> = vec![
            // Compression (0) CONFIGCOMPRESSION 309x168
            group(0, 7, 7, 148, 46, "Compression profiles"),
            button(1102, 0, 14, 19, 133, "Create &default..."),
            button(1103, 0, 14, 34, 133, "&Organize..."),
            group(0, 162, 7, 139, 46, "Predefined values"),
            button(1105, 0, 169, 19, 125, "Define &volume sizes..."),
            button(1106, 0, 169, 34, 125, "Define d&ictionary sizes..."),
            label(0, 7, 60, 295, "&Maximum dictionary size allowed to extract"),
            edit(1108, 0, 7, 69, 28),
            spin(0, 24, 69),
            label(0, 37, 71, 11, "GB"),
            label(0, 7, 89, 294, "File &types to open as archives first"),
            edit(1112, 0, 7, 98, 294),
            label(0, 7, 116, 160, "Default archive &format"),
            combo_h(1113, 0, 7, 125, 112, 90, crate::ADD_FORMAT_LABELS.as_slice()),
            // Paths (1) CONFIGPATHS 309x216
            group(1, 7, 7, 294, 46, "Folder for &temporary files"),
            edit(2101, 1, 14, 22, 226),
            button(2103, 1, 244, 21, 50, "Browse..."),
            check(2102, 1, 14, 37, 280, "&Use only for removable disks"),
            group(1, 7, 59, 294, 46, "&Start-up folder"),
            edit(2104, 1, 14, 74, 226),
            button(2106, 1, 244, 73, 50, "Browse..."),
            check(2105, 1, 14, 89, 280, "R&estore last working folder on start-up"),
            group(1, 7, 111, 294, 32, "Default &folder for archives"),
            edit(2107, 1, 14, 126, 226),
            button(2108, 1, 244, 125, 50, "Browse..."),
            group(1, 7, 148, 294, 58, "Default folder for &extracted files"),
            edit(2109, 1, 14, 163, 226),
            button(2110, 1, 244, 162, 50, "Browse..."),
            check(2111, 1, 14, 177, 280, "Append archive &name to path"),
            check(2112, 1, 14, 189, 280, "&Remove redundant folders from extraction path"),
            // File list (2) CONFIGLIST 309x168 (controls run to 188)
            group(2, 7, 7, 130, 39, "List type"),
            radio(3101, 2, 14, 18, 118, "&List view", true),
            radio(3102, 2, 14, 30, 118, "&Details", false),
            group(2, 7, 52, 130, 51, "List style"),
            check(3103, 2, 14, 63, 118, "Show g&rid lines"),
            check(3104, 2, 14, 75, 118, "Full ro&w select"),
            check(3105, 2, 14, 87, 118, "Chec&kboxes"),
            group(2, 146, 7, 155, 96, "Selection"),
            // Template creation order: single, double, then the
            // underline radio group.
            radio(3106, 2, 153, 19, 145, "&Single click to open an item", true),
            radio(3107, 2, 153, 74, 145, "Dou&ble click to open an item", false),
            radio(3108, 2, 161, 33, 137, "Do &not underline names", true),
            radio(3109, 2, 161, 45, 137, "Underline &current name", false),
            radio(3110, 2, 161, 57, 137, "Und&erline all names", false),
            group(2, 7, 111, 294, 77, "Files"),
            check(3113, 2, 14, 121, 284, "S&how archives first"),
            check(3114, 2, 14, 133, 284, "Show encr&ypted or compressed NTFS files in color"),
            check(3115, 2, 14, 145, 223, "Merge &volumes contents"),
            check(3116, 2, 14, 157, 203, "Sh&ow seconds"),
            check(3117, 2, 14, 169, 203, "E&xact sizes"),
            button(3112, 2, 217, 155, 80, "Col&umns..."),
            button(3111, 2, 217, 171, 80, "Set &font..."),
            // Viewer (3) CONFIGVIEWER 309x168
            group(3, 7, 7, 140, 64, "Viewer type"),
            radio(4101, 3, 14, 19, 130, "&Internal viewer", true),
            radio(4102, 3, 14, 31, 130, "&External viewer", false),
            radio(4103, 3, 14, 43, 130, "Asso&ciated program", false),
            radio(4104, 3, 14, 55, 130, "As&k", false),
            group(3, 156, 7, 145, 64, "Internal viewer"),
            check(4105, 3, 163, 19, 135, "&Autodetect encoding"),
            check(4106, 3, 163, 31, 135, "&Reuse existing window"),
            check(4107, 3, 163, 43, 135, "&Word wrap"),
            label(3, 189, 58, 58, "&tab size"),
            edit(4108, 3, 163, 56, 24),
            spin(3, 183, 56),
            label(3, 7, 77, 294, "&Unpack everything for"),
            edit(4111, 3, 7, 86, 294),
            label(3, 7, 105, 294, "Ignore &modifications for"),
            edit(4112, 3, 7, 114, 294),
            label(3, 7, 133, 235, "External &viewer name"),
            edit(4113, 3, 7, 142, 235),
            button(4114, 3, 246, 141, 55, "&Browse..."),
            // Integration (4) CONFIGINTEGRATION 309x190
            group(4, 7, 7, 105, 147, "Associate RustRAR with"),
            button(5127, 4, 16, 134, 86, "Toggle &all"),
            group(4, 7, 161, 294, 32, "&User defined archive extensions"),
            edit_combo_h(5119, 4, 16, 175, 278, 167, Vec::new(), false),
            group(4, 121, 7, 180, 57, "Interface"),
            check(5120, 4, 128, 21, 167, "Add RustRAR to &Desktop"),
            check(5121, 4, 128, 33, 167, "Add RustRAR to &Start Menu"),
            check(5122, 4, 128, 45, 167, "Create RustRAR &program group"),
            group(4, 121, 71, 180, 83, "Shell integration"),
            check(5123, 4, 128, 84, 167, "&Integrate RustRAR into shell"),
            check(5124, 4, 128, 96, 167, "Cascaded con&text menus"),
            check(5125, 4, 128, 108, 167, "Ico&ns in context menus"),
            check(5126, 4, 128, 120, 167, "&Legacy context menus"),
            button(5128, 4, 128, 134, 140, "&Context menu items..."),
            // Interface (5) CONFIGINTERFACE 309x190
            group(5, 7, 7, 143, 52, "Color mode"),
            radio(6102, 5, 14, 18, 130, "Sys&tem default", true),
            radio(6103, 5, 14, 30, 130, "&Light", false),
            radio(6104, 5, 14, 42, 130, "&Dark", false),
            group(5, 7, 64, 143, 41, "History"),
            check(6106, 5, 14, 76, 130, "Keep archives &history"),
            check(6107, 5, 14, 88, 130, "Allow histor&y in dialogs"),
            group(5, 7, 110, 143, 81, "Toolbar"),
            combo_h(6109, 5, 14, 125, 128, 90, &["Automatic (by DPI)", "24 x 18", "32 x 24", "48 x 36", "64 x 48", "128 x 96"]),
            check(6110, 5, 14, 141, 130, "Show buttons te&xt"),
            check(6111, 5, 14, 153, 130, "Loc&k toolbars"),
            button(6112, 5, 14, 170, 64, "Toolb&ars..."),
            button(6113, 5, 79, 170, 63, "B&uttons..."),
            group(5, 158, 7, 143, 124, "Miscellaneous"),
            check(6115, 5, 167, 18, 131, "Activate Wi&zard on start"),
            check(6116, 5, 167, 30, 131, "Enable &sound"),
            check(6117, 5, 167, 42, 131, "Show archive &comment"),
            check(6118, 5, 167, 54, 131, "W&ord wrap in comment"),
            check(6119, 5, 167, 66, 131, "&Reuse existing window"),
            check(6120, 5, 167, 78, 131, "Al&ways on top"),
            check(6121, 5, 167, 90, 131, "&Full paths in title bar"),
            check(6122, 5, 167, 102, 131, "W&indows progress bars"),
            check(6123, 5, 167, 114, 131, "Taskbar &progress bar"),
            // Security (6) CONFIGSECURITY 309x168 (controls to 191)
            group(6, 7, 7, 294, 44, "Prohibited file types"),
            check(7102, 6, 14, 19, 280, "File &types to exclude from extracting"),
            edit(7103, 6, 14, 33, 280),
            group(6, 7, 57, 294, 44, "Propagate Mark of the Web"),
            combo_h(7105, 6, 14, 69, 140, 90, &["Never", "For potentially dangerous file types", "Always"]),
            edit(7106, 6, 14, 83, 280),
            check(7107, 6, 165, 67, 133, "&Zone value only"),
            group(6, 7, 107, 294, 51, "Wipe temporary files"),
            // Template creation order: Never, Always, Encrypted only.
            radio(7109, 6, 14, 118, 280, "&Never", true),
            radio(7111, 6, 14, 130, 280, "&Always", false),
            radio(7110, 6, 14, 142, 280, "&Encrypted only", false),
            group(6, 7, 164, 294, 27, "Miscellaneous"),
            check(7113, 6, 14, 175, 280, "Propose to select &virus scanner"),
            // System (7) CONFIGSYSTEM 309x190
            group(7, 7, 7, 143, 55, "Performance"),
            check(8102, 7, 14, 18, 130, "&Low priority"),
            label(7, 47, 34, 58, "&threads"),
            edit(8104, 7, 14, 32, 31),
            spin(7, 34, 31),
            check(8106, 7, 14, 46, 130, "Lar&ge memory pages"),
            group(7, 158, 7, 143, 55, "Logging"),
            check(8108, 7, 167, 18, 131, "Log &errors to file"),
            check(8109, 7, 167, 30, 131, "Li&mit log file size to"),
            edit(8110, 7, 179, 44, 24),
            label(7, 205, 46, 87, "kilobytes"),
        ];
        // Insert before Toggle all so creation/tab order matches
        // the template (associations first on the page).
        let assoc_pos = controls
            .iter()
            .position(|c| c.id == 5127)
            .unwrap_or(controls.len());
        let assoc_controls: Vec<Ctl> = ws::ASSOCIATIONS
            .iter()
            .enumerate()
            .map(|(i, (label_text, _))| {
                let (tid, x, y) = ASSOC_POS[i];
                check(5000 + tid, 4, x, y, 30, label_text)
            })
            .collect();
        controls.splice(assoc_pos..assoc_pos, assoc_controls);
        spec.controls = controls;
        let mut initial = DlgResult::default();
        // Compression
        initial.text.insert(
            1108,
            if get("max_dict_extract_gb").is_empty() {
                "64".into()
            } else {
                get("max_dict_extract_gb")
            },
        );
        initial.text.insert(1112, get("archive_first_types"));
        initial
            .combo
            .insert(1113, crate::add_format_index(&get("default_format")));
        // Paths
        initial.text.insert(2101, get("temp_folder"));
        initial.checked.insert(2102, flag("temp_removable_only"));
        initial.text.insert(2104, get("startup_folder"));
        initial.checked.insert(2105, flag("restore_last_folder"));
        initial.text.insert(2107, get("default_archive_folder"));
        initial.text.insert(2109, get("default_extract_folder"));
        initial.checked.insert(2111, flag("append_archive_name"));
        initial.checked.insert(2112, flag("remove_redundant_folders"));
        // File list
        initial.checked.insert(3101, !(*app).details);
        initial.checked.insert(3102, (*app).details);
        initial.checked.insert(3103, flag("grid_lines"));
        initial.checked.insert(3104, flag("full_row_select"));
        initial.checked.insert(3105, flag("list_checkboxes"));
        let single_click = get("single_click") == "1";
        initial.checked.insert(3106, single_click);
        initial.checked.insert(3107, !single_click);
        let underline: usize = get("underline_names").parse().unwrap_or(0);
        initial.checked.insert(3108, underline == 0);
        initial.checked.insert(3109, underline == 1);
        initial.checked.insert(3110, underline == 2);
        initial.checked.insert(3113, flag("archives_first"));
        initial.checked.insert(3114, flag("ntfs_color"));
        initial.checked.insert(3115, flag("merge_volumes"));
        initial.checked.insert(3116, flag("show_seconds"));
        initial.checked.insert(3117, flag("exact_sizes"));
        // Viewer
        let viewer_type = get("viewer_type");
        let viewer_type = if viewer_type.is_empty() {
            if get("internal_viewer") == "0" {
                "external"
            } else {
                "internal"
            }
        } else {
            viewer_type.as_str()
        };
        initial.checked.insert(4101, viewer_type == "internal");
        initial.checked.insert(4102, viewer_type == "external");
        initial.checked.insert(4103, viewer_type == "associated");
        initial.checked.insert(4104, viewer_type == "ask");
        initial.checked.insert(4105, flag("viewer_autodetect_encoding"));
        initial.checked.insert(4106, flag("reuse_viewer"));
        initial.checked.insert(4107, flag("viewer_word_wrap"));
        initial.text.insert(
            4108,
            if get("viewer_tab_size").is_empty() {
                "8".into()
            } else {
                get("viewer_tab_size")
            },
        );
        initial.text.insert(4111, get("unpack_everything_for"));
        initial.text.insert(4112, get("ignore_modifications_for"));
        initial.text.insert(4113, get("viewer_program"));
        // Integration
        for (i, (_, ext)) in ws::ASSOCIATIONS.iter().enumerate() {
            let key = format!("assoc_{ext}");
            initial.checked.insert(
                5000 + ASSOC_POS[i].0,
                extra.get(&key).map(|s| s.as_str()) != Some("0"),
            );
        }
        initial.text.insert(5119, get("user_extensions"));
        initial.checked.insert(5120, flag("desktop_shortcut"));
        initial.checked.insert(5121, flag("start_menu_shortcut"));
        initial.checked.insert(5122, flag("program_group"));
        initial.checked.insert(5123, integrate);
        initial.checked.insert(5124, flag("cascaded_menus"));
        initial.checked.insert(5125, flag("menu_icons"));
        initial.checked.insert(5126, flag("legacy_context_menus"));
        // Interface
        let theme = get("theme");
        initial.checked.insert(6102, theme != "light" && theme != "dark");
        initial.checked.insert(6103, theme == "light");
        initial.checked.insert(6104, theme == "dark");
        initial.checked.insert(6106, flag("keep_history"));
        initial.checked.insert(6107, flag("history_in_dialogs"));
        initial.combo.insert(
            6109,
            get("toolbar_size_set").parse::<usize>().unwrap_or(0).min(5),
        );
        initial.checked.insert(6110, flag("toolbar_labels"));
        initial.checked.insert(6111, flag("lock_toolbars"));
        for (id, key) in [
            (6115, "wizard_on_start"),
            (6116, "enable_sound"),
            (6117, "show_comment"),
            (6118, "comment_word_wrap"),
            (6119, "reuse_window"),
            (6120, "always_on_top"),
            (6121, "full_paths_title"),
            (6122, "windows_progress_bars"),
            (6123, "taskbar_progress_bar"),
        ] {
            // comment_word_wrap has no original default entry; off.
            initial.checked.insert(
                id,
                if key == "comment_word_wrap" {
                    get(key) == "1"
                } else {
                    flag(key)
                },
            );
        }
        // Security
        initial.checked.insert(7102, flag("prohibited_types_enabled"));
        initial.text.insert(7103, get("prohibited_types"));
        initial.combo.insert(
            7105,
            get("motw_mode").parse::<usize>().unwrap_or(1).min(2),
        );
        initial.text.insert(7106, get("motw_types"));
        initial.checked.insert(7107, flag("motw_zone_only"));
        let wipe_mode = get("wipe_mode");
        let wipe_mode = if wipe_mode.is_empty() {
            if get("wipe_temp") == "1" {
                "always"
            } else {
                "never"
            }
        } else {
            wipe_mode.as_str()
        };
        initial.checked.insert(7109, wipe_mode == "never");
        initial.checked.insert(7111, wipe_mode == "always");
        initial.checked.insert(7110, wipe_mode == "encrypted");
        initial.checked.insert(7113, flag("propose_virus_scanner"));
        // System
        initial.checked.insert(
            8102,
            get("priority").parse::<usize>().unwrap_or(1) == 0,
        );
        initial.text.insert(8104, get("threads"));
        initial.checked.insert(8106, flag("large_memory_pages"));
        initial.checked.insert(8108, flag("write_log"));
        initial.checked.insert(8109, flag("limit_log_size"));
        initial.text.insert(
            8110,
            if get("log_limit_kb").is_empty() {
                "100".into()
            } else {
                get("log_limit_kb")
            },
        );
        let app_ptr = app;
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            let owner = ctx.hwnd;
            match id {
                1102 | 1103 => profiles_dialog(app_ptr, owner),
                1105 => define_volume_dialog(owner),
                1106 => define_dictionary_dialog(owner),
                2103 | 2106 | 2108 | 2110 => {
                    if let Some(folder) = browse_folder_dialog(owner, "Select folder") {
                        match folder.to_str() {
                            Some(s) => ctx.set(
                                match id {
                                    2103 => 2101,
                                    2106 => 2104,
                                    2108 => 2107,
                                    _ => 2109,
                                },
                                s,
                            ),
                            None => err_box(
                                owner,
                                "That folder path is not valid UTF-8 and cannot be used.",
                            ),
                        }
                    }
                }
                3112 => columns_dialog(app_ptr, owner),
                3111 => set_list_font_dialog(owner),
                4114 => {
                    if let Some(p) = open_file_dialog(
                        owner,
                        "Select program",
                        &[("Programs", "*.exe"), ("All files", "*.*")],
                        None,
                    ) {
                        match p.to_str() {
                            Some(s) => ctx.set(4113, s),
                            None => err_box(
                                owner,
                                "That program path is not valid UTF-8 and cannot be used.",
                            ),
                        }
                    }
                }
                5127 => {
                    // Toggle all: check every association unless all
                    // are already checked, then uncheck every one.
                    let ids: Vec<i32> = ASSOC_POS.iter().map(|(tid, _, _)| 5000 + tid).collect();
                    let target = !ids.iter().all(|i| ctx.checked(*i));
                    for i in ids {
                        ctx.set_checked(i, target);
                    }
                }
                5123 => {
                    let on = ctx.checked(5123);
                    for i in [5124, 5125, 5126, 5128] {
                        ctx.enable(i, on);
                    }
                }
                5128 => context_items_dialog(owner),
                6112 => themes_dialog(app_ptr),
                6113 => {
                    if let Some((show_text, size_set)) =
                        toolbar_buttons_dialog(owner, ctx.checked(6110), ctx.combo_sel(6109))
                    {
                        ctx.set_checked(6110, show_text);
                        ctx.set_combo(6109, size_set);
                    }
                }
                7113 => {
                    // Propose to select a virus scanner: pick one now
                    // if none is configured (original Security page
                    // has no command edit of its own).
                    if ctx.checked(7113)
                        && crate::load_settings().scan_cmd.trim().is_empty()
                    {
                        if let Some(p) = open_file_dialog(
                            owner,
                            "Select virus scanner",
                            &[("Programs", "*.exe"), ("All files", "*.*")],
                            None,
                        ) {
                            match p.to_str() {
                                Some(s) => {
                                    let mut st = crate::load_settings();
                                    st.scan_cmd = format!("\"{s}\" %f");
                                    if let Err(e) = crate::save_settings(&st) {
                                        err_box(owner, &format!("Cannot save settings: {e}"));
                                    }
                                }
                                None => err_box(
                                    owner,
                                    "That program path is not valid UTF-8 and cannot be used.",
                                ),
                            }
                        }
                    }
                }
                _ => {}
            }
            DlgAction::Stay
        });
        let Some(result) = run_dialog((*app).hwnd, spec, initial, HashMap::new(), Some(callback))
        else {
            return;
        };
        // Persist. crate::Settings profile fields stay untouched.
        let s = crate::load_settings();
        apply_settings_env(&s);
        let f = |id: i32| if result.is_checked(id) { "1" } else { "0" };
        let assoc_checked: [bool; 18] = {
            let mut a = [false; 18];
            for (i, (tid, _, _)) in ASSOC_POS.iter().enumerate() {
                a[i] = result.is_checked(5000 + tid);
            }
            a
        };
        let viewer_type = if result.is_checked(4102) {
            "external"
        } else if result.is_checked(4103) {
            "associated"
        } else if result.is_checked(4104) {
            "ask"
        } else {
            "internal"
        };
        let wipe_mode = if result.is_checked(7111) {
            "always"
        } else if result.is_checked(7110) {
            "encrypted"
        } else {
            "never"
        };
        let theme = if result.is_checked(6104) {
            "dark"
        } else if result.is_checked(6103) {
            "light"
        } else {
            "system"
        };
        let threads = {
            let t = result.get(8104).trim();
            if t == "0" { "" } else { t }
        };
        let mut pairs: Vec<(String, String)> = vec![
            ("settings_tab".into(), result.tab.min(7).to_string()),
            (
                "max_dict_extract_gb".into(),
                result
                    .get(1108)
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(64)
                    .clamp(1, 1024)
                    .to_string(),
            ),
            ("archive_first_types".into(), result.get(1112).trim().into()),
            (
                "default_format".into(),
                crate::ADD_FORMATS[result.combo_sel(1113).min(7)].2.into(),
            ),
            ("temp_folder".into(), result.get(2101).trim().into()),
            ("temp_removable_only".into(), f(2102).into()),
            ("startup_folder".into(), result.get(2104).trim().into()),
            ("restore_last_folder".into(), f(2105).into()),
            ("default_archive_folder".into(), result.get(2107).trim().into()),
            ("default_extract_folder".into(), result.get(2109).trim().into()),
            ("append_archive_name".into(), f(2111).into()),
            ("remove_redundant_folders".into(), f(2112).into()),
            ("details_view".into(), f(3102).into()),
            ("grid_lines".into(), f(3103).into()),
            ("full_row_select".into(), f(3104).into()),
            ("list_checkboxes".into(), f(3105).into()),
            ("single_click".into(), f(3106).into()),
            (
                "underline_names".into(),
                if result.is_checked(3110) {
                    "2"
                } else if result.is_checked(3109) {
                    "1"
                } else {
                    "0"
                }
                .into(),
            ),
            // 3113 is "Show archives first" only; folders_first
            // has no Settings control and keeps its stored value.
            ("archives_first".into(), f(3113).into()),
            ("ntfs_color".into(), f(3114).into()),
            ("merge_volumes".into(), f(3115).into()),
            ("show_seconds".into(), f(3116).into()),
            ("exact_sizes".into(), f(3117).into()),
            ("viewer_type".into(), viewer_type.into()),
            (
                "internal_viewer".into(),
                if viewer_type == "internal" { "1" } else { "0" }.into(),
            ),
            ("viewer_autodetect_encoding".into(), f(4105).into()),
            ("reuse_viewer".into(), f(4106).into()),
            ("viewer_word_wrap".into(), f(4107).into()),
            (
                "viewer_tab_size".into(),
                result
                    .get(4108)
                    .trim()
                    .parse::<i32>()
                    .unwrap_or(8)
                    .clamp(1, 32)
                    .to_string(),
            ),
            ("unpack_everything_for".into(), result.get(4111).trim().into()),
            (
                "ignore_modifications_for".into(),
                result.get(4112).trim().into(),
            ),
            ("viewer_program".into(), result.get(4113).trim().into()),
            ("user_extensions".into(), result.get(5119).trim().into()),
            ("desktop_shortcut".into(), f(5120).into()),
            ("start_menu_shortcut".into(), f(5121).into()),
            ("program_group".into(), f(5122).into()),
            ("shell_integration".into(), f(5123).into()),
            ("cascaded_menus".into(), f(5124).into()),
            ("menu_icons".into(), f(5125).into()),
            ("legacy_context_menus".into(), f(5126).into()),
            ("theme".into(), theme.into()),
            ("keep_history".into(), f(6106).into()),
            ("history_in_dialogs".into(), f(6107).into()),
            (
                "toolbar_size_set".into(),
                result.combo_sel(6109).min(5).to_string(),
            ),
            ("toolbar_labels".into(), f(6110).into()),
            ("lock_toolbars".into(), f(6111).into()),
            ("wizard_on_start".into(), f(6115).into()),
            ("enable_sound".into(), f(6116).into()),
            ("show_comment".into(), f(6117).into()),
            ("comment_word_wrap".into(), f(6118).into()),
            ("reuse_window".into(), f(6119).into()),
            ("always_on_top".into(), f(6120).into()),
            ("full_paths_title".into(), f(6121).into()),
            ("windows_progress_bars".into(), f(6122).into()),
            ("taskbar_progress_bar".into(), f(6123).into()),
            ("prohibited_types_enabled".into(), f(7102).into()),
            ("prohibited_types".into(), result.get(7103).trim().into()),
            (
                "motw_mode".into(),
                result.combo_sel(7105).min(2).to_string(),
            ),
            ("motw_types".into(), result.get(7106).trim().into()),
            ("motw_zone_only".into(), f(7107).into()),
            ("wipe_mode".into(), wipe_mode.into()),
            (
                "wipe_temp".into(),
                if wipe_mode == "always" { "1" } else { "0" }.into(),
            ),
            ("propose_virus_scanner".into(), f(7113).into()),
            (
                "priority".into(),
                if result.is_checked(8102) { "0" } else { "1" }.into(),
            ),
            ("threads".into(), threads.into()),
            ("large_memory_pages".into(), f(8106).into()),
            ("write_log".into(), f(8108).into()),
            ("limit_log_size".into(), f(8109).into()),
            (
                "log_limit_kb".into(),
                result
                    .get(8110)
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(100)
                    .clamp(1, 100_000)
                    .to_string(),
            ),
        ];
        for (i, (_, ext)) in ws::ASSOCIATIONS.iter().enumerate() {
            pairs.push((
                format!("assoc_{ext}"),
                if assoc_checked[i] { "1" } else { "0" }.into(),
            ));
        }
        let refs: Vec<(&str, &str)> =
            pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        if let Err(e) = extra_set_result(&refs) {
            msg_box(
                (*app).hwnd,
                &format!("Settings not saved: {e}"),
                "RustRAR",
                MB_OK | MB_ICONERROR,
            );
        }
        if let Err(e) = write_shell_registry_values() {
            err_box((*app).hwnd, &e);
        }
        if let Err(e) = apply_priority() {
            err_box((*app).hwnd, &e);
        }
        apply_settings_env(&s);
        // Apply view settings immediately. Flat view and sort
        // column have no wizard-settings controls; keep the
        // persisted values instead of resetting them.
        set_details_view(app, result.is_checked(3102));
        (*app).update_sort_arrow();
        apply_list_style((*app).list);
        apply_always_on_top(app);
        apply_shortcut_settings();
        if let Some(font_name) = extra_get("list_font").filter(|n| !n.trim().is_empty()) {
            let size_pt: i32 = extra_get("list_font_size")
                .and_then(|v| v.parse().ok())
                .unwrap_or(9)
                .clamp(6, 32);
            let height = -(((size_pt * (*app).dpi as i32) + 36) / 72).max(1);
            let face = wide(font_name.trim());
            let font = CreateFontW(height, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, pcw(&face));
            if !font.is_invalid() {
                set_font((*app).list, font);
            }
        }
        (*app).build_toolbar();
        (*app).layout();
        (*app).refresh_rows();
        (*app).apply_theme_colors();
        (*app).update_enablement();
        // Associations (HKCU, per-user). Always run: unchecking an
        // association must unregister it, not just skip.
        integrate_shell(app, &assoc_checked, result.get(5119));
        log_line("Settings saved");
    }
}

fn integrate_shell(app: *mut App, assoc_checked: &[bool; 18], user_extensions: &str) {
    unsafe {
        use crate::wizard_settings as ws;
        let exe = match std::env::current_exe() {
            Ok(e) => e.to_string_lossy().into_owned(),
            Err(e) => {
                err_box((*app).hwnd, &format!("Shell integration failed: {e}"));
                return;
            }
        };
        // 18 template associations + TGZ following TAR = 19.
        let registered: Vec<&str> = ws::registered_extensions(assoc_checked);
        let mut exts: Vec<(String, bool)> = ws::ASSOCIATIONS
            .iter()
            .map(|(_, ext)| (ext.to_string(), registered.contains(ext)))
            .collect();
        exts.push(("tgz".into(), registered.contains(&"tgz")));
        // User-defined archive extensions associate like the rest.
        for ext in user_extensions
            .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '*'))
            .map(|e| e.trim().trim_start_matches('.').to_lowercase())
            .filter(|e| !e.is_empty() && e.chars().all(|c| c.is_ascii_alphanumeric()))
        {
            if !exts.iter().any(|(e, _)| *e == ext) {
                exts.push((ext, true));
            }
        }
        let owner = (*app).hwnd;
        let outcome = run_worker(owner, "Updating shell integration", move |cancel| {
            // Serialize with archive operations; reg.exe children
            // must not inherit a running operation's env either.
            let _guard = EnvGuard::new();
            let mut failures: Vec<String> = Vec::new();
            for (ext, enabled) in exts {
                if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err("Cancelled.".to_string());
                }
                // Original ProgId shape: one main ProgId, a ZIP
                // ProgId, a recovery-volume ProgId.
                let prog = match ext.as_str() {
                    "zip" | "jar" | "zipx" => "RustRAR.ZIP".to_string(),
                    "rev" => "RustRAR.REV".to_string(),
                    _ => "RustRAR".to_string(),
                };
                if !enabled {
                    // Unregister: drop our ProgId; clear .ext default
                    // only if it still points at us.
                    let q = reg_command()
                        .args(["query", &format!(r"HKCU\Software\Classes\.{ext}"), "/ve"])
                        .output();
                    let ours = q
                        .map(|o| {
                            let out = String::from_utf8_lossy(&o.stdout);
                            out.contains(&prog) || out.contains(&format!("RustRAR.{ext}"))
                        })
                        .unwrap_or(false);
                    // ProgIds are shared across extensions: only
                    // the old per-extension ProgId is deleted.
                    let mut cmds: Vec<Vec<String>> = vec![vec![
                        "delete".into(),
                        format!(r"HKCU\Software\Classes\RustRAR.{ext}"),
                        "/f".into(),
                    ]];
                    if ours {
                        cmds.push(vec![
                            "delete".into(),
                            format!(r"HKCU\Software\Classes\.{ext}"),
                            "/ve".into(),
                            "/f".into(),
                        ]);
                    }
                    for args in cmds {
                        let _ = reg_command().args(&args).output();
                    }
                    continue;
                }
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
                    vec![
                        "add".into(),
                        format!(r"HKCU\Software\Classes\{prog}\DefaultIcon"),
                        "/ve".into(),
                        "/d".into(),
                        format!("{exe},0"),
                        "/f".into(),
                    ],
                ];
                for args in commands {
                    match reg_command().args(&args).output() {
                        Ok(out) if out.status.success() => {}
                        Ok(out) => failures.push(format!(
                            ".{ext}: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        )),
                        Err(e) => failures.push(format!(".{ext}: {e}")),
                    }
                }
            }
            if let Err(e) = write_shell_registry_values() {
                failures.push(e);
            }
            if failures.is_empty() {
                Ok("Shell integration updated.".to_string())
            } else {
                Err(format!("Shell integration failed:\n{}", failures.join("\n")))
            }
        });
        match outcome {
            Some(Ok(message)) => info_box((*app).hwnd, &message),
            Some(Err(e)) => err_box((*app).hwnd, &e),
            None => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Wizard: the original 4 branching pages WIZARDCMD / WIZARDARC /
// WIZARDEXTR / WIZARDADDOPT (276x140, ADDOPT 276x147), bitmap 43x40
// top-left, instruction text 54,5,216x38, controls from x=54,
// per-page captions, Back/Next/Finish/Cancel grouped right.
// Unpack: CMD -> ARC -> EXTR -> Finish (extract).
// Create/Add: CMD -> ARC -> ADDOPT -> Finish (archive selected
// disk files, prompting for files when nothing is selected).
// ---------------------------------------------------------------------------
fn wizard_dialog(app: *mut App) {
    unsafe {
        use crate::wizard_settings as ws;
        let settings = crate::load_settings();
        let logo = png_to_hbitmap(LOGO_PNG);
        let bmp = logo.map(|(b, _, _)| b).unwrap_or_default();
        let page_chrome = |page: usize, instruction_id: i32, text: &str| {
            vec![
                ctl(0, page, CtlKind::Bitmap(bmp), 1, 2, 43, 40, ""),
                ctl(instruction_id, page, CtlKind::Label, 54, 5, 216, 38, text),
            ]
        };
        let mut spec = DlgSpec::new(ws::wizard_caption(ws::WIZARD_CMD), 276, 173);
        spec.tabs = vec!["Operation", "Archive", "Folder", "Options"];
        spec.show_tabs = false;
        spec.disabled_ids = vec![901, IDOK];
        spec.ok_text = "&Finish";
        let split_items: Vec<String> = std::iter::once(String::new())
            .chain(
                extra_get("volume_sizes")
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "10 MB, 100 MB, 700 MB, 1 GB, 4 GB".into())
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            )
            .collect();
        let mut controls: Vec<Ctl> = Vec::new();
        // WIZARDCMD
        controls.extend(page_chrome(
            ws::WIZARD_CMD,
            90,
            ws::wizard_instruction(ws::WizardOp::Unpack, ws::WIZARD_CMD),
        ));
        controls.extend([
            radio(101, ws::WIZARD_CMD, 54, 62, 215, "&Unpack an archive", true),
            radio(102, ws::WIZARD_CMD, 54, 77, 215, "&Create a new archive", false),
            radio(103, ws::WIZARD_CMD, 54, 92, 215, "&Add files to already existing archive", false),
        ]);
        // WIZARDARC (instruction filled per operation at runtime)
        controls.extend(page_chrome(
            ws::WIZARD_ARC,
            190,
            ws::wizard_instruction(ws::WizardOp::Unpack, ws::WIZARD_ARC),
        ));
        controls.extend([
            label(ws::WIZARD_ARC, 54, 69, 162, "&Archive name"),
            edit_combo_h(
                201,
                ws::WIZARD_ARC,
                54,
                80,
                216,
                166,
                (*app)
                    .history
                    .iter()
                    .map(|h| path_from_storage(h).display().to_string())
                    .collect(),
                false,
            ),
            button(202, ws::WIZARD_ARC, 220, 64, 50, "&Browse..."),
        ]);
        // WIZARDEXTR
        controls.extend(page_chrome(
            ws::WIZARD_EXTR,
            290,
            ws::wizard_instruction(ws::WizardOp::Unpack, ws::WIZARD_EXTR),
        ));
        controls.extend([
            label(ws::WIZARD_EXTR, 54, 69, 162, "&Destination folder for unpacked files"),
            edit_combo_h(301, ws::WIZARD_EXTR, 54, 80, 216, 166, Vec::new(), false),
            button(302, ws::WIZARD_EXTR, 220, 64, 50, "&Browse..."),
        ]);
        // WIZARDADDOPT
        controls.extend(page_chrome(
            ws::WIZARD_ADDOPT,
            390,
            ws::wizard_instruction(ws::WizardOp::Create, ws::WIZARD_ADDOPT),
        ));
        controls.extend([
            check(401, ws::WIZARD_ADDOPT, 54, 46, 216, "&Faster, but less tight compression"),
            check(402, ws::WIZARD_ADDOPT, 54, 58, 216, "&Delete files after archiving"),
            check(403, ws::WIZARD_ADDOPT, 54, 70, 216, "&Create self-extracting (.exe) archive"),
            button(404, ws::WIZARD_ADDOPT, 54, 86, 100, "Set &password..."),
            ctl(
                0,
                ws::WIZARD_ADDOPT,
                CtlKind::Label,
                54,
                107,
                210,
                24,
                "If you wish to &split the archive to several parts, enter the size of a single part in the field below:",
            ),
            edit_combo_h(405, ws::WIZARD_ADDOPT, 54, 133, 70, 166, split_items, false),
            combo_h(406, ws::WIZARD_ADDOPT, 126, 133, 30, 166, &ws::SPLIT_UNITS),
            // Navigation row grouped right with Finish/Cancel
            // (auto row at x=164/216, 50 DU each, y=153).
            button(901, ALWAYS, 60, 153, 50, "< &Back"),
            button(902, ALWAYS, 112, 153, 50, "&Next >"),
        ]);
        spec.controls = controls;
        // Inputs: selected disk files in the main window, if any.
        let selected_inputs: Vec<PathBuf> = if (*app).has_archive() {
            Vec::new()
        } else {
            (*app)
                .selected_rows()
                .iter()
                .map(|r| r.disk_path())
                .filter(|p| p.exists())
                .collect()
        };
        let mut initial = DlgResult::default();
        initial.checked.insert(101, true);
        initial.combo.insert(406, ws::SPLIT_UNIT_DEFAULT);
        if let Some(archive) = &(*app).archive {
            initial
                .text
                .insert(201, archive.to_string_lossy().into_owned());
        }
        let inputs_rc = std::rc::Rc::new(std::cell::RefCell::new(selected_inputs));
        let page_rc = std::rc::Rc::new(std::cell::Cell::new(ws::WIZARD_CMD));
        let last_op_rc = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let password_rc = std::rc::Rc::new(std::cell::RefCell::new(None::<String>));
        let inputs_cb = inputs_rc.clone();
        let page_cb = page_rc.clone();
        let last_op_cb = last_op_rc.clone();
        let password_cb = password_rc.clone();
        let page_validate = page_rc.clone();
        let last_dir = (*app).last_dir.clone();
        let default_ext = crate::ADD_FORMATS
            [crate::add_format_index(extra_get("default_format").as_deref().unwrap_or(""))]
            .1
            .to_string();
        spec.validate = Some(Box::new(move |ctx: &DlgCtx| {
            let op = if ctx.checked(102) {
                ws::WizardOp::Create
            } else if ctx.checked(103) {
                ws::WizardOp::AddToExisting
            } else {
                ws::WizardOp::Unpack
            };
            if ws::wizard_next(op, page_validate.get()).is_some() {
                err_box(ctx.hwnd, "Use Next to continue the wizard first.");
                return false;
            }
            if ctx.get(201).trim().is_empty() {
                err_box(ctx.hwnd, "Please enter an archive name, it is the required field.");
                return false;
            }
            if op == ws::WizardOp::Unpack && ctx.get(301).trim().is_empty() {
                err_box(ctx.hwnd, "Enter a destination folder for unpacked files.");
                return false;
            }
            if op != ws::WizardOp::Unpack {
                if let Err(e) = ws::parse_split_size(&ctx.get(405), ctx.combo_sel(406)) {
                    err_box(ctx.hwnd, &e);
                    return false;
                }
            }
            true
        }));
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            let owner = ctx.hwnd;
            let op = if ctx.checked(102) {
                ws::WizardOp::Create
            } else if ctx.checked(103) {
                ws::WizardOp::AddToExisting
            } else {
                ws::WizardOp::Unpack
            };
            let goto = |ctx: &DlgCtx, page: usize| {
                page_cb.set(page);
                set_text(ctx.hwnd, ws::wizard_caption(page));
                if page == ws::WIZARD_ARC {
                    ctx.set(190, ws::wizard_instruction(op, ws::WIZARD_ARC));
                }
                ctx.enable(901, ws::wizard_back(page).is_some());
                ctx.enable(902, ws::wizard_next(op, page).is_some());
                ctx.enable(IDOK, ws::wizard_next(op, page).is_none());
                DlgAction::GotoTab(page)
            };
            match id {
                901 => match ws::wizard_back(page_cb.get()) {
                    Some(page) => goto(ctx, page),
                    None => DlgAction::Stay,
                },
                902 => {
                    let page = page_cb.get();
                    let Some(next) = ws::wizard_next(op, page) else {
                        return DlgAction::Stay;
                    };
                    if page == ws::WIZARD_CMD {
                        if op != ws::WizardOp::Unpack && inputs_cb.borrow().is_empty() {
                            let picked = open_files_dialog(
                                owner,
                                "Select files to add",
                                &[("All files", "*.*")],
                                true,
                                Some(&last_dir),
                            );
                            if picked.is_empty() {
                                return DlgAction::Stay;
                            }
                            *inputs_cb.borrow_mut() = picked;
                        }
                        // Prefill the archive name when the operation
                        // changed or the field is still empty.
                        let op_index = match op {
                            ws::WizardOp::Unpack => 0,
                            ws::WizardOp::Create => 1,
                            ws::WizardOp::AddToExisting => 2,
                        };
                        if ctx.get(201).trim().is_empty() || last_op_cb.get() != op_index {
                            let name = match op {
                                ws::WizardOp::Create => {
                                    let stem = inputs_cb
                                        .borrow()
                                        .first()
                                        .and_then(|f| {
                                            f.file_stem()
                                                .map(|s| s.to_string_lossy().into_owned())
                                        })
                                        .unwrap_or_else(|| "archive".into());
                                    let parent = inputs_cb
                                        .borrow()
                                        .first()
                                        .and_then(|f| f.parent().map(|p| p.to_path_buf()))
                                        .unwrap_or_else(|| last_dir.clone());
                                    parent
                                        .join(format!("{stem}.{default_ext}"))
                                        .to_string_lossy()
                                        .into_owned()
                                }
                                _ => ctx.get(201),
                            };
                            ctx.set(201, &name);
                        }
                        last_op_cb.set(op_index);
                    }
                    if page == ws::WIZARD_ARC {
                        if ctx.get(201).trim().is_empty() {
                            err_box(
                                owner,
                                "Please enter an archive name, it is the required field.",
                            );
                            return DlgAction::Stay;
                        }
                        if next == ws::WIZARD_EXTR && ctx.get(301).trim().is_empty() {
                            // Proposed folder: default extract folder,
                            // else archive folder + archive stem.
                            let archive = PathBuf::from(ctx.get(201).trim().trim_matches('"'));
                            let proposed = match extra_get("default_extract_folder")
                                .filter(|d| !d.trim().is_empty())
                            {
                                Some(d) => d,
                                None => {
                                    let parent = archive
                                        .parent()
                                        .map(|p| p.to_path_buf())
                                        .unwrap_or_default();
                                    if extra_get("append_archive_name").as_deref()
                                        == Some("0")
                                    {
                                        parent.to_string_lossy().into_owned()
                                    } else {
                                        let stem = archive
                                            .file_stem()
                                            .unwrap_or_default()
                                            .to_string_lossy();
                                        parent.join(stem.as_ref()).to_string_lossy().into_owned()
                                    }
                                }
                            };
                            ctx.set(301, &proposed);
                        }
                    }
                    goto(ctx, next)
                }
                202 => {
                    // Browse on the archive page: open for Unpack/Add,
                    // save-name for Create (string 1080).
                    let picked = if op == ws::WizardOp::Create {
                        let current = ctx.get(201);
                        let name = Path::new(current.trim())
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned();
                        let name = if name.is_empty() {
                            format!("archive.{default_ext}")
                        } else {
                            name
                        };
                        save_file_dialog(
                            owner,
                            "Choose a destination folder and name for new archive",
                            SAVE_ARCHIVE_FILTER,
                            &name,
                            &default_ext,
                        )
                    } else {
                        open_file_dialog(owner, "Choose the archive", ARCHIVE_FILTER, None)
                    };
                    if let Some(p) = picked {
                        match p.to_str() {
                            Some(s) => ctx.set(201, s),
                            None => err_box(
                                owner,
                                "That archive path is not valid UTF-8 and cannot be used.",
                            ),
                        }
                    }
                    DlgAction::Stay
                }
                302 => {
                    if let Some(folder) =
                        browse_folder_dialog(owner, "Choose a destination folder for unpacked files")
                    {
                        match folder.to_str() {
                            Some(s) => ctx.set(301, s),
                            None => err_box(
                                owner,
                                "That folder path is not valid UTF-8 and cannot be used.",
                            ),
                        }
                    }
                    DlgAction::Stay
                }
                404 => {
                    if let Some(pw) = password_prompt(owner, "Enter password", true) {
                        *password_cb.borrow_mut() =
                            if pw.is_empty() { None } else { Some(pw) };
                    }
                    DlgAction::Stay
                }
                405 => {
                    // Predefined split sizes carry their unit
                    // ("10 MB"); sync the unit combo.
                    let text = ctx.get(405);
                    let text = text.trim().to_uppercase();
                    for (i, unit) in ws::SPLIT_UNITS.iter().enumerate() {
                        if text.ends_with(unit) {
                            ctx.set_combo(406, i);
                            ctx.set(405, text.trim_end_matches(unit).trim());
                            break;
                        }
                    }
                    DlgAction::Stay
                }
                _ => DlgAction::Stay,
            }
        });
        let result = run_dialog((*app).hwnd, spec, initial, HashMap::new(), Some(callback));
        if let Some((bmp, _, _)) = logo {
            let _ = DeleteObject(bmp);
        }
        let Some(result) = result else { return };
        let op = if result.is_checked(102) {
            ws::WizardOp::Create
        } else if result.is_checked(103) {
            ws::WizardOp::AddToExisting
        } else {
            ws::WizardOp::Unpack
        };
        let archive_name = result.get(201).trim().trim_matches('"').to_string();
        if archive_name.is_empty() {
            err_box((*app).hwnd, "Please enter an archive name, it is the required field.");
            return;
        }
        if op == ws::WizardOp::Unpack {
            open_archive(app, PathBuf::from(&archive_name));
            if (*app).has_archive() {
                let dest = result.get(301).trim().trim_matches('"').to_string();
                if dest.is_empty() {
                    err_box((*app).hwnd, "Enter a destination folder for unpacked files.");
                    return;
                }
                do_extract(
                    app,
                    ExtractOpts {
                        dest: PathBuf::from(dest),
                        update_mode: 0,
                        overwrite: if settings.overwrite_mode.is_empty() {
                            "ask".into()
                        } else {
                            settings.overwrite_mode.clone()
                        },
                        keep_paths: true,
                        absolute_paths: false,
                        keep_broken: false,
                        display_explorer: false,
                        selected_only: false,
                        selected_indices: None,
                        password: None,
                        ts: "1,0,0".into(),
                    },
                );
            }
            return;
        }
        let inputs = inputs_rc.borrow().clone();
        if inputs.is_empty() {
            err_box((*app).hwnd, "Select files to add first.");
            return;
        }
        let split = match ws::parse_split_size(result.get(405), result.combo_sel(406)) {
            Ok(v) => v,
            Err(e) => {
                err_box((*app).hwnd, &e);
                return;
            }
        };
        // Reuse the Add pipeline with wizard choices mapped onto its ids.
        let mut add_result = DlgResult::default();
        add_result.text.insert(101, archive_name.clone());
        let wizard_format = crate::add_format_index_for_name(&archive_name)
            .unwrap_or_else(|| crate::add_format_index(extra_get("default_format").as_deref().unwrap_or("")));
        add_result.checked.insert(104, wizard_format == 0);
        add_result.checked.insert(105, wizard_format == 1);
        add_result.checked.insert(123, wizard_format == 2);
        add_result.checked.insert(124, wizard_format >= 3);
        add_result
            .combo
            .insert(125, wizard_format.saturating_sub(3).min(4));
        add_result
            .combo
            .insert(106, ws::wizard_level_index(result.is_checked(401)));
        add_result.combo.insert(107, dictionary_index());
        add_result.combo.insert(108, 0);
        add_result.combo.insert(
            109,
            if op == ws::WizardOp::AddToExisting { 1 } else { 0 },
        );
        add_result.checked.insert(110, result.is_checked(402));
        add_result.checked.insert(111, result.is_checked(403));
        add_result.checked.insert(112, settings.solid);
        add_result.combo.insert(121, 1);
        add_result.combo.insert(122, 0);
        add_result.combo.insert(201, method_index(&settings.method));
        add_result
            .text
            .insert(204, split.map(|v| v.to_string()).unwrap_or_default());
        add_result.text.insert(203, "5".into());
        add_result.checked.insert(205, true);
        create_from_add(
            app,
            &add_result,
            inputs,
            password_rc.borrow().clone(),
            crate::SfxOptions::default(),
        );
    }
}

// ---------------------------------------------------------------------------
// About / Help / Profiles
// ---------------------------------------------------------------------------
fn about_dialog(app: *mut App) {
    unsafe {
        let banner = png_to_hbitmap(BANNER_PNG);
        let logo = png_to_hbitmap(LOGO_PNG);
        let mut spec = DlgSpec::new("About RustRAR", 310, 210);
        spec.controls = vec![
            // Banner is 256x64 px = ~146x32 dialog units.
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
            label(ALWAYS, 64, 52, 230, "RustRAR"),
            label(
                ALWAYS,
                64,
                66,
                230,
                &format!("RustRAR {} - archive manager", crate::VERSION),
            ),
            label(ALWAYS, 64, 80, 230, "Copyright \u{00a9} 2026 RustRAR contributors"),
            label(ALWAYS, 64, 94, 230, "Free and open source (MIT)"),
            label(
                ALWAYS,
                16,
                116,
                278,
                "Built in Rust.",
            ),
            button(103, ALWAYS, 16, 140, 70, "License"),
            button(104, ALWAYS, 90, 140, 100, "Acknowledgments"),
            button(105, ALWAYS, 194, 140, 80, "Home page"),
        ];
        spec.ok_text = "OK";
        spec.cancel_text = None;
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            match id {
                103 => info_box(
                    ctx.hwnd,
                    "RustRAR is free and open source under the MIT license. The full license text ships with this copy; no warranty is provided.",
                ),
                104 => info_box(
                    ctx.hwnd,
                    "RustRAR is built with the zip, sevenz-rust, tar, flate2, bzip2, xz2 and zstd crates, and the windows crate for this native interface.",
                ),
                105 => {
                    let _ = shell_open_url(ctx.hwnd, "https://github.com/IntellsGamer/RustRAR");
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
    // Search box + topic list + text pane (own wording). F1/Help
    // buttons open here; the topic table and its search index
    // live in crate::HELP_TOPICS / crate::help_search.
    let mut spec = DlgSpec::new("Help topics", 460, 300);
    spec.controls = vec![
        label(ALWAYS, 8, 10, 36, "&Search:"),
        edit(104, ALWAYS, 46, 8, 406),
        ctl(103, ALWAYS, CtlKind::ListBox { multi: false }, 8, 26, 150, 222, ""),
        ctl(
            101,
            ALWAYS,
            CtlKind::Edit {
                password: false,
                multiline: true,
                readonly: true,
            },
            166,
            26,
            286,
            222,
            "",
        ),
        button(102, ALWAYS, 8, 256, 90, "Home page"),
    ];
    spec.ok_text = "Close";
    spec.cancel_text = None;
    let mut initial = DlgResult::default();
    initial.text.insert(101, crate::HELP_TOPICS[0].2.into());
    let mut lists: HashMap<i32, Vec<String>> = HashMap::new();
    lists.insert(
        103,
        crate::HELP_TOPICS
            .iter()
            .map(|(name, _, _)| name.to_string())
            .collect(),
    );
    // Topic indices currently shown in the list, after filtering.
    let shown = std::rc::Rc::new(std::cell::RefCell::new(
        (0..crate::HELP_TOPICS.len()).collect::<Vec<usize>>(),
    ));
    let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
        if id == 102 {
            let _ = shell_open_url(ctx.hwnd, "https://github.com/IntellsGamer/RustRAR/issues");
        } else if id == 104 {
            // Live search: filter the list through the index and
            // show the first match (or say plainly there is none).
            let hits = crate::help_search(&ctx.get(104));
            let names: Vec<String> = hits
                .iter()
                .map(|&i| crate::HELP_TOPICS[i].0.to_string())
                .collect();
            ctx.list_items(103, &names);
            if let Some(h) = ctx.controls.get(&103) {
                if !hits.is_empty() {
                    send(*h, LB_SETCURSEL, 0, 0);
                }
            }
            match hits.first() {
                Some(&i) => ctx.set(101, crate::HELP_TOPICS[i].2),
                None => ctx.set(101, "No help topics match that search."),
            }
            *shown.borrow_mut() = hits;
        } else if id == 103 {
            if let Some(h) = ctx.controls.get(&103) {
                let sel = send(*h, 0x0188, 0, 0); // LB_GETCURSEL
                if sel >= 0 {
                    if let Some(&topic) = shown.borrow().get(sel as usize) {
                        ctx.set(101, crate::HELP_TOPICS[topic].2);
                    }
                }
            }
        }
        DlgAction::Stay
    });
    let _ = run_dialog(owner, spec, initial, lists, Some(callback));
}
/// profile_use sets process env itself; snapshot/restore around it,
/// then apply the profile settings deliberately via apply_settings_env.
fn profile_use_guarded(name: &str) -> io::Result<crate::Settings> {
    // profile_use sets process env itself; never under a running
    // operation. The caller applies the returned settings via
    // apply_settings_env, which defers the same way.
    let Some(_lock) = crate::env_try_lock() else {
        return Err(io::Error::other(
            "an operation is running; wait for it to finish before using a profile",
        ));
    };
    let keys = [
        "RUSTAR_LEVEL",
        "RUSTAR_METHOD",
        "RUSTAR_SOLID",
        "RUSTAR_OVERWRITE",
    ];
    let saved: Vec<(&str, Option<std::ffi::OsString>)> =
        keys.iter().map(|k| (*k, std::env::var_os(k))).collect();
    let result = crate::profile_use(name);
    for (k, v) in saved {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    result
}
fn profiles_dialog(_app: *mut App, owner: HWND) {
    unsafe {
        // ORGPROFILES 247x147 + button row (NEWPROFILE 194x198
        // is the separate new-profile page in the resource set).
        let mut spec = DlgSpec::new("Profiles", 247, 195);
        spec.controls = vec![
            label(ALWAYS, 8, 8, 231, "Profiles:"),
            ctl(101, ALWAYS, CtlKind::ListBox { multi: false }, 8, 20, 231, 64, ""),
            label(ALWAYS, 8, 90, 231, "Profile name:"),
            edit(102, ALWAYS, 8, 100, 231),
            button(103, ALWAYS, 8, 120, 70, "Save"),
            button(104, ALWAYS, 82, 120, 70, "Use"),
            button(105, ALWAYS, 156, 120, 70, "Delete"),
            button(106, ALWAYS, 8, 142, 70, "Rename"),
            button(107, ALWAYS, 82, 142, 70, "Set default"),
            button(108, ALWAYS, 156, 142, 34, "Up"),
            button(109, ALWAYS, 192, 142, 34, "Down"),
        ];
        spec.ok_text = "Close";
        spec.cancel_text = None;
        // The list shown is the list acted on: selection
        // indexes the captured names, never a reread that
        // could name a different profile at that index.
        let names = std::rc::Rc::new(std::cell::RefCell::new(crate::list_profiles()));
        let mut lists = HashMap::new();
        lists.insert(101, names.borrow().clone());
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(move |ctx, id| {
            let owner = ctx.hwnd;
            let selected_name = ctx
                .list_sel(101)
                .first()
                .and_then(|&i| names.borrow().get(i).cloned());
            let refresh = |ctx: &DlgCtx| {
                *names.borrow_mut() = crate::list_profiles();
                ctx.list_items(101, &names.borrow());
            };
            match id {
                101 => {
                    // Double-click a profile to use it.
                    if let Some(name) = selected_name {
                        match profile_use_guarded(&name) {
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
                                refresh(ctx);
                                info_box(owner, &format!("Profile \"{name}\" saved."));
                            }
                            Err(e) => err_box(owner, &format!("Profile failed: {e}")),
                        }
                    }
                }
                104 => match selected_name {
                    Some(name) => match profile_use_guarded(&name) {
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
                                Ok(()) => refresh(ctx),
                                Err(e) => err_box(owner, &format!("Profile failed: {e}")),
                            }
                        }
                    }
                    None => err_box(owner, "Select a profile first."),
                },
                106 => match selected_name {
                    Some(name) => {
                        let new_name = ctx.get(102).trim().to_string();
                        if new_name.is_empty() {
                            err_box(owner, "Enter the new profile name first.");
                        } else {
                            match crate::profile_rename(&name, &new_name) {
                                Ok(()) => refresh(ctx),
                                Err(e) => err_box(owner, &format!("Profile failed: {e}")),
                            }
                        }
                    }
                    None => err_box(owner, "Select a profile first."),
                },
                107 => match selected_name {
                    Some(name) => match crate::profile_set_default(&name) {
                        Ok(()) => info_box(owner, &format!("\"{name}\" is the default profile.")),
                        Err(e) => err_box(owner, &format!("Profile failed: {e}")),
                    },
                    None => err_box(owner, "Select a profile first."),
                },
                108 | 109 => match selected_name {
                    Some(name) => {
                        let delta = if id == 108 { -1 } else { 1 };
                        match crate::profile_move(&name, delta) {
                            Ok(()) => refresh(ctx),
                            Err(e) => err_box(owner, &format!("Profile failed: {e}")),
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

/// SFX options dialog (Advanced tab / Convert to SFX): every
/// script command the stub honors, validated before it closes.
/// Returns None on cancel, leaving the previous options intact.
fn sfx_options_dialog(
    owner: HWND,
    initial_opts: &crate::SfxOptions,
) -> Option<crate::SfxOptions> {
    unsafe {
        let mut spec = DlgSpec::new("SFX options", 340, 368);
        let multiline = |id: i32, y: i32, h: i32| {
            ctl(
                id,
                ALWAYS,
                CtlKind::Edit { password: false, multiline: true, readonly: false },
                8,
                y,
                324,
                h,
                "",
            )
        };
        spec.controls = vec![
            label(ALWAYS, 8, 8, 324, "&Title"),
            edit(101, ALWAYS, 8, 18, 324),
            label(ALWAYS, 8, 34, 324, "Te&xt"),
            multiline(102, 44, 24),
            label(ALWAYS, 8, 72, 324, "&License title"),
            edit(103, ALWAYS, 8, 82, 324),
            label(ALWAYS, 8, 98, 324, "Lic&ense text"),
            multiline(104, 108, 34),
            label(ALWAYS, 8, 146, 324, "Default extraction &path"),
            edit(105, ALWAYS, 8, 156, 324),
            label(ALWAYS, 8, 172, 324, "Run after extraction (Set&up)"),
            edit(106, ALWAYS, 8, 182, 324),
            check(107, ALWAYS, 8, 200, 150, "&Silent mode"),
            check(108, ALWAYS, 168, 200, 164, "&TempMode"),
            label(ALWAYS, 8, 216, 150, "&Overwrite mode"),
            combo(109, ALWAYS, 8, 226, 150, &["Ask", "Overwrite", "Skip"]),
            label(ALWAYS, 168, 216, 164, "TempMode &question"),
            edit(110, ALWAYS, 168, 226, 164),
            label(ALWAYS, 168, 242, 164, "TempMode title"),
            edit(111, ALWAYS, 168, 252, 164),
            label(
                ALWAYS,
                8,
                242,
                150,
                "Shortcuts, one per line:",
            ),
            label(ALWAYS, 8, 252, 150, "D|P|T|S,src[,folder,"),
            label(ALWAYS, 8, 262, 150, "description,name,icon]"),
            ctl(
                112,
                ALWAYS,
                CtlKind::Edit { password: false, multiline: true, readonly: false },
                8,
                274,
                324,
                28,
                "",
            ),
            label(ALWAYS, 8, 306, 324, "&Icon file (.ico)"),
            edit(113, ALWAYS, 8, 316, 268),
            button(114, ALWAYS, 282, 315, 50, "&Browse..."),
            label(
                ALWAYS,
                8,
                334,
                324,
                "Payload format follows Archive format (RAR/ZIP).",
            ),
        ];
        spec.validate = Some(Box::new(|ctx: &DlgCtx| {
            for line in ctx.get(112).lines().filter(|l| !l.trim().is_empty()) {
                if crate::parse_sfx_shortcut(line.trim()).is_none() {
                    err_box(
                        ctx.hwnd,
                        "Bad shortcut line. Use D|P|T|S,src[,folder,description,name,icon].",
                    );
                    return false;
                }
            }
            let icon = ctx.get(113);
            if !icon.trim().is_empty() && !Path::new(icon.trim()).is_file() {
                err_box(ctx.hwnd, "The SFX icon file was not found.");
                return false;
            }
            if !ctx.get(103).trim().is_empty() && ctx.get(104).trim().is_empty() {
                err_box(ctx.hwnd, "A license title needs license text.");
                return false;
            }
            if (!ctx.get(110).trim().is_empty() || !ctx.get(111).trim().is_empty())
                && !ctx.checked(108)
            {
                err_box(
                    ctx.hwnd,
                    "TempMode question/title need TempMode checked.",
                );
                return false;
            }
            if !ctx.get(111).trim().is_empty() && ctx.get(110).trim().is_empty() {
                err_box(
                    ctx.hwnd,
                    "A TempMode title needs a TempMode question.",
                );
                return false;
            }
            true
        }));
        let mut initial = DlgResult::default();
        let crlf = |v: &Option<String>| {
            v.clone().unwrap_or_default().replace('\n', "\r\n")
        };
        initial.text.insert(101, crlf(&initial_opts.title));
        initial.text.insert(102, crlf(&initial_opts.text));
        initial.text.insert(103, crlf(&initial_opts.license_title));
        initial.text.insert(104, crlf(&initial_opts.license));
        initial.text.insert(105, crlf(&initial_opts.path));
        initial.text.insert(106, crlf(&initial_opts.setup));
        initial.checked.insert(107, initial_opts.silent);
        initial.checked.insert(108, initial_opts.temp_mode);
        initial.combo.insert(
            109,
            match initial_opts.overwrite.as_deref() {
                Some("overwrite") => 1,
                Some("skip") => 2,
                _ => 0,
            },
        );
        initial.text.insert(110, crlf(&initial_opts.temp_question));
        initial.text.insert(111, crlf(&initial_opts.temp_title));
        initial.text.insert(
            112,
            initial_opts
                .shortcuts
                .iter()
                .map(|s| {
                    crate::sfx_shortcut_line(s)
                        .strip_prefix("Shortcut=")
                        .unwrap_or_default()
                        .to_string()
                })
                .collect::<Vec<_>>()
                .join("\r\n"),
        );
        initial.text.insert(113, crlf(&initial_opts.icon));
        let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> =
            Box::new(|ctx, id| {
                if id == 114 {
                    if let Some(p) = open_file_dialog(
                        ctx.hwnd,
                        "SFX icon",
                        &[("Icon files", "*.ico"), ("All files", "*.*")],
                        None,
                    ) {
                        ctx.set(113, &p.to_string_lossy());
                    }
                }
                DlgAction::Stay
            });
        let result = run_dialog(owner, spec, initial, HashMap::new(), Some(callback))?;
        let opt = |id: i32| {
            let v = result
                .get(id)
                .replace("\r\n", "\n")
                .trim()
                .to_string();
            if v.is_empty() { None } else { Some(v) }
        };
        Some(crate::SfxOptions {
            title: opt(101),
            text: opt(102),
            license_title: opt(103),
            license: opt(104),
            path: opt(105),
            setup: opt(106),
            silent: result.is_checked(107),
            // The checkbox cannot express Silent=2, so an
            // existing level survives a dialog round-trip.
            silent_level: if result.is_checked(107) {
                if initial_opts.silent_level == 2 { 2 } else { 1 }
            } else {
                0
            },
            overwrite: match result.combo_sel(109) {
                1 => Some("overwrite".into()),
                2 => Some("skip".into()),
                _ => None,
            },
            temp_mode: result.is_checked(108),
            temp_question: opt(110),
            temp_title: opt(111),
            shortcuts: result
                .get(112)
                .lines()
                .filter_map(|l| crate::parse_sfx_shortcut(l.trim()))
                .collect(),
            icon: opt(113),
        })
    }
}

// ---------------------------------------------------------------------------
// SFX stub dialog (GUI SFX module behavior): license first, then
// the destination dialog, both flat themed through the same dialog
// engine as the main GUI. The embedded manifest (build.rs) gives
// Common-Controls v6 theming; apply_dark_chrome before any window
// exists gives the dark caption/menus treatment.
// ---------------------------------------------------------------------------

/// One-time GUI init for the SFX stub, which runs before (and
/// instead of) the main GUI entry point.
fn sfx_gui_init() {
    apply_dark_chrome(HWND::default());
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = OleInitialize(None);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES | ICC_STANDARD_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);
        // Icons stay alive for the process lifetime (stub exits
        // after extraction); re-registering is a no-op.
        let _icons = register_class(DLG_CLASS, Some(dlg_wndproc));
        std::mem::forget(_icons);
    }
}

/// Show the SFX prompts and return the chosen destination, or
/// None when the user declines/cancels. TempMode asks its
/// question instead of a destination and returns a temp folder.
pub fn sfx_stub_dialog(opts: &crate::SfxOptions, default_dest: &Path) -> Option<PathBuf> {
    sfx_gui_init();
    let title = opts
        .title
        .clone()
        .unwrap_or_else(|| "RustRAR SFX".to_string());
    if let Some(license) = &opts.license {
        // Same default as the console and small stubs: a
        // license without its own title is "License", not
        // the destination dialog's title.
        let mut spec = DlgSpec::new(
            opts.license_title.as_deref().unwrap_or("License"),
            320,
            210,
        );
        spec.ok_text = "&Accept";
        spec.cancel_text = Some("&Decline");
        spec.controls = vec![ctl(
            101,
            ALWAYS,
            CtlKind::Edit { password: false, multiline: true, readonly: true },
            8,
            8,
            304,
            172,
            "",
        )];
        let mut initial = DlgResult::default();
        initial
            .text
            .insert(101, license.replace('\n', "\r\n"));
        run_dialog(
            HWND::default(),
            spec,
            initial,
            HashMap::new(),
            None,
        )?;
    }
    if opts.temp_mode {
        let question = opts
            .temp_question
            .as_deref()
            .unwrap_or("Extract to a temporary folder and run setup?");
        let caption = opts.temp_title.as_deref().unwrap_or(&title);
        if msg_box(
            HWND::default(),
            question,
            caption,
            MB_YESNO | MB_ICONQUESTION,
        ) != IDYES
        {
            return None;
        }
        return crate::sfx_temp_dir().ok();
    }
    // Destination dialog: optional Text= block, destination edit
    // with Browse, Extract/Cancel.
    let text_lines = opts
        .text
        .as_deref()
        .map(|t| t.lines().count().max(1))
        .unwrap_or(0);
    let text_h = (text_lines as i32 * 10).clamp(0, 60);
    let dest_y = 10 + text_h + if text_h > 0 { 8 } else { 0 };
    let mut spec = DlgSpec::new(&title, 320, dest_y + 52);
    spec.ok_text = "&Extract";
    let mut controls = Vec::new();
    if let Some(text) = &opts.text {
        controls.push(ctl(100, ALWAYS, CtlKind::WrapLabel, 8, 8, 304, text_h, text));
    }
    controls.push(label(ALWAYS, 8, dest_y, 304, "&Destination folder"));
    controls.push(edit(101, ALWAYS, 8, dest_y + 11, 252));
    controls.push(button(102, ALWAYS, 264, dest_y + 10, 48, "&Browse..."));
    spec.controls = controls;
    spec.validate = Some(Box::new(|ctx: &DlgCtx| {
        if ctx.get(101).trim().is_empty() {
            err_box(ctx.hwnd, "Choose a destination folder.");
            false
        } else {
            true
        }
    }));
    let mut initial = DlgResult::default();
    initial
        .text
        .insert(101, default_dest.to_string_lossy().into_owned());
    let callback: Box<dyn FnMut(&DlgCtx, i32) -> DlgAction> = Box::new(|ctx, id| {
        if id == 102 {
            if let Some(folder) = browse_folder_dialog(ctx.hwnd, "Destination folder") {
                ctx.set(101, &folder.to_string_lossy());
            }
        }
        DlgAction::Stay
    });
    let result = run_dialog(
        HWND::default(),
        spec,
        initial,
        HashMap::new(),
        Some(callback),
    )?;
    let dest = result.get(101).trim().to_string();
    if dest.is_empty() {
        None
    } else {
        Some(PathBuf::from(dest))
    }
}

/// Known-folder path by GUID (Desktop/Programs/Startup/Start Menu).
fn known_folder(guid: [u8; 16]) -> Option<PathBuf> {
    #[repr(C)]
    struct Guid {
        data: [u8; 16],
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            id: *const Guid,
            flags: u32,
            token: isize,
            path: *mut *mut u16,
        ) -> i32;
    }
    let id = Guid { data: guid };
    let mut raw: *mut u16 = std::ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(&id, 0, 0, &mut raw) };
    if hr != 0 || raw.is_null() {
        return None;
    }
    let mut len = 0usize;
    while unsafe { *raw.add(len) } != 0 {
        len += 1;
    }
    let text = from_wide(unsafe { std::slice::from_raw_parts(raw, len) });
    unsafe { CoTaskMemFree(Some(raw as *const c_void)) };
    Some(PathBuf::from(text))
}

/// Create a real .lnk for one Shortcut= script command.
pub fn create_sfx_shortcut(
    s: &crate::SfxShortcut,
    src: &Path,
    icon: Option<&Path>,
) -> io::Result<PathBuf> {
    // FOLDERID_Desktop / Programs / Startup / StartMenu, in the
    // little-endian GUID byte order SHGetKnownFolderPath expects.
    let guid: [u8; 16] = match s.dest_type {
        'D' => [
            0x3a, 0xcc, 0xbf, 0xb4, 0x2c, 0xdb, 0x4c, 0x42, 0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87,
            0xc6, 0x41,
        ],
        'P' => [
            0x77, 0x5d, 0x7f, 0xa7, 0x2b, 0x2e, 0xc3, 0x44, 0xa6, 0xa2, 0xab, 0xa6, 0x01, 0x05,
            0x4a, 0x51,
        ],
        'T' => [
            0xbb, 0x20, 0x7d, 0xb9, 0x6a, 0xf4, 0x97, 0x4c, 0xba, 0x10, 0x5e, 0x36, 0x08, 0x43,
            0x08, 0x54,
        ],
        _ => [
            0xc3, 0x53, 0x5b, 0x62, 0x48, 0xab, 0xc1, 0x4e, 0xba, 0x1f, 0xa1, 0xef, 0x41, 0x46,
            0xfc, 0x19,
        ],
    };
    let base = known_folder(guid)
        .ok_or_else(|| io::Error::other("cannot resolve shortcut folder"))?;
    // The link stays inside its known folder: a traversing
    // folder or name field must not place (or overwrite) a
    // .lnk anywhere else, Startup included. The folder is
    // created component by component so a symlink or
    // junction component is refused before anything is
    // made through it.
    let folder_rel = if s.dest_folder.is_empty() {
        None
    } else {
        Some(crate::sfx_relative_path(&s.dest_folder, true).ok_or_else(
            || io::Error::other("SFX shortcut folder escapes its known folder"),
        )?)
    };
    let folder =
        crate::ensure_sfx_shortcut_folder(&base, folder_rel.as_deref())?;
    let raw_name = if s.name.is_empty() {
        src.file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    } else {
        s.name.clone()
    };
    let name = crate::sfx_shortcut_name(&raw_name)
        .ok_or_else(|| io::Error::other("SFX shortcut name is not a plain file name"))?;
    // The appended suffix must fit the component limit
    // before anything at the target name is removed: a
    // save that then fails on length would otherwise
    // have already deleted the previous shortcut.
    if crate::sfx_shortcut_link_name(&name).len() + 4 > 255 {
        return Err(io::Error::other(
            "SFX shortcut name is too long for a shortcut file",
        ));
    }
    let link_path = folder.join(format!(
        "{}.lnk",
        crate::sfx_shortcut_link_name(&name)
    ));
    // Whatever sits at the .lnk name is removed itself,
    // never saved through: a link or junction would
    // redirect the save to its target outside the known
    // folder, and a hard link would truncate the other
    // name's file the same way. A real folder at the name
    // refuses; a plain file is the previous shortcut and
    // is replaced by unlinking it first, so the save
    // creates a fresh file at the name.
    if let Ok(meta) = std::fs::symlink_metadata(&link_path) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            return Err(io::Error::other(
                "SFX shortcut name is an existing folder",
            ));
        }
        std::fs::remove_file(&link_path)
            .or_else(|_| std::fs::remove_dir(&link_path))?;
    }
    unsafe {
        let _ = OleInitialize(None);
        let link: windows::Win32::UI::Shell::IShellLinkW = CoCreateInstance(
            &windows::Win32::UI::Shell::ShellLink,
            None,
            CLSCTX_INPROC_SERVER,
        )
        .map_err(|e| io::Error::other(format!("ShellLink: {e}")))?;
        let src_w = path_wide(src);
        link.SetPath(pcw(&src_w))
            .map_err(|e| io::Error::other(format!("shortcut path: {e}")))?;
        if let Some(parent) = src.parent() {
            let dir_w = path_wide(parent);
            let _ = link.SetWorkingDirectory(pcw(&dir_w));
        }
        if !s.description.is_empty() {
            let desc_w = wide(&s.description);
            let _ = link.SetDescription(pcw(&desc_w));
        }
        if let Some(icon) = icon {
            let icon_w = path_wide(icon);
            let _ = link.SetIconLocation(pcw(&icon_w), 0);
        }
        let persist: windows::Win32::System::Com::IPersistFile =
            windows::core::Interface::cast(&link)
                .map_err(|e| io::Error::other(format!("shortcut persist: {e}")))?;
        let link_w = path_wide(&link_path);
        persist
            .Save(pcw(&link_w), true)
            .map_err(|e| io::Error::other(format!("shortcut save: {e}")))?;
    }
    Ok(link_path)
}

/// Replace the icon resource of a stub copy with an .ico file
/// (Icon= / --sfx-icon=). Runs on the copy BEFORE the payload is
/// appended: a resource update rewrites the PE image and would
/// drop appended data. The .ico entries become RT_ICON resources
/// 1..n under one RT_GROUP_ICON; language is neutral so every
/// locale shows the same icon.
pub fn replace_exe_icon(exe: &Path, ico: &Path) -> io::Result<()> {
    let data = std::fs::read(ico)?;
    let bad_ico = || io::Error::other(format!("{} is not a valid .ico file", ico.display()));
    if data.len() < 6 || data[0..2] != [0, 0] || data[2..4] != [1, 0] {
        return Err(bad_ico());
    }
    let count = u16::from_le_bytes([data[4], data[5]]) as usize;
    if count == 0 || count > 64 || data.len() < 6 + count * 16 {
        return Err(bad_ico());
    }
    struct Entry {
        dir: [u8; 16],
        bytes: Vec<u8>,
    }
    let mut entries = Vec::new();
    for i in 0..count {
        let dir: [u8; 16] = data[6 + i * 16..6 + (i + 1) * 16].try_into().unwrap();
        let size = u32::from_le_bytes(dir[8..12].try_into().unwrap()) as usize;
        let off = u32::from_le_bytes(dir[12..16].try_into().unwrap()) as usize;
        let bytes = data
            .get(off..off.checked_add(size).ok_or_else(bad_ico)?)
            .ok_or_else(bad_ico)?
            .to_vec();
        entries.push(Entry { dir, bytes });
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn BeginUpdateResourceW(file: *const u16, delete_existing: i32) -> isize;
        fn UpdateResourceW(
            update: isize,
            ty: *const u16,
            name: *const u16,
            language: u16,
            data: *const c_void,
            size: u32,
        ) -> i32;
        fn EndUpdateResourceW(update: isize, discard: i32) -> i32;
    }
    const RT_ICON: usize = 3;
    const RT_GROUP_ICON: usize = 14;
    let exe_w = path_wide(exe);
    unsafe {
        let update = BeginUpdateResourceW(exe_w.as_ptr(), 0);
        if update == 0 {
            return Err(io::Error::other("cannot open stub for icon update"));
        }
        let mut ok = true;
        for (i, e) in entries.iter().enumerate() {
            if UpdateResourceW(
                update,
                RT_ICON as *const u16,
                (i + 1) as *const u16,
                0,
                e.bytes.as_ptr() as *const c_void,
                e.bytes.len() as u32,
            ) == 0
            {
                ok = false;
                break;
            }
        }
        if ok {
            // GRPICONDIR: reserved, type, count, then 14-byte
            // entries (dir entry minus image offset, plus icon id).
            let mut group = Vec::with_capacity(6 + entries.len() * 14);
            group.extend_from_slice(&[0, 0, 1, 0]);
            group.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            for (i, e) in entries.iter().enumerate() {
                group.extend_from_slice(&e.dir[..12]);
                group.extend_from_slice(&((i + 1) as u16).to_le_bytes());
            }
            ok = UpdateResourceW(
                update,
                RT_GROUP_ICON as *const u16,
                1 as *const u16,
                0,
                group.as_ptr() as *const c_void,
                group.len() as u32,
            ) != 0;
        }
        if EndUpdateResourceW(update, if ok { 0 } else { 1 }) == 0 || !ok {
            return Err(io::Error::other("stub icon update failed"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        elevation_args_choice, elevation_offer_allowed, path_from_storage,
        path_from_wide, path_to_storage,
    };

    #[test]
    fn storage_path_round_trips_unpaired_surrogates() {
        // A name no UTF-8 string can hold: the storage form must
        // carry it exactly, and plain UTF-8 paths stay plain.
        let weird = path_from_wide(&[0x43, 0x3a, 0x5c, 0xd800, 0x2e, 0x72, 0x61, 0x72]);
        let stored = path_to_storage(&weird);
        assert!(stored.starts_with("utf16:"));
        assert_eq!(path_from_storage(&stored), weird);
        let plain = std::path::PathBuf::from(r"C:\plain\a.rar");
        assert_eq!(path_to_storage(&plain), r"C:\plain\a.rar");
        assert_eq!(path_from_storage(r"C:\plain\a.rar"), plain);
        // A plain path that merely starts with the prefix is
        // stored encoded, so it cannot be misread on the way back.
        let tricky = std::path::PathBuf::from("utf16:0041");
        assert_eq!(path_from_storage(&path_to_storage(&tricky)), tricky);
    }

    #[test]
    fn storage_path_malformed_value_fails_closed() {
        // Truncated or non-hex stored values decode to the
        // literal text (no such file), never to a shorter path
        // with the bad units silently dropped.
        for bad in ["utf16:004", "utf16:zzzz", "utf16:0041zz"] {
            assert_eq!(
                path_from_storage(bad),
                std::path::PathBuf::from(bad),
                "{bad}"
            );
        }
    }

    #[test]
    fn elevation_offer_never_kills_a_modal_operation() {
        assert!(elevation_offer_allowed(true, true, 0, 0, false));
        // A running modal dialog/worker or a closing window
        // gets the plain error, never the exit-the-copy
        // relaunch. A worker that outlived its dialog (the
        // loop ended on a quit message) counts on its own.
        assert!(!elevation_offer_allowed(true, true, 1, 0, false));
        assert!(!elevation_offer_allowed(true, true, 0, 1, false));
        assert!(!elevation_offer_allowed(true, true, 0, 0, true));
        assert!(!elevation_offer_allowed(false, true, 0, 0, false));
        assert!(!elevation_offer_allowed(true, false, 0, 0, false));
    }

    #[test]
    fn elevation_replays_recorded_action_for_same_archive() {
        let recorded = vec!["gui-extract".to_string(), "a.rar".to_string()];
        assert_eq!(
            elevation_args_choice(Some(recorded.clone()), Some("a.rar"), vec![]),
            recorded
        );
    }

    #[test]
    fn elevation_uses_current_archive_over_stale_action() {
        let recorded = vec!["gui-extract".to_string(), "old.rar".to_string()];
        assert_eq!(
            elevation_args_choice(Some(recorded), Some("new.rar"), vec![]),
            vec!["new.rar".to_string()]
        );
        // Archive-opening actions replay only when the first
        // recorded file is the current archive; the current
        // archive appearing later in the selection does not
        // make the recorded action about it.
        let recorded = vec![
            "gui-extract".to_string(),
            "old.rar".to_string(),
            "new.rar".to_string(),
        ];
        assert_eq!(
            elevation_args_choice(Some(recorded), Some("new.rar"), vec![]),
            vec!["new.rar".to_string()]
        );
        let recorded = vec![
            "gui-test".to_string(),
            "new.rar".to_string(),
            "old.rar".to_string(),
        ];
        assert_eq!(
            elevation_args_choice(Some(recorded.clone()), Some("new.rar"), vec![]),
            recorded
        );
    }

    #[test]
    fn elevation_keeps_recorded_add_action_without_archive() {
        let recorded = vec!["gui-add".to_string(), "file.txt".to_string()];
        assert_eq!(
            elevation_args_choice(Some(recorded.clone()), None, vec![]),
            recorded
        );
        assert_eq!(
            elevation_args_choice(None, None, vec!["x.rar".to_string()]),
            vec!["x.rar".to_string()]
        );
    }

    #[test]
    fn additional_switches_accept_mlp_mc_me() {
        let pairs =
            crate::parse_additional_switches("-mlp -mc10 -me5").unwrap();
        let get = |k: &str| {
            pairs
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("RUSTAR_MLP"), Some("1"));
        assert_eq!(get("RUSTAR_MC"), Some("10"));
        assert_eq!(get("RUSTAR_ME"), Some("5"));
        // Bare forms record the sentinel the core refuses,
        // and -mes is extract-only, never -me settings.
        let pairs = crate::parse_additional_switches("-mc -me").unwrap();
        let get = |k: &str| {
            pairs
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("RUSTAR_MC"), Some("<bare>"));
        assert_eq!(get("RUSTAR_ME"), Some("<bare>"));
        assert!(crate::parse_additional_switches("-mes").is_err());
    }
}
