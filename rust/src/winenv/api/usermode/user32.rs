//! The API handlers of user32.dll.
use std::collections::HashMap;

use indexmap::IndexMap;

use crate::{
    bail,
    emu_struct::{EmuStruct, overwrite},
    errors::Result,
    shared::Shared,
    windows::{
        guest_callbacks::{self, Coroutine, HandlerFunctionCall, HandlerResult},
        loaders::{ResourceId, RuntimeModule},
        objman::{Process, Thread, ThreadMessage},
        sessman::{GuiKey, ListViewColumn, Window, WndClass},
        winemu::WindowsEmulator,
    },
    winenv::{
        api::{
            api::{self, ApiContext},
            state::{ModuleState, get_state},
        },
        arch,
        codepage::decode_utf16,
        defs::{
            enums::WINDOWS_HOOK_ID,
            lookup::{decode, get_value},
            windows::{user32 as u32defs, windef, windows as windefs},
        },
    },
};

const IDOK: u32 = 1;
const IDCANCEL: u32 = 2;
const IDABORT: u32 = 3;
const IDYES: u32 = 6;

const MB_TYPEMASK: u64 = 0xF;
const MB_OK: u64 = 0x0;
const MB_ABORTRETRYIGNORE: u64 = 0x2;
const MB_YESNO: u64 = 0x4;

const IDI_APPLICATION: u64 = 32512;
const IDI_ASTERISK: u64 = 32516;
const IDI_ERROR: u64 = 32513;
const IDI_EXCLAMATION: u64 = 32515;
const IDI_QUESTION: u64 = 32514;
const IDI_SHIELD: u64 = 32518;
const IDI_WINLOGO: u64 = 32517;

const UOI_FLAGS: u64 = 1;

const LIST_VIEW_COLUMN_MESSAGES: [u32; 7] = [
    u32defs::LVM_INSERTCOLUMNA,
    u32defs::LVM_INSERTCOLUMNW,
    u32defs::LVM_GETCOLUMNA,
    u32defs::LVM_GETCOLUMNW,
    u32defs::LVM_GETCOLUMNWIDTH,
    u32defs::LVM_SETCOLUMNWIDTH,
    u32defs::LVM_DELETECOLUMN,
];

const GWL_WNDPROC: i32 = -4;
const GWL_STYLE: i32 = -16;

const RT_STRING: u32 = 6;

const WS_POPUP: u64 = 0x8000_0000;
const WS_CHILD: u64 = 0x4000_0000;

/// The deepest nesting of windows that EnumChildWindows walks.
const MAX_WINDOW_DEPTH: usize = 900;

struct DisplayDevice {
    name: &'static str,
    string: &'static str,
    state_flags: u32,
    id: &'static str,
    key: &'static str,
}

/// The devices that EnumDisplayDevices lists under each parent device name: one Intel adapter, as in an OptiPlex 7090,
/// with one monitor.
const DISPLAY_DEVICES: &[(Option<&str>, &DisplayDevice)] = &[
    (
        None,
        &DisplayDevice {
            name: r"\\.\DISPLAY1",
            string: "Intel(R) UHD Graphics 750",
            state_flags: u32defs::DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | u32defs::DISPLAY_DEVICE_PRIMARY_DEVICE,
            id: r"PCI\VEN_8086&DEV_4C8A&SUBSYS_0A6F1028&REV_04",
            key: r"\Registry\Machine\System\CurrentControlSet\Control\Video\{6E5A3F42-9C1B-4D7E-8F20-3B1A5C7D9E04}\0000",
        },
    ),
    (
        Some(r"\\.\DISPLAY1"),
        &DisplayDevice {
            name: r"\\.\DISPLAY1\Monitor0",
            string: "Generic PnP Monitor",
            state_flags: u32defs::DISPLAY_DEVICE_ACTIVE | u32defs::DISPLAY_DEVICE_ATTACHED,
            id: r"MONITOR\DELA1A8\{4d36e96e-e325-11ce-bfc1-08002be10318}\0000",
            key: r"\Registry\Machine\System\CurrentControlSet\Control\Class\{4d36e96e-e325-11ce-bfc1-08002be10318}\0000",
        },
    ),
];

pub const SCREEN_WIDTH: u32 = 1920;
pub const SCREEN_HEIGHT: u32 = 1080;
/// The HMONITOR of the one monitor.
const PRIMARY_MONITOR: u64 = 0x10001;

/// Windows 10 at 96 DPI with a 40 pixel taskbar. Indexes that are not here return 0.
const SYSTEM_METRICS: &[(u64, u32)] = &[
    (0, SCREEN_WIDTH),        // SM_CXSCREEN
    (1, SCREEN_HEIGHT),       // SM_CYSCREEN
    (2, 17),                  // SM_CXVSCROLL
    (3, 17),                  // SM_CYHSCROLL
    (4, 23),                  // SM_CYCAPTION
    (5, 1),                   // SM_CXBORDER
    (6, 1),                   // SM_CYBORDER
    (7, 3),                   // SM_CXDLGFRAME
    (8, 3),                   // SM_CYDLGFRAME
    (9, 17),                  // SM_CYVTHUMB
    (10, 17),                 // SM_CXHTHUMB
    (11, 32),                 // SM_CXICON
    (12, 32),                 // SM_CYICON
    (13, 32),                 // SM_CXCURSOR
    (14, 32),                 // SM_CYCURSOR
    (15, 20),                 // SM_CYMENU
    (16, SCREEN_WIDTH),       // SM_CXFULLSCREEN
    (17, SCREEN_HEIGHT - 63), // SM_CYFULLSCREEN
    (19, 1),                  // SM_MOUSEPRESENT
    (20, 17),                 // SM_CYVSCROLL
    (21, 17),                 // SM_CXHSCROLL
    (28, 136),                // SM_CXMIN
    (29, 39),                 // SM_CYMIN
    (30, 36),                 // SM_CXSIZE
    (31, 22),                 // SM_CYSIZE
    (32, 4),                  // SM_CXFRAME
    (33, 4),                  // SM_CYFRAME
    (34, 136),                // SM_CXMINTRACK
    (35, 39),                 // SM_CYMINTRACK
    (36, 4),                  // SM_CXDOUBLECLK
    (37, 4),                  // SM_CYDOUBLECLK
    (38, 75),                 // SM_CXICONSPACING
    (39, 75),                 // SM_CYICONSPACING
    (43, 3),                  // SM_CMOUSEBUTTONS
    (45, 2),                  // SM_CXEDGE
    (46, 2),                  // SM_CYEDGE
    (47, 160),                // SM_CXMINSPACING
    (48, 28),                 // SM_CYMINSPACING
    (49, 16),                 // SM_CXSMICON
    (50, 16),                 // SM_CYSMICON
    (51, 23),                 // SM_CYSMCAPTION
    (52, 22),                 // SM_CXSMSIZE
    (53, 22),                 // SM_CYSMSIZE
    (54, 19),                 // SM_CXMENUSIZE
    (55, 19),                 // SM_CYMENUSIZE
    (56, 8),                  // SM_ARRANGE
    (57, 160),                // SM_CXMINIMIZED
    (58, 28),                 // SM_CYMINIMIZED
    (59, SCREEN_WIDTH + 20),  // SM_CXMAXTRACK
    (60, SCREEN_HEIGHT + 20), // SM_CYMAXTRACK
    (61, SCREEN_WIDTH + 16),  // SM_CXMAXIMIZED
    (62, SCREEN_HEIGHT - 24), // SM_CYMAXIMIZED
    (63, 3),                  // SM_NETWORK
    (68, 4),                  // SM_CXDRAG
    (69, 4),                  // SM_CYDRAG
    (71, 15),                 // SM_CXMENUCHECK
    (72, 15),                 // SM_CYMENUCHECK
    (75, 1),                  // SM_MOUSEWHEELPRESENT
    (78, SCREEN_WIDTH),       // SM_CXVIRTUALSCREEN
    (79, SCREEN_HEIGHT),      // SM_CYVIRTUALSCREEN
    (80, 1),                  // SM_CMONITORS
    (81, 1),                  // SM_SAMEDISPLAYFORMAT
    (83, 1),                  // SM_CXFOCUSBORDER
    (84, 1),                  // SM_CYFOCUSBORDER
    (92, 4),                  // SM_CXPADDEDBORDER
];

/// Windows 10 default colors as COLORREF (0x00BBGGRR). Indexes that are not here return 0.
const SYS_COLORS: &[(u64, u32)] = &[
    (0, 0xC8C8C8),  // COLOR_SCROLLBAR
    (2, 0xD1B499),  // COLOR_ACTIVECAPTION
    (3, 0xDBCDBF),  // COLOR_INACTIVECAPTION
    (4, 0xF0F0F0),  // COLOR_MENU
    (5, 0xFFFFFF),  // COLOR_WINDOW
    (6, 0x646464),  // COLOR_WINDOWFRAME
    (10, 0xB4B4B4), // COLOR_ACTIVEBORDER
    (11, 0xFCF7F4), // COLOR_INACTIVEBORDER
    (12, 0xABABAB), // COLOR_APPWORKSPACE
    (13, 0xD77800), // COLOR_HIGHLIGHT
    (14, 0xFFFFFF), // COLOR_HIGHLIGHTTEXT
    (15, 0xF0F0F0), // COLOR_BTNFACE
    (16, 0xA0A0A0), // COLOR_BTNSHADOW
    (17, 0x6D6D6D), // COLOR_GRAYTEXT
    (20, 0xFFFFFF), // COLOR_BTNHIGHLIGHT
    (21, 0x696969), // COLOR_3DDKSHADOW
    (22, 0xE3E3E3), // COLOR_3DLIGHT
    (24, 0xE1FFFF), // COLOR_INFOBK
    (26, 0xCC6600), // COLOR_HOTLIGHT
    (27, 0xEAD1B9), // COLOR_GRADIENTACTIVECAPTION
    (28, 0xF2E4D7), // COLOR_GRADIENTINACTIVECAPTION
    (29, 0xD77800), // COLOR_MENUHILIGHT
    (30, 0xF0F0F0), // COLOR_MENUBAR
];

/// Change the case of a buffer of characters without changing its length.
///
/// ANSI buffers change only ASCII letters. A wide character keeps its case when the mapped form is more than one UTF-16
/// unit.
pub fn map_char_case(raw: &[u8], width: usize, upper: bool) -> Vec<u8> {
    if width == 1 {
        return if upper { raw.to_ascii_uppercase() } else { raw.to_ascii_lowercase() };
    }
    let map_unit = |unit: u16| -> u16 {
        // No character above U+FFFF has a mapped form at or below U+FFFF, so surrogates do not change
        let Some(c) = char::from_u32(unit.into()) else { return unit };
        let mapped: Vec<char> = if upper { c.to_uppercase().collect() } else { c.to_lowercase().collect() };
        match mapped[..] {
            [mapped] => u16::try_from(u32::from(mapped)).unwrap_or(unit),
            _ => unit,
        }
    };
    raw.as_chunks().0.iter().flat_map(|unit| map_unit(u16::from_le_bytes(*unit)).to_le_bytes()).collect()
}

/// Get the first `count` characters of a string.
fn truncate(text: &str, count: u64) -> String {
    text.chars().take(count as usize).collect()
}

fn get_length(text: &str) -> usize {
    text.chars().count()
}

/// A hook of SetWindowsHookEx.
#[derive(Clone, Copy, Debug)]
struct WindowHook {
    id: u64,
    function: u64,
}

#[derive(Clone, Copy, Debug)]
struct Timer {
    hwnd: u64,
    id: u64,
    function: u64,
}

pub struct User32State {
    window_hooks: IndexMap<u64, WindowHook>,
    wndprocs: HashMap<u64, u64>,
    window_longs: HashMap<u64, HashMap<i32, u64>>,
    window_messages: HashMap<String, usize>,
    dialog_results: HashMap<u64, u64>,
    timers: Vec<Timer>,
    next_timer: usize,
    program_manager_window: u64,
    synthetic_async_keys: Vec<u64>,
    synthetic_async_key_index: usize,
    synthetic_hook_keys: Vec<u32>,
    synthetic_hook_key_index: usize,
}

impl ModuleState for User32State {
    fn new(_emu: &WindowsEmulator) -> Self {
        Self {
            window_hooks: IndexMap::new(),
            wndprocs: HashMap::new(),
            window_longs: HashMap::new(),
            window_messages: HashMap::new(),
            dialog_results: HashMap::new(),
            timers: Vec::new(),
            next_timer: 0,
            program_manager_window: 0,
            synthetic_async_keys: vec![0x41, 0x42, 0x43],
            synthetic_async_key_index: 0,
            synthetic_hook_keys: vec![0x41, 0x42, 0x43],
            synthetic_hook_key_index: 0,
        }
    }
}

fn get_user32(emu: &mut WindowsEmulator) -> &mut User32State {
    get_state(emu)
}

/// Get the handle of a new window that EnumWindows does not give.
fn new_window_handle(emu: &mut WindowsEmulator) -> u64 {
    emu.sessman.open_window(Window::default()).borrow().get_handle()
}

fn get_synthetic_async_key_state(emu: &mut WindowsEmulator, vkey: u64) -> u32 {
    let state = get_user32(emu);
    if state.synthetic_async_keys.get(state.synthetic_async_key_index) != Some(&vkey) {
        return 0;
    }
    state.synthetic_async_key_index += 1;
    0x8001
}

fn get_synthetic_keyboard_hook(emu: &mut WindowsEmulator) -> Option<WindowHook> {
    let mut hooks = get_user32(emu).window_hooks.values();
    hooks.find(|hook| hook.id == u64::from(WINDOWS_HOOK_ID::WH_KEYBOARD_LL)).copied()
}

/// Call the low-level keyboard hook with the next synthetic key. Return the message and the key.
fn emit_synthetic_keyboard_hook_event(emu: &mut WindowsEmulator) -> Result<Option<(u32, u32)>> {
    let Some(hook) = get_synthetic_keyboard_hook(emu) else { return Ok(None) };
    let state = get_user32(emu);
    let hook_index = state.synthetic_hook_key_index;
    let Some(&vkey) = state.synthetic_hook_keys.get(hook_index) else { return Ok(None) };
    state.synthetic_hook_key_index += 1;

    let wparam = if hook_index.is_multiple_of(2) { u32defs::WM_KEYDOWN } else { u32defs::WM_SYSKEYDOWN };

    let mut kbd = u32defs::KBDLLHOOKSTRUCT::new(emu.ptr_size);
    kbd.vkCode = vkey;

    let kbd_ptr = emu.mem_alloc(kbd.sizeof() as u64, "api.user32.kbdllhook")?;
    api::mem_write(emu, kbd_ptr, &kbd.get_bytes())?;

    api::setup_callback(emu, hook.function, &[0, wparam.into(), kbd_ptr])?;
    Ok(Some((wparam, vkey)))
}

/// Find a string in its RT_STRING block in the mapped image, which a packer may have written.
///
/// Return the address of its characters and the string.
fn find_string_resource_by_id(
    emu: &mut WindowsEmulator,
    pe: &Shared<RuntimeModule>,
    id: u64,
) -> Result<Option<(u64, String)>> {
    let block = id / 16 + 1;
    let (address, size) = {
        let pe = pe.borrow();
        let Some(metadata) = pe.get_pe_metadata() else { return Ok(None) };
        let entry = metadata.resources.iter().find(|entry| {
            entry.type_id == ResourceId::Id(RT_STRING)
                && matches!(entry.id, ResourceId::Id(id) if u64::from(id) == block)
        });
        let Some(entry) = entry else { return Ok(None) };
        (pe.base.wrapping_add(entry.data_rva.into()), entry.size as usize)
    };
    let data = emu.mem_read(address, size)?;
    let get_word = |offset: usize| {
        data.get(offset..offset + 2).map(|word| usize::from(u16::from_le_bytes([word[0], word[1]])))
    };
    let mut offset = 0;
    for _ in 0..id % 16 {
        let Some(length) = get_word(offset) else { return Ok(None) };
        offset += 2 + length * 2;
    }
    let Some(length) = get_word(offset) else { return Ok(None) };
    let start = offset + 2;
    let end = (start + length * 2).min(data.len());
    Ok(Some((address.wrapping_add(start as u64), decode_utf16(&data[start..end]))))
}

fn register_window_class(
    emu: &mut WindowsEmulator,
    wclass: WndClass,
    name: u64,
    ctx: &ApiContext,
) -> Result<u64> {
    let class_name =
        if name > 0xFFFF { Some(emu.read_mem_string(name, ctx.get_char_width(), 0)?) } else { None };
    Ok(emu.sessman.create_window_class(wclass, class_name))
}

/// Send WM_NCCREATE and WM_CREATE as CreateWindowEx does; either can refuse the window.
///
/// WM_CREATE goes to the current procedure of the window, because the procedure can subclass the window with
/// SetWindowLong(GWL_WNDPROC) while it handles WM_NCCREATE, as the Delphi VCL InitWndProc does.
async fn send_create_messages(co: &mut Coroutine, argv: &[u64]) -> Result<u64> {
    let &[
        hnd,
        wndproc,
        dwExStyle,
        lpClassName,
        lpWindowName,
        dwStyle,
        X,
        Y,
        nWidth,
        nHeight,
        hWndParent,
        hMenu,
        hInstance,
        lpParam,
    ] = argv
    else {
        unreachable!()
    };
    let mut cs = u32defs::CREATESTRUCT::new(co.emu().ptr_size);
    cs.lpCreateParams = lpParam;
    cs.hInstance = hInstance;
    cs.hMenu = hMenu;
    cs.hwndParent = hWndParent;
    cs.cy = nHeight as i32;
    cs.cx = nWidth as i32;
    cs.y = Y as i32;
    cs.x = X as i32;
    cs.style = dwStyle as u32;
    cs.lpszName = lpWindowName;
    cs.lpszClass = lpClassName;
    cs.dwExStyle = dwExStyle as u32;
    let lparam = guest_callbacks::alloca(co.emu(), &cs.get_bytes())?;
    if co.guest_call(wndproc, &[hnd, u32defs::WM_NCCREATE.into(), 0, lparam]).await == 0 {
        return Ok(0);
    }
    let current = get_window_procedure(co.emu(), hnd);
    let wndproc = if current != 0 { current } else { wndproc };
    let result = co.guest_call(wndproc, &[hnd, u32defs::WM_CREATE.into(), 0, lparam]).await;
    if result == get_max_pointer(co.emu()) {
        return Ok(0);
    }
    Ok(hnd)
}

fn get_max_pointer(emu: &WindowsEmulator) -> u64 {
    u64::MAX >> (64 - emu.ptr_size * 8)
}

/// Get the current window procedure of a window.
///
/// This is the procedure that SetWindowLong(GWL_WNDPROC) set, else the procedure of the window class, else 0.
fn get_window_procedure(emu: &mut WindowsEmulator, hwnd: u64) -> u64 {
    if let Some(wndproc) = get_user32(emu).wndprocs.get(&hwnd) {
        return *wndproc;
    }
    let class_name = emu.sessman.get_window(hwnd).and_then(|window| window.borrow().class_name.clone());
    let class = class_name.and_then(|name| emu.sessman.get_window_class(&name));
    class.map_or(0, |class| class.borrow().wclass.lpfnWndProc())
}

/// Get the thread with an ID.
fn get_thread(emu: &WindowsEmulator, tid: u64) -> Option<Shared<Thread>> {
    emu.get_object_from_id(tid)?.try_into().ok()
}

fn get_running_thread(emu: &WindowsEmulator) -> Result<Shared<Thread>> {
    let Some(thread) = emu.get_current_thread() else { bail!(Value, "no thread runs") };
    Ok(thread)
}

fn post_message(
    emu: &WindowsEmulator,
    thread: &Shared<Thread>,
    hwnd: u64,
    message: u64,
    wparam: u64,
    lparam: u64,
) {
    let mask = get_max_pointer(emu);
    thread.borrow_mut().message_queue.push(ThreadMessage {
        hwnd: hwnd & mask,
        message: message as u32,
        w_param: wparam & mask,
        l_param: lparam & mask,
    });
}

/// Get the first message in the queue of the current thread that matches the filter.
///
/// WM_QUIT matches every filter. An HWND filter matches only the messages of that window, not of its children.
fn get_posted_message(
    emu: &WindowsEmulator,
    hwnd: u64,
    filter_min: u64,
    filter_max: u64,
    remove: bool,
) -> Result<Option<ThreadMessage>> {
    let thread = get_running_thread(emu)?;
    let mut thread = thread.borrow_mut();
    let matches = |msg: &ThreadMessage| {
        if msg.message == u32defs::WM_QUIT {
            return true;
        }
        // An hWnd of -1 selects the messages that have no window, such as those of PostThreadMessage
        let is_window_match =
            if hwnd == get_max_pointer(emu) { msg.hwnd == 0 } else { hwnd == 0 || msg.hwnd == hwnd };
        let has_filter = filter_min != 0 || filter_max != 0;
        is_window_match && (!has_filter || (filter_min..=filter_max).contains(&msg.message.into()))
    };
    let index = thread.message_queue.iter().position(matches);
    Ok(index.map(
        |index| {
            if remove { thread.message_queue.remove(index) } else { thread.message_queue[index] }
        },
    ))
}

fn write_message(emu: &mut WindowsEmulator, address: u64, message: &ThreadMessage) -> Result<()> {
    let mut msg = u32defs::MSG::new(emu.ptr_size);
    msg.hwnd = message.hwnd;
    msg.message = message.message;
    msg.wParam = message.w_param;
    msg.lParam = message.l_param;
    api::mem_write(emu, address, &msg.get_bytes())
}

/// Keep the columns of a list-view control as comctl32 does for the LVM_*COLUMN* messages.
fn send_list_view_column_message(
    emu: &mut WindowsEmulator,
    window: &Shared<Window>,
    msg: u32,
    wparam: u64,
    lparam: u64,
) -> Result<i64> {
    let index = wparam as i32;
    if matches!(msg, u32defs::LVM_INSERTCOLUMNA | u32defs::LVM_INSERTCOLUMNW) {
        if lparam == 0 || index < 0 {
            return Ok(-1);
        }
        let mut col = u32defs::LVCOLUMN::new(emu.ptr_size);
        emu.mem_cast(&mut col, lparam)?;
        let index = (index as usize).min(window.borrow().lv_columns.len());
        let mut text = String::new();
        if col.mask & u32defs::LVCF_TEXT != 0 && col.pszText != 0 {
            let width = if msg == u32defs::LVM_INSERTCOLUMNA { 1 } else { 2 };
            text = emu.read_mem_string(col.pszText, width, 0)?;
        }
        let column = ListViewColumn {
            fmt: if col.mask & u32defs::LVCF_FMT != 0 { col.fmt } else { 0 },
            cx: if col.mask & u32defs::LVCF_WIDTH != 0 { col.cx } else { 0 },
            text,
            sub_item: if col.mask & u32defs::LVCF_SUBITEM != 0 { col.iSubItem } else { index as i32 },
        };
        window.borrow_mut().lv_columns.insert(index, column);
        return Ok(index as i64);
    }
    let column = usize::try_from(index).ok().and_then(|index| window.borrow().lv_columns.get(index).cloned());
    let Some(column) = column else { return Ok(0) };
    let index = index as usize;
    match msg {
        u32defs::LVM_GETCOLUMNA | u32defs::LVM_GETCOLUMNW => {
            if lparam == 0 {
                return Ok(0);
            }
            let mut col = u32defs::LVCOLUMN::new(emu.ptr_size);
            emu.mem_cast(&mut col, lparam)?;
            if col.mask & u32defs::LVCF_FMT != 0 {
                col.fmt = column.fmt;
            }
            if col.mask & u32defs::LVCF_WIDTH != 0 {
                col.cx = column.cx;
            }
            if col.mask & u32defs::LVCF_SUBITEM != 0 {
                col.iSubItem = column.sub_item;
            }
            api::mem_write(emu, lparam, &col.get_bytes())?;
            if col.mask & u32defs::LVCF_TEXT != 0 && col.pszText != 0 && col.cchTextMax > 0 {
                let width = if msg == u32defs::LVM_GETCOLUMNA { 1 } else { 2 };
                let text = truncate(&column.text, col.cchTextMax as u64 - 1);
                emu.write_mem_string(&text, col.pszText, width)?;
            }
            Ok(1)
        }
        u32defs::LVM_GETCOLUMNWIDTH => Ok(column.cx.into()),
        u32defs::LVM_SETCOLUMNWIDTH => {
            window.borrow_mut().lv_columns[index].cx = i32::from(lparam as i16);
            Ok(1)
        }
        _ => {
            window.borrow_mut().lv_columns.remove(index);
            Ok(1)
        }
    }
}

fn find_process(emu: &WindowsEmulator, is_match: impl Fn(&Process) -> bool) -> Option<Shared<Process>> {
    emu.get_processes().iter().find(|process| is_match(&process.borrow())).cloned()
}

fn get_pid_by_name(emu: &WindowsEmulator, name: &str) -> u32 {
    let process = find_process(emu, |process| process.name.to_lowercase() == name);
    process.map_or(0, |process| process.borrow().pid())
}

/// Get the desktop window of explorer, which exists on each Windows desktop. Create it at the first call.
fn get_program_manager_window(emu: &mut WindowsEmulator) -> u64 {
    let window = get_user32(emu).program_manager_window;
    if window != 0 {
        return window;
    }
    let process_id = get_pid_by_name(emu, "explorer");
    let window = emu.sessman.create_window(Window {
        name: Some("Program Manager".to_owned()),
        class_name: Some("Progman".into()),
        thread_id: emu.handle_allocator.allocate_kernel_object_id(),
        process_id,
        ..Default::default()
    });
    get_user32(emu).program_manager_window = window;
    window
}

fn get_top_level_windows(emu: &mut WindowsEmulator) -> Vec<Shared<Window>> {
    get_program_manager_window(emu);
    get_child_windows(emu, &get_desktop_window(emu))
}

fn get_desktop_window(emu: &WindowsEmulator) -> Shared<Window> {
    emu.sessman.get_current_desktop().borrow().desktop_window.clone()
}

fn get_handle(window: &Shared<Window>) -> u64 {
    window.borrow().get_handle()
}

/// Get the parent of a window.
///
/// CreateWindowEx keeps hWndParent as the parent of a WS_CHILD window and as the owner of other windows. The desktop
/// window has no parent. A window whose hWndParent is not a window, such as a message-only window with HWND_MESSAGE, has
/// none, so it is not a top-level window.
fn get_parent_window(emu: &WindowsEmulator, window: &Shared<Window>) -> Option<Shared<Window>> {
    let desktop = get_desktop_window(emu);
    if *window == desktop {
        return None;
    }
    let (parent, style) = {
        let window = window.borrow();
        (window.parent, window.style)
    };
    if parent == 0 {
        return Some(desktop);
    }
    let parent = emu.sessman.get_window(parent)?;
    Some(if style & WS_CHILD != 0 { parent } else { desktop })
}

/// Get the children of a window in the order of their creation, because the emulator keeps no z-order.
fn get_child_windows(emu: &WindowsEmulator, parent: &Shared<Window>) -> Vec<Shared<Window>> {
    let windows = emu.sessman.windows.iter().filter(|(key, _)| matches!(key, GuiKey::Atom(_)));
    windows
        .map(|(_, window)| window)
        .filter(|window| get_parent_window(emu, window).as_ref() == Some(parent))
        .cloned()
        .collect()
}

/// Add the descendants of a window to `windows`, with each window before its children.
///
/// # Errors
/// `Value`: if the windows are nested too deeply. A window that is its own ancestor has this effect.
fn add_descendant_windows(
    emu: &WindowsEmulator,
    parent: &Shared<Window>,
    depth: usize,
    windows: &mut Vec<Shared<Window>>,
) -> Result<()> {
    if depth > MAX_WINDOW_DEPTH {
        bail!(Value, "maximum recursion depth exceeded");
    }
    for child in get_child_windows(emu, parent) {
        windows.push(child.clone());
        add_descendant_windows(emu, &child, depth + 1, windows)?;
    }
    Ok(())
}

/// Get the window of a handle. Set ERROR_INVALID_WINDOW_HANDLE if there is none.
fn get_valid_window(emu: &mut WindowsEmulator, hwnd: u64) -> Result<Option<Shared<Window>>> {
    let window = emu.sessman.get_window(hwnd);
    if window.is_none() {
        emu.set_last_error(windefs::ERROR_INVALID_WINDOW_HANDLE)?;
    }
    Ok(window)
}

fn get_related_window(emu: &mut WindowsEmulator, hwnd: u64, command: u64) -> Result<u64> {
    let Some(window) = get_valid_window(emu, hwnd)? else { return Ok(0) };
    let command = u32::try_from(command).unwrap_or(u32::MAX);
    match command {
        u32defs::GW_CHILD => return Ok(get_child_windows(emu, &window).first().map_or(0, get_handle)),
        u32defs::GW_OWNER => {
            let (parent, style) = {
                let window = window.borrow();
                (window.parent, window.style)
            };
            let owner = if style & WS_CHILD != 0 { None } else { emu.sessman.get_window(parent) };
            let desktop = get_desktop_window(emu);
            return Ok(owner.filter(|owner| *owner != desktop).map_or(0, |owner| get_handle(&owner)));
        }
        u32defs::GW_ENABLEDPOPUP => return Ok(get_handle(&window)),
        u32defs::GW_HWNDFIRST | u32defs::GW_HWNDLAST | u32defs::GW_HWNDNEXT | u32defs::GW_HWNDPREV => {}
        _ => {
            emu.set_last_error(windefs::ERROR_INVALID_GW_COMMAND)?;
            return Ok(0);
        }
    }
    let parent = get_parent_window(emu, &window);
    let siblings = parent.map_or_else(Vec::new, |parent| get_child_windows(emu, &parent));
    let Some(index) = siblings.iter().position(|sibling| *sibling == window) else { return Ok(0) };
    let related = match command {
        u32defs::GW_HWNDFIRST => siblings.first(),
        u32defs::GW_HWNDLAST => siblings.last(),
        u32defs::GW_HWNDNEXT => siblings.get(index + 1),
        _ => index.checked_sub(1).and_then(|index| siblings.get(index)),
    };
    Ok(related.map_or(0, get_handle))
}

fn get_prop_key(emu: &mut WindowsEmulator, lpString: u64, ctx: &ApiContext) -> Result<GuiKey> {
    if lpString <= 0xFFFF {
        return Ok(GuiKey::Atom(lpString));
    }
    let name = emu.read_mem_string(lpString, ctx.get_char_width(), 0)?;
    ctx.arg("lpString").set_display(&name);
    Ok(GuiKey::Name(name.to_uppercase()))
}

fn get_window_long(emu: &mut WindowsEmulator, window: &Shared<Window>, hwnd: u64, index: i32) -> u64 {
    match index {
        GWL_WNDPROC => get_window_procedure(emu, hwnd),
        GWL_STYLE => window.borrow().style,
        _ => {
            let longs = get_user32(emu).window_longs.get(&hwnd);
            longs.and_then(|longs| longs.get(&index)).copied().unwrap_or(0)
        }
    }
}

async fn run_dialog(co: &mut Coroutine, argv: &[u64]) -> Result<u64> {
    let &[hdlg, function, param] = argv else { unreachable!() };
    // No user input arrives, so the dialog ends when the procedure calls EndDialog
    // during WM_INITDIALOG, or else as if the user closed it
    co.guest_call(function, &[hdlg, u32defs::WM_INITDIALOG.into(), 0, param]).await;
    Ok(get_user32(co.emu()).dialog_results.remove(&hdlg).unwrap_or(IDCANCEL.into()))
}

/// Change the case of a buffer of `count` characters, and show its text as the argument `lpsz`.
fn change_buffer_case(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    lpsz: u64,
    count: u64,
    upper: bool,
) -> Result<()> {
    let width = ctx.get_char_width();
    let raw = emu.mem_read(lpsz, (count as usize).saturating_mul(width))?;
    ctx.arg("lpsz").set_display(api::decode_string(&raw, width)?.replace('\0', ""));
    api::mem_write(emu, lpsz, &map_char_case(&raw, width, upper))
}

/// Change the case of a string in place, or of the character that `lpsz` holds.
fn change_case(emu: &mut WindowsEmulator, ctx: &ApiContext, lpsz: u64, upper: bool) -> Result<u64> {
    let width = ctx.get_char_width();
    if lpsz <= 0xFFFF {
        if width == 1 && lpsz > 0xFF {
            return Ok(lpsz);
        }
        let value = map_char_case(&lpsz.to_le_bytes()[..width], width, upper);
        return Ok(value.iter().rev().fold(0, |value, byte| value << 8 | u64::from(*byte)));
    }
    let length = emu.mem_string_len(lpsz, width)?;
    let raw = emu.mem_read(lpsz, length * width)?;
    api::mem_write(emu, lpsz, &map_char_case(&raw, width, upper))?;
    Ok(lpsz)
}

pub struct User32;

#[speakeasy_macros::api_handler("user32")]
impl User32 {
    #[apihook("GetDesktopWindow", argc = 0)]
    fn GetDesktopWindow(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(get_handle(&get_desktop_window(emu)))
    }

    #[apihook("ShowWindow", argc = 2)]
    fn ShowWindow(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("CreateWindowStation", argc = 4)]
    fn CreateWindowStation(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(emu.handle_allocator.allocate_handle())
    }

    #[apihook("SetProcessWindowStation", argc = 1)]
    fn SetProcessWindowStation(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(argv[0] != 0)
    }

    #[apihook("GetDC", argc = 1)]
    fn GetDC(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(emu.sessman.get_device_context())
    }

    #[apihook("GetWindowDC", argc = 1)]
    fn GetWindowDC(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(emu.sessman.get_device_context())
    }

    #[apihook("RegisterClassEx", argc = 1)]
    fn RegisterClassEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let mut wclass = u32defs::WNDCLASSEX::new(emu.ptr_size);
        emu.mem_cast(&mut wclass, argv[0])?;
        let name = wclass.lpszClassName;
        register_window_class(emu, WndClass::WNDCLASSEX(wclass), name, ctx)
    }

    #[apihook("RegisterClass", argc = 1)]
    fn RegisterClass(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let mut wclass = u32defs::WNDCLASS::new(emu.ptr_size);
        emu.mem_cast(&mut wclass, argv[0])?;
        let name = wclass.lpszClassName;
        register_window_class(emu, WndClass::WNDCLASS(wclass), name, ctx)
    }

    #[apihook("UnregisterClass", argc = 2)]
    fn UnregisterClass(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("SetCursorPos", argc = 2)]
    fn SetCursorPos(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("CloseDesktop", argc = 1)]
    fn CloseDesktop(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("CloseWindowStation", argc = 1)]
    fn CloseWindowStation(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("GetThreadDesktop", argc = 1)]
    fn GetThreadDesktop(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("OpenWindowStation", argc = 3)]
    fn OpenWindowStation(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("ChangeWindowMessageFilter", argc = 2)]
    fn ChangeWindowMessageFilter(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        Ok(true)
    }

    #[apihook("UpdateWindow", argc = 1)]
    fn UpdateWindow(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hWnd] = argv else { unreachable!() };
        if get_valid_window(emu, hWnd)?.is_none() {
            return Ok(false);
        }
        let wndproc = get_window_procedure(emu, hWnd);
        if wndproc != 0 {
            api::setup_callback(emu, wndproc, &[hWnd, u32defs::WM_PAINT.into(), 0, 0])?;
        }
        Ok(true)
    }

    /// Add WM_QUIT to the end of the message queue of the thread.
    ///
    /// On Windows, GetMessage gives WM_QUIT after all posted messages, also after the messages that the thread posts after
    /// PostQuitMessage.
    #[apihook("PostQuitMessage", argc = 1)]
    fn PostQuitMessage(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[nExitCode] = argv else { unreachable!() };
        post_message(emu, &get_running_thread(emu)?, 0, u32defs::WM_QUIT.into(), nExitCode, 0);
        Ok(())
    }

    /// The emulator does not model the lifetime of windows, so the window and its timers stay.
    #[apihook("DestroyWindow", argc = 1)]
    fn DestroyWindow(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("DefWindowProc", argc = 4)]
    fn DefWindowProc(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[_hWnd, Msg, _wParam, _lParam] = argv else { unreachable!() };
        Ok(Msg == u64::from(u32defs::WM_NCCREATE))
    }

    #[apihook("CallWindowProc", argc = 5)]
    async fn CallWindowProc(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<u64> {
        let &[lpPrevWndFunc, hWnd, Msg, wParam, lParam] = &argv[..] else { unreachable!() };
        if lpPrevWndFunc == 0 {
            return Ok(0);
        }
        Ok(co.guest_call(lpPrevWndFunc, &[hWnd, Msg, wParam, lParam]).await)
    }

    #[apihook("CreateWindowEx", argc = 12)]
    fn CreateWindowEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<HandlerResult> {
        let cw = ctx.get_char_width();
        let &[
            _dwExStyle,
            lpClassName,
            lpWindowName,
            dwStyle,
            _X,
            _Y,
            _nWidth,
            _nHeight,
            hWndParent,
            _hMenu,
            _hInstance,
            _lpParam,
        ] = argv
        else {
            unreachable!()
        };
        let cn = if lpClassName > 0xFFFF {
            let name = emu.read_mem_string(lpClassName, cw, 0)?;
            ctx.arg("lpClassName").set_display(&name);
            Some(GuiKey::Name(name))
        } else {
            Some(lpClassName).filter(|atom| *atom != 0).map(GuiKey::Atom)
        };
        let mut wn = None;
        if lpWindowName != 0 {
            wn = Some(emu.read_mem_string(lpWindowName, cw, 0)?);
            ctx.arg("lpWindowName").set_display(&wn);
        }
        let thread_id = emu.get_current_thread().map_or(0, |thread| thread.borrow().id);
        let process_id = emu.get_current_process().map_or(0, |process| process.borrow().pid());
        let hnd = emu.sessman.create_window(Window {
            name: wn,
            class_name: cn.clone(),
            style: dwStyle,
            parent: hWndParent,
            thread_id,
            process_id,
            ..Default::default()
        });
        let cn = cn.filter(|name| *name != GuiKey::Name(String::new()));
        let wc = cn.and_then(|name| emu.sessman.get_window_class(&name));
        let wndproc = wc.map_or(0, |wc| wc.borrow().wclass.lpfnWndProc());
        if wndproc == 0 {
            return Ok(HandlerResult::Return(Some(hnd)));
        }
        Ok(HandlerResult::Call(HandlerFunctionCall {
            function: |mut co, argv, _ctx| {
                Box::pin(async move {
                    Ok(HandlerResult::Return(Some(send_create_messages(&mut co, &argv).await?)))
                })
            },
            argv: [&[hnd, wndproc], argv].concat(),
            ctx: ctx.clone(),
        }))
    }

    #[apihook("SetLayeredWindowAttributes", argc = 4)]
    fn SetLayeredWindowAttributes(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(1)
    }

    #[apihook("MessageBox", argc = 4)]
    fn MessageBox(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_hWnd, lpText, lpCaption, uType] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        if lpText != 0 {
            ctx.arg("lpText").set_display(emu.read_mem_string(lpText, cw, 0)?);
        }
        if lpCaption != 0 {
            ctx.arg("lpCaption").set_display(emu.read_mem_string(lpCaption, cw, 0)?);
        }
        // Dismiss the box with Cancel, or press the first button if it has no Cancel button
        Ok(match uType & MB_TYPEMASK {
            MB_OK => IDOK,
            MB_ABORTRETRYIGNORE => IDABORT,
            MB_YESNO => IDYES,
            _ => IDCANCEL,
        })
    }

    #[apihook("MessageBoxEx", argc = 5)]
    fn MessageBoxEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::MessageBox(emu, &argv[..4], ctx)
    }

    /// When cchBufferMax is 0, LoadStringW writes a pointer to the string resource, which has no terminator, into
    /// lpBuffer.
    #[apihook("LoadString", argc = 4)]
    fn LoadString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let &[hInstance, uID, lpBuffer, cchBufferMax] = argv else { unreachable!() };
        let cw = ctx.get_char_width();

        let pe = if hInstance == 0 {
            emu.modules.first().cloned()
        } else {
            emu.get_mod_from_addr(hInstance).filter(|pe| pe.borrow().base == hInstance)
        };
        let Some(pe) = pe else { return Ok(0) };

        let Some((address, s)) = find_string_resource_by_id(emu, &pe, uID)? else { return Ok(0) };
        if s.is_empty() {
            return Ok(0);
        }

        if cchBufferMax == 0 {
            if cw != 2 {
                return Ok(0);
            }
            api::write_ptr(emu, lpBuffer, address)?;
            ctx.arg("lpBuffer").set_display(&s);
            return Ok(get_length(&s));
        }

        let s = truncate(&s, cchBufferMax - 1);
        emu.write_mem_string(&s, lpBuffer, cw)?;
        ctx.arg("lpBuffer").set_display(&s);
        Ok(get_length(&s))
    }

    #[apihook("GetCursorPos", argc = 1)]
    fn GetCursorPos(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[lpPoint] = argv else { unreachable!() };
        if lpPoint == 0 {
            return Ok(false);
        }
        let mut pt = windef::POINT::new(emu.ptr_size);
        pt.x = SCREEN_WIDTH / 2;
        pt.y = SCREEN_HEIGHT / 2;
        api::mem_write(emu, lpPoint, &pt.get_bytes())?;
        Ok(true)
    }

    /// Point is passed by value: two stack slots on x86, one register on x64. argc = 2 covers the x86 layout.
    #[apihook("WindowFromPoint", argc = 2)]
    fn WindowFromPoint(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(get_handle(&get_desktop_window(emu)))
    }

    #[apihook("GetAsyncKeyState", argc = 1)]
    fn GetAsyncKeyState(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(get_synthetic_async_key_state(emu, argv[0]))
    }

    #[apihook("GetKeyboardType", argc = 1)]
    fn GetKeyboardType(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[nTypeFlag] = argv else { unreachable!() };
        Ok(match nTypeFlag {
            0 => 4,
            2 => 12,
            _ => 0,
        })
    }

    #[apihook("GetSystemMetrics", argc = 1)]
    fn GetSystemMetrics(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(get_value(SYSTEM_METRICS, argv[0]).unwrap_or(0))
    }

    #[apihook("LoadBitmap", argc = 2)]
    fn LoadBitmap(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_hInstance, lpBitmapName] = argv else { unreachable!() };
        api::read_res_identifier(emu, ctx, "lpBitmapName", ctx.get_char_width(), lpBitmapName)?;
        Ok(emu.handle_allocator.allocate_handle())
    }

    #[apihook("GetClientRect", argc = 2)]
    fn GetClientRect(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("RegisterWindowMessage", argc = 1)]
    fn RegisterWindowMessage(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let &[lpString] = argv else { unreachable!() };
        if lpString == 0 {
            return Ok(0);
        }
        let s = emu.read_mem_string(lpString, ctx.get_char_width(), 0)?;
        ctx.arg("lpString").set_display(&s);
        let messages = &mut get_user32(emu).window_messages;
        let next = 0xC000 + messages.len();
        Ok(*messages.entry(s.to_lowercase()).or_insert(next))
    }

    #[apihook("wsprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn wsprintf(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let cw = ctx.get_char_width();

        let args = emu.get_func_argv(arch::CALL_CONV_CDECL, 2)?;
        let (buf, fmt) = (args[0], args[1]);
        let fmt_str = emu.read_mem_string(fmt, cw, 0)?;
        let fmt_cnt = api::get_va_arg_count(emu, &fmt_str);

        let args = emu.get_func_argv(arch::CALL_CONV_CDECL, 2 + fmt_cnt)?;
        let fin = api::do_str_format(emu, &fmt_str, &args[2..], cw == 2)?;

        emu.write_mem_string(&fin, buf, cw)?;

        ctx.args.clear();
        ctx.args.append(&fin);
        ctx.args.append(&fmt_str);
        Ok(get_length(&fin))
    }

    /// Only posted messages are in the queue. PeekMessage does not give timer messages.
    #[apihook("PeekMessage", argc = 5)]
    fn PeekMessage(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[lpMsg, hWnd, wMsgFilterMin, wMsgFilterMax, wRemoveMsg] = argv else { unreachable!() };
        let remove = wRemoveMsg & u64::from(u32defs::PM_REMOVE) != 0;
        let Some(msg) = get_posted_message(emu, hWnd, wMsgFilterMin, wMsgFilterMax, remove)? else {
            return Ok(false);
        };
        if lpMsg != 0 {
            write_message(emu, lpMsg, &msg)?;
        }
        Ok(true)
    }

    /// The message goes to the queue of the thread that created the window.
    ///
    /// The emulator drops a message for HWND_BROADCAST, and for a window of a thread that does not run in the emulator.
    #[apihook("PostMessage", argc = 4)]
    fn PostMessage(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hWnd, Msg, wParam, lParam] = argv else { unreachable!() };
        if hWnd == 0 {
            post_message(emu, &get_running_thread(emu)?, hWnd, Msg, wParam, lParam);
            return Ok(true);
        }
        if let Some(window) = emu.sessman.get_window(hWnd) {
            let thread_id = window.borrow().thread_id;
            if let Some(thread) = get_thread(emu, thread_id.into()) {
                post_message(emu, &thread, hWnd, Msg, wParam, lParam);
            }
        } else if hWnd != u64::from(u32defs::HWND_BROADCAST) {
            emu.set_last_error(windefs::ERROR_INVALID_WINDOW_HANDLE)?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Each thread has a message queue, so the message goes to any thread that the emulator knows.
    ///
    /// On Windows, the call fails for a thread that has not called a user32 or gdi32 function.
    #[apihook("PostThreadMessage", argc = 4)]
    fn PostThreadMessage(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[idThread, Msg, wParam, lParam] = argv else { unreachable!() };
        let Some(thread) = get_thread(emu, idThread) else {
            emu.set_last_error(windefs::ERROR_INVALID_THREAD_ID)?;
            return Ok(false);
        };
        post_message(emu, &thread, 0, Msg, wParam, lParam);
        Ok(true)
    }

    #[apihook("SendMessage", argc = 4)]
    fn SendMessage(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i64> {
        let &[hWnd, Msg, wParam, lParam] = argv else { unreachable!() };
        if let Some(window) = emu.sessman.windows.get(&GuiKey::Atom(hWnd)).cloned() {
            let is_list_view = matches!(
                &window.borrow().class_name,
                Some(GuiKey::Name(name)) if name.to_lowercase() == "syslistview32"
            );
            if is_list_view
                && let Some(msg) = LIST_VIEW_COLUMN_MESSAGES.into_iter().find(|msg| u64::from(*msg) == Msg)
            {
                return send_list_view_column_message(emu, &window, msg, wParam, lParam);
            }
        }
        if let Some(wndproc) = get_user32(emu).wndprocs.get(&hWnd).copied() {
            emu.set_pc(wndproc);
        }
        Ok(0)
    }

    #[apihook("CallNextHookEx", argc = 4)]
    fn CallNextHookEx(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("SetWindowsHookEx", argc = 4)]
    fn SetWindowsHookEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[idHook, lpfn, _hmod, _dwThreadId] = argv else { unreachable!() };
        ctx.arg("idHook").set_display(decode(&WINDOWS_HOOK_ID::TABLE, idHook));
        let hnd = emu.handle_allocator.allocate_handle();
        get_user32(emu).window_hooks.insert(hnd, WindowHook { id: idHook, function: lpfn });
        Ok(hnd)
    }

    #[apihook("UnhookWindowsHookEx", argc = 1)]
    fn UnhookWindowsHookEx(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(get_user32(emu).window_hooks.shift_remove(&argv[0]).is_some())
    }

    #[apihook("MsgWaitForMultipleObjects", argc = 5)]
    fn MsgWaitForMultipleObjects(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(0)
    }

    /// When no posted message matches the filter, GetMessage gives a timer message or a synthetic keyboard event, and
    /// does not apply the filter to it. When no message is pending, GetMessage returns 0 and does not wait, so the
    /// message loop ends.
    #[apihook("GetMessage", argc = 4)]
    fn GetMessage(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[lpMsg, hWnd, wMsgFilterMin, wMsgFilterMax] = argv else { unreachable!() };

        let msg = match get_posted_message(emu, hWnd, wMsgFilterMin, wMsgFilterMax, true)? {
            Some(msg) => msg,
            None => {
                let state = get_user32(emu);
                if !state.timers.is_empty() {
                    let timer = state.timers[state.next_timer % state.timers.len()];
                    state.next_timer += 1;
                    ThreadMessage {
                        hwnd: timer.hwnd,
                        message: u32defs::WM_TIMER,
                        w_param: timer.id,
                        l_param: timer.function,
                    }
                } else {
                    let Some((wparam, vkey)) = emit_synthetic_keyboard_hook_event(emu)? else {
                        return Ok(false);
                    };
                    ThreadMessage { hwnd: hWnd, message: wparam, w_param: vkey.into(), l_param: 0 }
                }
            }
        };

        if lpMsg != 0 {
            write_message(emu, lpMsg, &msg)?;
        }
        Ok(msg.message != u32defs::WM_QUIT)
    }

    #[apihook("TranslateMessage", argc = 1)]
    fn TranslateMessage(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("DispatchMessage", argc = 1)]
    fn DispatchMessage(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let mut msg = u32defs::MSG::new(emu.ptr_size);
        emu.mem_cast(&mut msg, argv[0])?;

        if msg.message == u32defs::WM_TIMER && msg.lParam != 0 {
            api::setup_callback(
                emu,
                msg.lParam,
                &[msg.hwnd, msg.message.into(), msg.wParam, msg.time.into()],
            )?;
            return Ok(0);
        }
        let wndproc = get_window_procedure(emu, msg.hwnd);
        if wndproc != 0 {
            api::setup_callback(emu, wndproc, &[msg.hwnd, msg.message.into(), msg.wParam, msg.lParam])?;
        }
        Ok(0)
    }

    #[apihook("GetForegroundWindow", argc = 0)]
    fn GetForegroundWindow(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(get_program_manager_window(emu))
    }

    #[apihook("LoadCursor", argc = 2)]
    fn LoadCursor(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_hInstance, lpCursorName] = argv else { unreachable!() };
        api::read_res_identifier(emu, ctx, "lpCursorName", ctx.get_char_width(), lpCursorName)?;
        Ok(emu.handle_allocator.allocate_handle())
    }

    #[apihook("FindWindow", argc = 2)]
    fn FindWindow(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpClassName, lpWindowName] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        if lpClassName > 0xFFFF {
            ctx.arg("lpClassName").set_display(emu.read_mem_string(lpClassName, cw, 0)?);
        }
        if lpWindowName != 0 {
            ctx.arg("lpWindowName").set_display(emu.read_mem_string(lpWindowName, cw, 0)?);
        }
        Ok(0)
    }

    #[apihook("FindWindowEx", argc = 4)]
    fn FindWindowEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_hWndParent, _hWndChildAfter, lpszClass, lpszWindow] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        if lpszClass > 0xFFFF {
            ctx.arg("lpszClass").set_display(emu.read_mem_string(lpszClass, cw, 0)?);
        }
        if lpszWindow != 0 {
            ctx.arg("lpszWindow").set_display(emu.read_mem_string(lpszWindow, cw, 0)?);
        }
        Ok(0)
    }

    #[apihook("GetWindowText", argc = 3)]
    fn GetWindowText(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let &[_hWnd, lpString, nMaxCount] = argv else { unreachable!() };
        if lpString == 0 || !(1..=0x7FFF_FFFF).contains(&nMaxCount) {
            return Ok(0);
        }
        let win_text = truncate("speakeasy window", nMaxCount - 1);
        emu.write_mem_string(&win_text, lpString, ctx.get_char_width())?;
        Ok(win_text.len())
    }

    #[apihook("PaintDesktop", argc = 1)]
    fn PaintDesktop(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("wvsprintf", argc = 3)]
    fn wvsprintf(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let &[lpOutput, lpFmt, arglist] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let fmt_str = emu.read_mem_string(lpFmt, cw, 0)?;
        let fmt_cnt = api::get_va_arg_count(emu, &fmt_str);

        let vargs = api::va_args(emu, arglist, fmt_cnt)?;
        let fin = api::do_str_format(emu, &fmt_str, &vargs, cw == 2)?;
        emu.write_mem_string(&fin, lpOutput, cw)?;
        ctx.args.clear();
        ctx.args.append(&fin);
        ctx.args.append(&fmt_str);
        Ok(get_length(&fin))
    }

    #[apihook("ReleaseDC", argc = 2)]
    fn ReleaseDC(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[_hWnd, hDC] = argv else { unreachable!() };
        Ok(hDC == emu.sessman.get_device_context())
    }

    #[apihook("CharNext", argc = 1)]
    fn CharNext(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpsz] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        if lpsz != 0 && emu.mem_read(lpsz, cw)?.iter().any(|byte| *byte != 0) {
            return Ok(lpsz.wrapping_add(cw as u64));
        }
        Ok(lpsz)
    }

    /// Get the last character at or after lpszStart that starts before lpszCurrent, as Wine does.
    #[apihook("CharPrev", argc = 2)]
    fn CharPrev(_emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpszStart, lpszCurrent] = argv else { unreachable!() };
        let cw = ctx.get_char_width() as u64;
        if lpszStart >= lpszCurrent {
            return Ok(lpszStart);
        }
        Ok(lpszStart + (lpszCurrent - lpszStart - 1) / cw * cw)
    }

    #[apihook("EnumWindows", argc = 2)]
    async fn EnumWindows(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<u32> {
        let &[lpEnumFunc, lParam] = &argv[..] else { unreachable!() };
        for window in get_top_level_windows(co.emu()) {
            let handle = get_handle(&window);
            if co.guest_call(lpEnumFunc, &[handle, lParam]).await as u32 == 0 {
                return Ok(0);
            }
        }
        Ok(1)
    }

    /// Call lpEnumFunc only for the first descendant of hWndParent, or for the first top-level window if hWndParent is
    /// NULL.
    ///
    /// Malware uses EnumChildWindows to run its payload as the callback. As in Wine, return FALSE if there is no window or
    /// the call returns FALSE.
    #[apihook("EnumChildWindows", argc = 3)]
    async fn EnumChildWindows(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<bool> {
        let &[hWndParent, lpEnumFunc, lParam] = &argv[..] else { unreachable!() };
        let emu = co.emu();
        let windows = if hWndParent != 0 {
            let Some(parent) = get_valid_window(emu, hWndParent)? else { return Ok(false) };
            let mut windows = Vec::new();
            add_descendant_windows(emu, &parent, 0, &mut windows)?;
            windows
        } else {
            get_top_level_windows(emu)
        };
        let Some(window) = windows.first() else { return Ok(false) };
        let handle = get_handle(window);
        Ok(co.guest_call(lpEnumFunc, &[handle, lParam]).await as u32 != 0)
    }

    /// The windows that have the same parent are in the order of their creation, as in EnumWindows, because the emulator
    /// keeps no z-order. GW_ENABLEDPOPUP gives hWnd, as for a window that has no enabled popup.
    #[apihook("GetWindow", argc = 2)]
    fn GetWindow(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hWnd, uCmd] = argv else { unreachable!() };
        get_related_window(emu, hWnd, uCmd)
    }

    /// NULL hWnd gives the first window of EnumWindows.
    #[apihook("GetTopWindow", argc = 1)]
    fn GetTopWindow(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hWnd] = argv else { unreachable!() };
        let hWnd = if hWnd == 0 { get_handle(&get_desktop_window(emu)) } else { hWnd };
        get_related_window(emu, hWnd, u32defs::GW_CHILD.into())
    }

    #[apihook("GetSysColor", argc = 1)]
    fn GetSysColor(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(get_value(SYS_COLORS, argv[0]).unwrap_or(0))
    }

    #[apihook("GetParent", argc = 1)]
    fn GetParent(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let Some(window) = get_valid_window(emu, argv[0])? else { return Ok(0) };
        let window = window.borrow();
        Ok(if window.style & (WS_POPUP | WS_CHILD) != 0 { window.parent } else { 0 })
    }

    #[apihook("SetProp", argc = 3)]
    fn SetProp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[hWnd, lpString, hData] = argv else { unreachable!() };
        let key = get_prop_key(emu, lpString, ctx)?;
        let Some(window) = get_valid_window(emu, hWnd)? else { return Ok(false) };
        window.borrow_mut().props.insert(key, hData);
        Ok(true)
    }

    #[apihook("GetProp", argc = 2)]
    fn GetProp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hWnd, lpString] = argv else { unreachable!() };
        let key = get_prop_key(emu, lpString, ctx)?;
        let Some(window) = get_valid_window(emu, hWnd)? else { return Ok(0) };
        Ok(window.borrow().props.get(&key).copied().unwrap_or(0))
    }

    #[apihook("RemoveProp", argc = 2)]
    fn RemoveProp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hWnd, lpString] = argv else { unreachable!() };
        let key = get_prop_key(emu, lpString, ctx)?;
        let Some(window) = get_valid_window(emu, hWnd)? else { return Ok(0) };
        Ok(window.borrow_mut().props.shift_remove(&key).unwrap_or(0))
    }

    #[apihook("GetWindowThreadProcessId", argc = 2)]
    fn GetWindowThreadProcessId(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hWnd, lpdwProcessId] = argv else { unreachable!() };
        let desktop_window = get_desktop_window(emu);
        let window = if hWnd == get_handle(&desktop_window) {
            if desktop_window.borrow().thread_id == 0 {
                let process_id = get_pid_by_name(emu, "csrss");
                let mut window = desktop_window.borrow_mut();
                window.process_id = process_id;
                window.thread_id = emu.handle_allocator.allocate_kernel_object_id();
            }
            desktop_window
        } else {
            let Some(window) = get_valid_window(emu, hWnd)? else { return Ok(0) };
            let (process_id, thread_id) = {
                let window = window.borrow();
                (window.process_id, window.thread_id)
            };
            if process_id != 0 && thread_id == 0 {
                // The console window reports the first thread of the process that owns the console
                let owner = find_process(emu, |process| process.pid() == process_id);
                let thread = owner.and_then(|owner| owner.borrow().threads.first().cloned());
                if let Some(thread) = thread {
                    window.borrow_mut().thread_id = thread.borrow().tid;
                }
            }
            window
        };
        let (process_id, thread_id) = {
            let window = window.borrow();
            (window.process_id, window.thread_id)
        };
        if lpdwProcessId != 0 {
            api::write_dword(emu, lpdwProcessId, process_id)?;
        }
        Ok(thread_id)
    }

    #[apihook("GetSysColorBrush", argc = 1)]
    fn GetSysColorBrush(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("GetWindowLong", argc = 2)]
    fn GetWindowLong(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hWnd, nIndex] = argv else { unreachable!() };
        let Some(window) = get_valid_window(emu, hWnd)? else { return Ok(0) };
        Ok(get_window_long(emu, &window, hWnd, nIndex as i32))
    }

    #[apihook("GetWindowLongPtr", argc = 2)]
    fn GetWindowLongPtr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::GetWindowLong(emu, argv, ctx)
    }

    #[apihook("SetWindowLong", argc = 3)]
    fn SetWindowLong(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hWnd, nIndex, dwNewLong] = argv else { unreachable!() };
        let Some(window) = get_valid_window(emu, hWnd)? else { return Ok(0) };
        let index = nIndex as i32;
        let rv = get_window_long(emu, &window, hWnd, index);
        match index {
            GWL_WNDPROC => {
                get_user32(emu).wndprocs.insert(hWnd, dwNewLong);
            }
            GWL_STYLE => window.borrow_mut().style = dwNewLong,
            _ => {
                get_user32(emu).window_longs.entry(hWnd).or_default().insert(index, dwNewLong);
            }
        }
        Ok(rv)
    }

    #[apihook("SetWindowLongPtr", argc = 3)]
    fn SetWindowLongPtr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::SetWindowLong(emu, argv, ctx)
    }

    #[apihook("DialogBoxParam", argc = 5)]
    fn DialogBoxParam(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<HandlerResult> {
        let &[_hInstance, lpTemplateName, _hWndParent, lpDialogFunc, dwInitParam] = argv else {
            unreachable!()
        };
        api::read_res_identifier(emu, ctx, "lpTemplateName", ctx.get_char_width(), lpTemplateName)?;
        if lpDialogFunc == 0 {
            return Ok(HandlerResult::Return(Some(IDCANCEL.into())));
        }
        Ok(HandlerResult::Call(HandlerFunctionCall {
            function: |mut co, argv, _ctx| {
                Box::pin(async move { Ok(HandlerResult::Return(Some(run_dialog(&mut co, &argv).await?))) })
            },
            argv: vec![new_window_handle(emu), lpDialogFunc, dwInitParam],
            ctx: ctx.clone(),
        }))
    }

    #[apihook("EndDialog", argc = 2)]
    fn EndDialog(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hDlg, nResult] = argv else { unreachable!() };
        get_user32(emu).dialog_results.insert(hDlg, nResult);
        Ok(1)
    }

    #[apihook("CreateDialogIndirectParam", argc = 5)]
    fn CreateDialogIndirectParam(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_hInstance, _lpTemplate, _hWndParent, lpDialogFunc, dwInitParam] = argv else { unreachable!() };
        let hdlg = new_window_handle(emu);
        api::setup_callback(emu, lpDialogFunc, &[hdlg, u32defs::WM_INITDIALOG.into(), 0, dwInitParam])?;
        Ok(hdlg)
    }

    #[apihook("GetMenuInfo", argc = 2)]
    fn GetMenuInfo(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("GetProcessWindowStation", argc = 0)]
    fn GetProcessWindowStation(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(emu.sessman.get_current_station().borrow().get_handle())
    }

    #[apihook("LoadAccelerators", argc = 2)]
    fn LoadAccelerators(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_hInstance, lpTableName] = argv else { unreachable!() };
        api::read_res_identifier(emu, ctx, "lpTableName", ctx.get_char_width(), lpTableName)?;
        Ok(emu.handle_allocator.allocate_handle())
    }

    #[apihook("IsWindowVisible", argc = 1)]
    fn IsWindowVisible(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("BeginPaint", argc = 2)]
    fn BeginPaint(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(emu.handle_allocator.allocate_handle())
    }

    #[apihook("LookupIconIdFromDirectory", argc = 2)]
    fn LookupIconIdFromDirectory(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(1)
    }

    #[apihook("GetActiveWindow", argc = 0)]
    fn GetActiveWindow(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(new_window_handle(emu))
    }

    #[apihook("GetLastActivePopup", argc = 1)]
    fn GetLastActivePopup(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(new_window_handle(emu))
    }

    #[apihook("GetUserObjectInformation", argc = 5)]
    fn GetUserObjectInformation(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[_hObj, nIndex, pvInfo, _nLength, _lpnLengthNeeded] = argv else { unreachable!() };
        if nIndex == UOI_FLAGS && pvInfo != 0 {
            let mut uoi = u32defs::USEROBJECTFLAGS::new(emu.ptr_size);
            uoi.fInherit = 1;
            uoi.dwFlags = 1;
            api::mem_write(emu, pvInfo, &uoi.get_bytes())?;
        }
        Ok(true)
    }

    #[apihook("LoadIcon", argc = 2)]
    fn LoadIcon(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[_hInstance, lpIconName] = argv else { unreachable!() };
        api::read_res_identifier(emu, ctx, "lpIconName", ctx.get_char_width(), lpIconName)?;
        Ok(matches!(
            lpIconName,
            IDI_APPLICATION
                | IDI_ASTERISK
                | IDI_ERROR
                | IDI_EXCLAMATION
                | IDI_QUESTION
                | IDI_SHIELD
                | IDI_WINLOGO
        ))
    }

    #[apihook("GetRawInputDeviceList", argc = 3)]
    fn GetRawInputDeviceList(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[pRawInputDeviceList, puiNumDevices, _cbSize] = argv else { unreachable!() };
        let types =
            [u32defs::RIM_TYPEKEYBOARD, u32defs::RIM_TYPEMOUSE, u32defs::RIM_TYPEHID, u32defs::RIM_TYPEHID];
        let num_devices = types.len() as u32;
        if pRawInputDeviceList == 0 {
            api::write_dword(emu, puiNumDevices, num_devices)?;
            return Ok(0);
        }

        if emu.read_u32(puiNumDevices)? < num_devices {
            api::write_dword(emu, puiNumDevices, num_devices)?;
            emu.set_last_error(windefs::ERROR_INSUFFICIENT_BUFFER)?;
            return Ok(u32::MAX);
        }

        let ptr_size = emu.ptr_size;
        for (i, dev_type) in types.into_iter().enumerate() {
            let hnd = emu.handle_allocator.allocate_handle();
            let mut entry = hnd.to_le_bytes()[..ptr_size].to_vec();
            entry.extend_from_slice(&u64::from(dev_type).to_le_bytes()[..ptr_size]);
            api::mem_write(emu, pRawInputDeviceList.wrapping_add((i * 2 * ptr_size) as u64), &entry)?;
        }
        Ok(num_devices)
    }

    #[apihook("GetNextDlgTabItem", argc = 3)]
    fn GetNextDlgTabItem(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("GetCaretPos", argc = 1)]
    fn GetCaretPos(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let point = windef::POINT::new(emu.ptr_size);
        api::mem_write(emu, argv[0], &point.get_bytes())?;
        Ok(1)
    }

    /// The structure keeps its contents.
    #[apihook("GetMonitorInfo", argc = 2)]
    fn GetMonitorInfo(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_hMonitor, lpmi] = argv else { unreachable!() };
        let mut mi = windef::MONITORINFO::new(emu.ptr_size);
        emu.mem_cast(&mut mi, lpmi)?;
        api::mem_write(emu, lpmi, &mi.get_bytes())?;
        Ok(1)
    }

    #[apihook("EndPaint", argc = 2)]
    fn EndPaint(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("GetDlgCtrlID", argc = 1)]
    fn GetDlgCtrlID(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("GetUpdateRect", argc = 3)]
    fn GetUpdateRect(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("GetAltTabInfo", argc = 5)]
    fn GetAltTabInfo(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("GetUpdateRgn", argc = 3)]
    fn GetUpdateRgn(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("FlashWindow", argc = 2)]
    fn FlashWindow(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("IsClipboardFormatAvailable", argc = 1)]
    fn IsClipboardFormatAvailable(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(0)
    }

    #[apihook("GetClipboardData", argc = 1)]
    fn GetClipboardData(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("IsWindow", argc = 1)]
    fn IsWindow(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("EnableWindow", argc = 2)]
    fn EnableWindow(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(false)
    }

    #[apihook("CharLowerBuff", argc = 2)]
    fn CharLowerBuff(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpsz, cchLength] = argv else { unreachable!() };
        if cchLength != 0 {
            change_buffer_case(emu, ctx, lpsz, cchLength, false)?;
        }
        Ok(cchLength)
    }

    #[apihook("CharUpperBuff", argc = 2)]
    fn CharUpperBuff(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpsz, cchLength] = argv else { unreachable!() };
        if cchLength != 0 {
            change_buffer_case(emu, ctx, lpsz, cchLength, true)?;
        }
        Ok(cchLength)
    }

    #[apihook("CharLower", argc = 1)]
    fn CharLower(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        change_case(emu, ctx, argv[0], false)
    }

    #[apihook("CharUpper", argc = 1)]
    fn CharUpper(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        change_case(emu, ctx, argv[0], true)
    }

    #[apihook("SetTimer", argc = 4)]
    fn SetTimer(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hWnd, nIDEvent, _uElapse, lpTimerFunc] = argv else { unreachable!() };
        if hWnd != 0 {
            let timers = &mut get_user32(emu).timers;
            timers.retain(|timer| (timer.hwnd, timer.id) != (hWnd, nIDEvent));
            timers.push(Timer { hwnd: hWnd, id: nIDEvent, function: lpTimerFunc });
            return Ok(nIDEvent);
        }
        let tid = emu.handle_allocator.allocate_handle();
        get_user32(emu).timers.push(Timer { hwnd: 0, id: tid, function: lpTimerFunc });
        Ok(tid)
    }

    #[apihook("KillTimer", argc = 2)]
    fn KillTimer(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hWnd, uIDEvent] = argv else { unreachable!() };
        get_user32(emu).timers.retain(|timer| (timer.hwnd, timer.id) != (hWnd, uIDEvent));
        Ok(true)
    }

    #[apihook("OpenDesktop", argc = 4)]
    fn OpenDesktop(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let desktop = emu.read_mem_string(argv[0], ctx.get_char_width(), 0)?;
        ctx.arg("lpszDesktop").set_display(desktop);
        Ok(emu.handle_allocator.allocate_handle())
    }

    #[apihook("SetThreadDesktop", argc = 1)]
    fn SetThreadDesktop(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("GetKeyboardLayoutList", argc = 2)]
    fn GetKeyboardLayoutList(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[nBuff, lpList] = argv else { unreachable!() };
        if nBuff != 0 {
            // English - United States
            api::write_ptr(emu, lpList, 0x0409_0409)?;
        }
        Ok(1)
    }

    #[apihook("GetKBCodePage", argc = 0)]
    fn GetKBCodePage(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        // OEM United States
        Ok(437)
    }

    #[apihook("GetClipboardViewer", argc = 0)]
    fn GetClipboardViewer(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(get_handle(&get_desktop_window(emu)))
    }

    #[apihook("GetClipboardOwner", argc = 0)]
    fn GetClipboardOwner(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(get_handle(&get_desktop_window(emu)))
    }

    #[apihook("GetMenuCheckMarkDimensions", argc = 0)]
    fn GetMenuCheckMarkDimensions(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(983_055)
    }

    #[apihook("GetOpenClipboardWindow", argc = 0)]
    fn GetOpenClipboardWindow(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(get_handle(&get_desktop_window(emu)))
    }

    #[apihook("GetFocus", argc = 0)]
    fn GetFocus(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(get_handle(&get_desktop_window(emu)))
    }

    #[apihook("GetCursor", argc = 0)]
    fn GetCursor(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(get_handle(&get_desktop_window(emu)))
    }

    #[apihook("GetClipboardSequenceNumber", argc = 0)]
    fn GetClipboardSequenceNumber(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(295)
    }

    #[apihook("GetCaretBlinkTime", argc = 0)]
    fn GetCaretBlinkTime(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(530)
    }

    #[apihook("GetDoubleClickTime", argc = 0)]
    fn GetDoubleClickTime(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(500)
    }

    #[apihook("RegisterClipboardFormatA", argc = 1)]
    fn RegisterClipboardFormatA(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        // Clipboard format IDs start at 0xC000 for custom formats
        Ok(0xC000)
    }

    /// Return success without a write to pvParam.
    #[apihook("SystemParametersInfoA", argc = 4)]
    fn SystemParametersInfoA(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("GetKeyboardLayout", argc = 1)]
    fn GetKeyboardLayout(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0x0409_0409)
    }

    /// The emulator has one monitor of the screen size, and a DC covers the whole screen. As in Wine, lpfnEnum gets the
    /// part of the monitor in lprcClip, and the handler does not call lpfnEnum if that part is empty.
    #[apihook("EnumDisplayMonitors", argc = 4)]
    async fn EnumDisplayMonitors(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<bool> {
        let &[hdc, lprcClip, lpfnEnum, dwData] = &argv[..] else { unreachable!() };
        let emu = co.emu();
        let mut rect = windef::RECT::new(emu.ptr_size);
        rect.right = SCREEN_WIDTH as i32;
        rect.bottom = SCREEN_HEIGHT as i32;
        if lprcClip != 0 {
            let mut clip = windef::RECT::new(emu.ptr_size);
            emu.mem_cast(&mut clip, lprcClip)?;
            rect.left = rect.left.max(clip.left);
            rect.top = rect.top.max(clip.top);
            rect.right = rect.right.min(clip.right);
            rect.bottom = rect.bottom.min(clip.bottom);
            if rect.left >= rect.right || rect.top >= rect.bottom {
                return Ok(true);
            }
        }
        let lprcMonitor = emu.mem_alloc(rect.sizeof() as u64, "api.enum_display_monitors.rect")?;
        api::mem_write(emu, lprcMonitor, &rect.get_bytes())?;
        let _memory = co.free_on_exit(&[lprcMonitor]);
        let rv = co.guest_call(lpfnEnum, &[PRIMARY_MONITOR, hdc, lprcMonitor, dwData]).await as u32;
        Ok(rv != 0)
    }

    /// Older callers set cb to the size of the struct without DeviceID and DeviceKey, so the handler writes only cb
    /// bytes.
    #[apihook("EnumDisplayDevices", argc = 4)]
    fn EnumDisplayDevices(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpDevice, iDevNum, lpDisplayDevice, _dwFlags] = argv else { unreachable!() };

        let cw = ctx.get_char_width();
        let parent =
            if lpDevice != 0 { Some(emu.read_mem_string(lpDevice, cw, 0)?.to_uppercase()) } else { None };
        if iDevNum != 0 || lpDisplayDevice == 0 {
            return Ok(false);
        }
        let Some(device) = get_value(DISPLAY_DEVICES, parent.as_deref()) else { return Ok(false) };

        let mut dd = u32defs::DISPLAY_DEVICE::new(emu.ptr_size, cw);
        let cb = emu.read_u32(lpDisplayDevice)?;
        if (cb as usize) < dd.offset_of("DeviceID") {
            return Ok(false);
        }

        dd.cb = cb;
        overwrite(&mut dd.DeviceName, &api::encode_string(device.name, cw)?);
        overwrite(&mut dd.DeviceString, &api::encode_string(device.string, cw)?);
        dd.StateFlags = device.state_flags;
        overwrite(&mut dd.DeviceID, &api::encode_string(device.id, cw)?);
        overwrite(&mut dd.DeviceKey, &api::encode_string(device.key, cw)?);
        let data = dd.get_bytes();
        api::mem_write(emu, lpDisplayDevice, &data[..data.len().min(cb as usize)])?;
        Ok(true)
    }

    #[apihook("OemToCharA", argc = 2)]
    fn OemToCharA(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[pSrc, pDst] = argv else { unreachable!() };
        if pSrc != 0 && pDst != 0 {
            let length = emu.mem_string_len(pSrc, 1)? + 1;
            emu.mem_copy(pDst, pSrc, length)?;
        }
        Ok(1)
    }

    #[apihook("CharPrevW", argc = 2)]
    fn CharPrevW(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[lpszStart, lpszCurrent] = argv else { unreachable!() };
        if lpszStart != 0 && lpszCurrent > lpszStart {
            return Ok(lpszCurrent - 2);
        }
        Ok(lpszStart)
    }
}
