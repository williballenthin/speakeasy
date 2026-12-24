use crate::{
    emu_struct,
    emu_struct::{Array, Ptr},
};

pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_SYSKEYDOWN: u32 = 0x0104;
pub const WM_TIMER: u32 = 0x0113;

pub const PM_REMOVE: u32 = 0x1;

pub const HWND_BROADCAST: u32 = 0xffff;

pub const WM_CREATE: u32 = 0x01;
pub const WM_PAINT: u32 = 0x0f;
pub const WM_QUIT: u32 = 0x12;
pub const WM_NCCREATE: u32 = 0x81;

pub const WM_INITDIALOG: u32 = 0x0110;

pub const GW_HWNDFIRST: u32 = 0;
pub const GW_HWNDLAST: u32 = 1;
pub const GW_HWNDNEXT: u32 = 2;
pub const GW_HWNDPREV: u32 = 3;
pub const GW_OWNER: u32 = 4;
pub const GW_CHILD: u32 = 5;
pub const GW_ENABLEDPOPUP: u32 = 6;

pub const LVM_GETCOLUMNA: u32 = 0x1019;
pub const LVM_INSERTCOLUMNA: u32 = 0x101b;
pub const LVM_DELETECOLUMN: u32 = 0x101c;
pub const LVM_GETCOLUMNWIDTH: u32 = 0x101d;
pub const LVM_SETCOLUMNWIDTH: u32 = 0x101e;
pub const LVM_GETCOLUMNW: u32 = 0x105f;
pub const LVM_INSERTCOLUMNW: u32 = 0x1061;

pub const LVCF_FMT: u32 = 0x1;
pub const LVCF_WIDTH: u32 = 0x2;
pub const LVCF_TEXT: u32 = 0x4;
pub const LVCF_SUBITEM: u32 = 0x8;

pub const RIM_TYPEMOUSE: u32 = 0;
pub const RIM_TYPEKEYBOARD: u32 = 1;
pub const RIM_TYPEHID: u32 = 2;

pub const DISPLAY_DEVICE_ATTACHED_TO_DESKTOP: u32 = 0x1;
pub const DISPLAY_DEVICE_PRIMARY_DEVICE: u32 = 0x4;
pub const DISPLAY_DEVICE_ACTIVE: u32 = 0x1;
pub const DISPLAY_DEVICE_ATTACHED: u32 = 0x2;

emu_struct! {
    /// `width` is the size of a character: 1 for DISPLAY_DEVICEA, 2 for DISPLAY_DEVICEW.
    pub struct DISPLAY_DEVICE(width: usize) {
        cb: u32,
        DeviceName: Array<u8> = 32 * width,
        DeviceString: Array<u8> = 128 * width,
        StateFlags: u32,
        DeviceID: Array<u8> = 128 * width,
        DeviceKey: Array<u8> = 128 * width,
    }

    pub struct MSG {
        hwnd: Ptr,
        message: u32,
        wParam: Ptr,
        lParam: Ptr,
        time: u32,
        pt_x: i32,
        pt_y: i32,
    }

    pub struct CREATESTRUCT {
        lpCreateParams: Ptr,
        hInstance: Ptr,
        hMenu: Ptr,
        hwndParent: Ptr,
        cy: i32,
        cx: i32,
        y: i32,
        x: i32,
        style: u32,
        lpszName: Ptr,
        lpszClass: Ptr,
        dwExStyle: u32,
    }

    pub struct LVCOLUMN {
        mask: u32,
        fmt: i32,
        cx: i32,
        pszText: Ptr,
        cchTextMax: i32,
        iSubItem: i32,
        iImage: i32,
        iOrder: i32,
        cxMin: i32,
        cxDefault: i32,
        cxIdeal: i32,
    }

    pub struct KBDLLHOOKSTRUCT {
        vkCode: u32,
        scanCode: u32,
        flags: u32,
        time: u32,
        dwExtraInfo: Ptr,
    }

    pub struct USEROBJECTFLAGS {
        fInherit: u32,
        fReserved: u32,
        dwFlags: u32,
    }

    pub struct WNDCLASS {
        style: u32,
        lpfnWndProc: Ptr,
        cbClsExtra: u32,
        cbWndExtra: u32,
        hInstance: Ptr,
        hIcon: Ptr,
        hCursor: Ptr,
        hbrBackground: Ptr,
        lpszMenuName: Ptr,
        lpszClassName: Ptr,
    }

    pub struct WNDCLASSEX {
        cbSize: u32,
        style: u32,
        lpfnWndProc: Ptr,
        cbClsExtra: u32,
        cbWndExtra: u32,
        hInstance: Ptr,
        hIcon: Ptr,
        hCursor: Ptr,
        hbrBackground: Ptr,
        lpszMenuName: Ptr,
        lpszClassName: Ptr,
        hIconSm: Ptr,
    }
}
