use crate::emu_struct;

emu_struct! {
    pub struct POINT {
        x: u32,
        y: u32,
    }

    pub struct RECT {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    pub struct MONITORINFO {
        cbSize: u32,
        rcMonitor: RECT,
        rcWORK: RECT,
        dwFlags: u32,
    }
}
