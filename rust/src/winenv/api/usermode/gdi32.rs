//! The API handlers of gdi32.dll.
use std::collections::{HashMap, HashSet};

use crate::{
    bail,
    emu_struct::{EmuStruct, overwrite},
    errors::Result,
    windows::{guest_callbacks::Coroutine, winemu::WindowsEmulator},
    winenv::{
        api::{
            api::{self, ApiContext},
            state::{ModuleState, get_state},
        },
        defs::{lookup::get_value, nt::ddk, windows::gdi32 as gdidefs},
    },
};

const MAX_DIB_SIZE: i128 = 0x800_0000;

const SYSTEM_FONT: u64 = 13;
const DC_PEN: u64 = 19;
const STOCK_OBJECT_BASE: u64 = 0x0190_0010;

const DEVICE_CAPS: &[(u64, i32)] = &[
    (0, 0x4000),
    (2, 1),
    (4, 527),
    (6, 296),
    (8, 1920),
    (10, 1080),
    (12, 32),
    (14, 1),
    (24, -1),
    (88, 96),
    (90, 96),
    (104, 32),
    (116, 60),
    (117, 1920),
    (118, 1080),
];

/// The fonts that the font enumeration APIs give, with their LOGFONT lfPitchAndFamily. Each is a TrueType font of the
/// ANSI character set.
const FONTS: [(&str, u32); 3] = [
    ("Arial", gdidefs::VARIABLE_PITCH | gdidefs::FF_SWISS),
    ("Courier New", gdidefs::FIXED_PITCH | gdidefs::FF_MODERN),
    ("Times New Roman", gdidefs::VARIABLE_PITCH | gdidefs::FF_ROMAN),
];

#[derive(Default)]
struct Gdi32State {
    selected: HashMap<u64, u64>,
    handles: HashSet<u64>,
    dcs: HashSet<u64>,
}

impl ModuleState for Gdi32State {
    fn new(_emu: &WindowsEmulator) -> Self {
        Self::default()
    }
}

fn get_gdi32(emu: &mut WindowsEmulator) -> &mut Gdi32State {
    get_state(emu)
}

fn new_handle(emu: &mut WindowsEmulator) -> u64 {
    let hnd = emu.handle_allocator.allocate_handle();
    get_gdi32(emu).handles.insert(hnd);
    hnd
}

/// Test whether gdi32 gave a handle: from `new_handle` or a stock object.
///
/// SelectObject gives the stock SYSTEM_FONT without a GetStockObject call, so the check accepts each handle in the stock
/// object range.
fn is_gdi_object(emu: &mut WindowsEmulator, hnd: u64) -> bool {
    (STOCK_OBJECT_BASE..=STOCK_OBJECT_BASE + DC_PEN).contains(&hnd) || get_gdi32(emu).handles.contains(&hnd)
}

/// Call `proc` only for the first font of `FONTS` that has the face name and the character set.
///
/// Malware uses the font enumeration APIs to run its payload as the callback. An empty face name and DEFAULT_CHARSET
/// select each font. The LOGFONT and TEXTMETRIC are valid only during the call. Return the result of the call, or 1
/// without a call.
async fn enum_fonts(
    co: &mut Coroutine,
    width: usize,
    face_name: &str,
    charset: u32,
    proc: u64,
    lparam: u64,
) -> Result<u32> {
    if ![gdidefs::DEFAULT_CHARSET, gdidefs::ANSI_CHARSET].contains(&charset) {
        return Ok(1);
    }
    let face_name = face_name.to_lowercase();
    let font = FONTS.iter().find(|(name, _)| face_name.is_empty() || face_name == name.to_lowercase());
    let Some((name, pitch_and_family)) = font else { return Ok(1) };
    let emu = co.emu();
    let mut lf = gdidefs::ENUMLOGFONTEX::new(emu.ptr_size, width);
    lf.lfWeight = gdidefs::FW_NORMAL as i32;
    lf.lfCharSet = gdidefs::ANSI_CHARSET as u8;
    lf.lfOutPrecision = gdidefs::OUT_STROKE_PRECIS as u8;
    lf.lfClipPrecision = gdidefs::CLIP_STROKE_PRECIS as u8;
    lf.lfQuality = gdidefs::DRAFT_QUALITY as u8;
    lf.lfPitchAndFamily = *pitch_and_family as u8;
    overwrite(&mut lf.lfFaceName, &api::encode_string(name, width)?);
    overwrite(&mut lf.elfFullName, &api::encode_string(name, width)?);
    overwrite(&mut lf.elfStyle, &api::encode_string("Regular", width)?);
    overwrite(&mut lf.elfScript, &api::encode_string("Western", width)?);
    let mut tm = gdidefs::NEWTEXTMETRICEX::new(emu.ptr_size, width);
    tm.tmWeight = gdidefs::FW_NORMAL as i32;
    tm.tmCharSet = gdidefs::ANSI_CHARSET as u8;
    let fixed_pitch =
        if pitch_and_family & gdidefs::VARIABLE_PITCH != 0 { gdidefs::TMPF_FIXED_PITCH } else { 0 };
    tm.tmPitchAndFamily =
        (pitch_and_family & 0xF0 | gdidefs::TMPF_TRUETYPE | gdidefs::TMPF_VECTOR | fixed_pitch) as u8;
    tm.ntmFlags = gdidefs::NTM_REGULAR;
    let lf_addr = emu.mem_alloc(lf.sizeof() as u64, "api.enum_fonts.logfont")?;
    let tm_addr = emu.mem_alloc(tm.sizeof() as u64, "api.enum_fonts.textmetric")?;
    api::mem_write(emu, lf_addr, &lf.get_bytes())?;
    api::mem_write(emu, tm_addr, &tm.get_bytes())?;
    let _memory = co.free_on_exit(&[lf_addr, tm_addr]);
    let rv = co.guest_call(proc, &[lf_addr, tm_addr, gdidefs::TRUETYPE_FONTTYPE.into(), lparam]).await;
    Ok(rv as u32)
}

/// Read the face name of EnumFonts and EnumFontFamilies. NULL selects each font.
fn read_face_name(emu: &mut WindowsEmulator, address: u64, width: usize) -> Result<String> {
    if address == 0 { Ok(String::new()) } else { emu.read_mem_string(address, width, 0) }
}

pub struct GDI32;

#[speakeasy_macros::api_handler("gdi32")]
impl GDI32 {
    #[apihook("CreateBitmap", argc = 5)]
    fn CreateBitmap(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(new_handle(emu))
    }

    #[apihook("MoveToEx", argc = 4)]
    fn MoveToEx(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("LineTo", argc = 3)]
    fn LineTo(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("GetStockObject", argc = 1)]
    fn GetStockObject(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[i] = argv else { unreachable!() };
        Ok(if i <= DC_PEN { STOCK_OBJECT_BASE + i } else { 0 })
    }

    #[apihook("GetMapMode", argc = 1)]
    fn GetMapMode(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("GetDeviceCaps", argc = 2)]
    fn GetDeviceCaps(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_hdc, index] = argv else { unreachable!() };
        Ok(get_value(DEVICE_CAPS, index).unwrap_or(0) as u32)
    }

    #[apihook("GdiSetBatchLimit", argc = 1)]
    fn GdiSetBatchLimit(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("MaskBlt", argc = 12)]
    fn MaskBlt(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("BitBlt", argc = 9)]
    fn BitBlt(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("DeleteDC", argc = 1)]
    fn DeleteDC(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("SelectObject", argc = 2)]
    fn SelectObject(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hdc, h] = argv else { unreachable!() };
        if h == 0 {
            return Ok(0);
        }
        Ok(get_gdi32(emu).selected.insert(hdc, h).unwrap_or(STOCK_OBJECT_BASE + SYSTEM_FONT))
    }

    #[apihook("DeleteObject", argc = 1)]
    fn DeleteObject(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("CreateCompatibleBitmap", argc = 3)]
    fn CreateCompatibleBitmap(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("CreateCompatibleDC", argc = 1)]
    fn CreateCompatibleDC(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let hdc = new_handle(emu);
        get_gdi32(emu).dcs.insert(hdc);
        Ok(hdc)
    }

    #[apihook("GetDIBits", argc = 7)]
    fn GetDIBits(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("CreateDIBSection", argc = 6)]
    fn CreateDIBSection(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_hdc, pbmi, _usage, ppvBits, _hSection, _offset] = argv else { unreachable!() };
        let header: [u8; 12] = emu.mem_read_array(pbmi.wrapping_add(4))?;
        let width = i32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let height = i32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        let bit_count = u16::from_le_bytes([header[10], header[11]]);
        let mut bits = 0;
        let mut hbm = 0;
        let row_size = (i128::from(width) * i128::from(bit_count) + 31).div_euclid(32) * 4;
        let size = row_size * i128::from(height.unsigned_abs());
        if width > 0 && height != 0 && matches!(bit_count, 1 | 4 | 8 | 16 | 24 | 32) && size <= MAX_DIB_SIZE {
            bits = emu.mem_alloc(size as u64, "api.gdi32.CreateDIBSection")?;
            hbm = new_handle(emu);
        }
        if ppvBits != 0 {
            api::write_ptr(emu, ppvBits, bits)?;
        }
        Ok(hbm)
    }

    #[apihook("CreateDCA", argc = 4)]
    fn CreateDCA(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("GetTextCharacterExtra", argc = 1)]
    fn GetTextCharacterExtra(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0x800_0000)
    }

    #[apihook("StretchBlt", argc = 11)]
    fn StretchBlt(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("CreateFontIndirectA", argc = 1)]
    fn CreateFontIndirectA(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(if argv[0] == 0 { 0 } else { new_handle(emu) })
    }

    /// GetObject supports bitmaps, brushes, fonts, palettes and pens, but not device contexts.
    ///
    /// The handler does not keep the object structures, so it writes zeros in their place.
    #[apihook("GetObjectA", argc = 3)]
    fn GetObjectA(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[h, c, pv] = argv else { unreachable!() };
        if !is_gdi_object(emu, h) || get_gdi32(emu).dcs.contains(&h) {
            return Ok(0);
        }
        if pv != 0 && c != 0 {
            if c > u32::MAX.into() {
                bail!(Value, "cannot fit 'int' into an index-sized integer");
            }
            emu.mem_write(pv, &vec![0; c as usize])?;
        }
        Ok(c)
    }

    /// There are no display adapters: NumAdapters is 0, and pAdapters does not change.
    #[apihook("D3DKMTEnumAdapters2", argc = 1)]
    fn D3DKMTEnumAdapters2(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[unnamedParam1] = argv else { unreachable!() };
        if unnamedParam1 != 0 {
            api::write_dword(emu, unnamedParam1, 0)?;
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("D3DKMTEnumAdapters", argc = 1)]
    fn D3DKMTEnumAdapters(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::D3DKMTEnumAdapters2(emu, argv, ctx)
    }

    #[apihook("D3DKMTCloseAdapter", argc = 1)]
    fn D3DKMTCloseAdapter(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("D3DKMTQueryAdapterInfo", argc = 1)]
    fn D3DKMTQueryAdapterInfo(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_INVALID_PARAMETER)
    }

    /// Report success without a change of the path.
    #[apihook("WidenPath", argc = 1)]
    fn WidenPath(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    /// Call lpProc only for the start point of the line. A line without points calls nothing.
    ///
    /// Windows calls lpProc for each point of the line except the end point. Malware uses LineDDA to run its payload as
    /// the callback.
    #[apihook("LineDDA", argc = 6)]
    async fn LineDDA(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<u32> {
        let &[xStart, yStart, xEnd, yEnd, lpProc, data] = &argv[..] else { unreachable!() };
        let start = (xStart as u32, yStart as u32);
        if start != (xEnd as u32, yEnd as u32) {
            co.guest_call(lpProc, &[start.0.into(), start.1.into(), data]).await;
        }
        Ok(1)
    }

    #[apihook("EnumFontFamiliesEx", argc = 5)]
    async fn EnumFontFamiliesEx(co: &mut Coroutine, argv: Vec<u64>, ctx: ApiContext) -> Result<u32> {
        let &[_hdc, lpLogfont, lpProc, lParam, _dwFlags] = &argv[..] else { unreachable!() };
        let cw = ctx.get_char_width();
        let (mut face_name, mut charset) = (String::new(), gdidefs::DEFAULT_CHARSET);
        if lpLogfont != 0 {
            let emu = co.emu();
            let mut lf = gdidefs::LOGFONT::new(emu.ptr_size, cw);
            emu.mem_cast(&mut lf, lpLogfont)?;
            charset = lf.lfCharSet.into();
            let text = api::decode_string(&lf.lfFaceName, cw)?;
            face_name = text.split('\0').next().unwrap_or("").to_owned();
        }
        enum_fonts(co, cw, &face_name, charset, lpProc, lParam).await
    }

    #[apihook("EnumFontFamilies", argc = 4)]
    async fn EnumFontFamilies(co: &mut Coroutine, argv: Vec<u64>, ctx: ApiContext) -> Result<u32> {
        let &[_hdc, lpLogfont, lpProc, lParam] = &argv[..] else { unreachable!() };
        let cw = ctx.get_char_width();
        let face_name = read_face_name(co.emu(), lpLogfont, cw)?;
        enum_fonts(co, cw, &face_name, gdidefs::DEFAULT_CHARSET, lpProc, lParam).await
    }

    #[apihook("EnumFonts", argc = 4)]
    async fn EnumFonts(co: &mut Coroutine, argv: Vec<u64>, ctx: ApiContext) -> Result<u32> {
        Self::EnumFontFamilies(co, argv, ctx).await
    }
}
