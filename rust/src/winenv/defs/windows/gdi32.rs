use crate::{emu_struct, emu_struct::Array};

pub const LF_FACESIZE: usize = 32;
pub const LF_FULLFACESIZE: usize = 64;

pub const ANSI_CHARSET: u32 = 0;
pub const DEFAULT_CHARSET: u32 = 1;

pub const FW_NORMAL: u32 = 400;
pub const OUT_STROKE_PRECIS: u32 = 3;
pub const CLIP_STROKE_PRECIS: u32 = 2;
pub const DRAFT_QUALITY: u32 = 1;

pub const FIXED_PITCH: u32 = 1;
pub const VARIABLE_PITCH: u32 = 2;
pub const FF_ROMAN: u32 = 0x10;
pub const FF_SWISS: u32 = 0x20;
pub const FF_MODERN: u32 = 0x30;

// TEXTMETRIC.tmPitchAndFamily
pub const TMPF_FIXED_PITCH: u32 = 0x01; // set for a variable pitch font
pub const TMPF_VECTOR: u32 = 0x02;
pub const TMPF_TRUETYPE: u32 = 0x04;

pub const TRUETYPE_FONTTYPE: u32 = 4;
pub const NTM_REGULAR: u32 = 0x40;

emu_struct! {
    pub struct LOGFONT(width: usize) {
        lfHeight: i32,
        lfWidth: i32,
        lfEscapement: i32,
        lfOrientation: i32,
        lfWeight: i32,
        lfItalic: u8,
        lfUnderline: u8,
        lfStrikeOut: u8,
        lfCharSet: u8,
        lfOutPrecision: u8,
        lfClipPrecision: u8,
        lfQuality: u8,
        lfPitchAndFamily: u8,
        lfFaceName: Array<u8> = LF_FACESIZE * width,
    }

    /// ENUMLOGFONTEXA or ENUMLOGFONTEXW, which starts with a LOGFONT.
    pub struct ENUMLOGFONTEX(width: usize) {
        lfHeight: i32,
        lfWidth: i32,
        lfEscapement: i32,
        lfOrientation: i32,
        lfWeight: i32,
        lfItalic: u8,
        lfUnderline: u8,
        lfStrikeOut: u8,
        lfCharSet: u8,
        lfOutPrecision: u8,
        lfClipPrecision: u8,
        lfQuality: u8,
        lfPitchAndFamily: u8,
        lfFaceName: Array<u8> = LF_FACESIZE * width,
        elfFullName: Array<u8> = LF_FULLFACESIZE * width,
        elfStyle: Array<u8> = LF_FACESIZE * width,
        elfScript: Array<u8> = LF_FACESIZE * width,
    }

    /// NEWTEXTMETRICEXA or NEWTEXTMETRICEXW, which starts with a TEXTMETRIC.
    pub struct NEWTEXTMETRICEX(width: usize) {
        tmHeight: i32,
        tmAscent: i32,
        tmDescent: i32,
        tmInternalLeading: i32,
        tmExternalLeading: i32,
        tmAveCharWidth: i32,
        tmMaxCharWidth: i32,
        tmWeight: i32,
        tmOverhang: i32,
        tmDigitizedAspectX: i32,
        tmDigitizedAspectY: i32,
        // a character of the font: 1 or 2 bytes
        tmFirstChar: Array<u8> = width,
        tmLastChar: Array<u8> = width,
        tmDefaultChar: Array<u8> = width,
        tmBreakChar: Array<u8> = width,
        tmItalic: u8,
        tmUnderlined: u8,
        tmStruckOut: u8,
        tmPitchAndFamily: u8,
        tmCharSet: u8,
        ntmFlags: u32,
        ntmSizeEM: u32,
        ntmCellHeight: u32,
        ntmAvgWidth: u32,
        fsUsb: [u32; 4],
        fsCsb: [u32; 2],
    }
}
