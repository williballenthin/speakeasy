//! The API handlers of gdiplus.dll: the GDI+ flat API.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::api::api::{self, ApiContext},
};

const OK: u32 = 0;
const GENERIC_ERROR: u32 = 1;
const INVALID_PARAMETER: u32 = 2;

fn fail_image(emu: &mut WindowsEmulator, out: u64) -> Result<u32> {
    if out != 0 {
        api::write_ptr(emu, out, 0)?;
    }
    Ok(GENERIC_ERROR)
}

/// Startup and memory functions work. Image decoding fails, because the emulator has no image codecs.
pub struct Gdiplus;

#[api_handler("gdiplus")]
impl Gdiplus {
    // Status GdiplusStartup(ULONG_PTR *token, const GdiplusStartupInput *input, GdiplusStartupOutput *output);
    #[apihook("GdiplusStartup", argc = 3)]
    fn GdiplusStartup(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[token, input, output] = argv else { unreachable!() };
        if token == 0 || input == 0 {
            return Ok(INVALID_PARAMETER);
        }
        api::write_ptr(emu, token, 1)?;
        if output != 0 {
            api::mem_write(emu, output, &vec![0; 2 * emu.ptr_size])?;
        }
        Ok(OK)
    }

    // VOID GdiplusShutdown(ULONG_PTR token);
    #[apihook("GdiplusShutdown", argc = 1)]
    fn GdiplusShutdown(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // void *GdipAlloc(size_t size);
    #[apihook("GdipAlloc", argc = 1)]
    fn GdipAlloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        emu.heap_alloc(argv[0], "HeapAlloc")
    }

    // void GdipFree(void *ptr);
    #[apihook("GdipFree", argc = 1)]
    fn GdipFree(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        if argv[0] != 0 { emu.mem_free(argv[0]) } else { Ok(()) }
    }

    // GpStatus GdipCreateBitmapFromStream(IStream *stream, GpBitmap **bitmap);
    #[apihook("GdipCreateBitmapFromStream", argc = 2)]
    fn GdipCreateBitmapFromStream(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        fail_image(emu, argv[1])
    }

    // GpStatus GdipCreateBitmapFromFile(const WCHAR *filename, GpBitmap **bitmap);
    #[apihook("GdipCreateBitmapFromFile", argc = 2)]
    fn GdipCreateBitmapFromFile(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        fail_image(emu, argv[1])
    }

    // GpStatus GdipLoadImageFromStream(IStream *stream, GpImage **image);
    #[apihook("GdipLoadImageFromStream", argc = 2)]
    fn GdipLoadImageFromStream(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        fail_image(emu, argv[1])
    }

    // GpStatus GdipLoadImageFromFile(const WCHAR *filename, GpImage **image);
    #[apihook("GdipLoadImageFromFile", argc = 2)]
    fn GdipLoadImageFromFile(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        fail_image(emu, argv[1])
    }

    // GpStatus GdipCreateBitmapFromStreamICM(IStream *stream, GpBitmap **bitmap);
    #[apihook("GdipCreateBitmapFromStreamICM", argc = 2)]
    fn GdipCreateBitmapFromStreamICM(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        fail_image(emu, argv[1])
    }

    // GpStatus GdipCreateBitmapFromFileICM(const WCHAR *filename, GpBitmap **bitmap);
    #[apihook("GdipCreateBitmapFromFileICM", argc = 2)]
    fn GdipCreateBitmapFromFileICM(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        fail_image(emu, argv[1])
    }

    // GpStatus GdipLoadImageFromStreamICM(IStream *stream, GpImage **image);
    #[apihook("GdipLoadImageFromStreamICM", argc = 2)]
    fn GdipLoadImageFromStreamICM(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        fail_image(emu, argv[1])
    }

    // GpStatus GdipLoadImageFromFileICM(const WCHAR *filename, GpImage **image);
    #[apihook("GdipLoadImageFromFileICM", argc = 2)]
    fn GdipLoadImageFromFileICM(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        fail_image(emu, argv[1])
    }

    // GpStatus GdipDisposeImage(GpImage *image);
    #[apihook("GdipDisposeImage", argc = 1)]
    fn GdipDisposeImage(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(if argv[0] != 0 { OK } else { INVALID_PARAMETER })
    }
}
