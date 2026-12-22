// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Grabbing the primary screen. The primary screen is the one whose top-left corner is
//! (0, 0) in screen coordinates; other monitors are left out.
//!
//! DXGI Desktop Duplication comes first: it reads what is really on the display, also
//! a full-screen game (Minecraft), which GDI sees as black or stale because the game
//! bypasses the desktop compositor. GDI is the fallback (no GPU device, rotated screen,
//! lock screen / UAC prompt, remote desktop quirks); it works on every Windows 10/11.
//!
//! Neither leaves the mouse pointer in; remote control asks for it to be drawn in (the
//! teacher needs to see where they point). The lock screen / UAC prompts (the "secure
//! desktop") can't be captured: then this returns an error and nothing is sent.

use std::cell::RefCell;

use anyhow::{bail, Result};
use windows::core::Interface;
use windows::Win32::Foundation::{E_FAIL, HMODULE};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_MODE_ROTATION_IDENTITY, DXGI_MODE_ROTATION_UNSPECIFIED, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIFactory1, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST,
    DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush, GetDC,
    GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, SRCCOPY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    DrawIconEx, GetCursorInfo, GetIconInfo, GetSystemMetrics, CURSORINFO, CURSOR_SHOWING, DI_NORMAL, HICON, ICONINFO,
    SM_CXSCREEN, SM_CYSCREEN,
};

pub struct Screen {
    /// BGRA, top row first
    pub bgra: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

/// The primary screen; `with_pointer`: with the mouse pointer drawn in.
pub fn primary_screen(with_pointer: bool) -> Result<Screen> {
    match duplicated() {
        Ok(mut screen) => {
            if with_pointer {
                draw_pointer_on(&mut screen);
            }
            Ok(screen)
        }
        Err(_) => gdi_screen(with_pointer), // a failed duplication is retried on the next call
    }
}

/// Desktop Duplication only delivers a frame when something changed, so it stays open
/// between calls (the helper's one thread) together with the last picture.
struct Duplication {
    context: ID3D11DeviceContext,
    dup: IDXGIOutputDuplication,
    staging: ID3D11Texture2D,
    width: u32,
    height: u32,
    /// BGRA, top row first; empty until the first frame came
    last: Vec<u8>,
}

thread_local! {
    static DUPLICATION: RefCell<Option<Duplication>> = const { RefCell::new(None) };
}

/// The last picture of the primary output; (re)opens the duplication when needed.
fn duplicated() -> Result<Screen> {
    DUPLICATION.with(|cell| {
        let mut state = cell.borrow_mut();
        let mut retried = false;
        loop {
            let duplication = match state.as_mut() {
                Some(d) => d,
                None => state.insert(Duplication::open()?),
            };
            // SAFETY: the duplication's own objects, used on the thread that made them.
            match unsafe { duplication.grab() } {
                Ok(()) => {
                    let d = duplication;
                    return Ok(Screen { bgra: d.last.clone(), width: d.width, height: d.height });
                }
                Err(e) => {
                    *state = None;
                    // The display mode changed (a game switching resolution) or the desktop
                    // switched: open it again right away, once.
                    if e.code() == DXGI_ERROR_ACCESS_LOST && !retried {
                        retried = true;
                        continue;
                    }
                    return Err(e.into());
                }
            }
        }
    })
}

impl Duplication {
    fn open() -> Result<Self> {
        // SAFETY: plain DXGI/D3D11 calls; every out-parameter is read only after the call
        // succeeded, and the COM objects release themselves when dropped.
        unsafe {
            let factory: IDXGIFactory1 = CreateDXGIFactory1()?;
            // The primary output is the one at (0, 0); its adapter must make the device.
            let mut found = None;
            let mut a = 0;
            'adapters: while let Ok(adapter) = factory.EnumAdapters1(a) {
                let mut o = 0;
                while let Ok(output) = adapter.EnumOutputs(o) {
                    let desc = output.GetDesc()?;
                    if desc.AttachedToDesktop.as_bool() && desc.DesktopCoordinates.left == 0 && desc.DesktopCoordinates.top == 0 {
                        found = Some((adapter, output));
                        break 'adapters;
                    }
                    o += 1;
                }
                a += 1;
            }
            let Some((adapter, output)) = found else { bail!("no primary output") };

            let (mut device, mut context) = (None, None);
            D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )?;
            let (Some(device), Some(context)) = (device, context) else { bail!("no graphics device") };

            let dup = output.cast::<IDXGIOutput1>()?.DuplicateOutput(&device)?;
            let desc = dup.GetDesc();
            // shortcut: rotated screens fall back to GDI (the frame would need turning), upgrade
            // when a rotated classroom screen shows up
            if desc.Rotation != DXGI_MODE_ROTATION_IDENTITY && desc.Rotation != DXGI_MODE_ROTATION_UNSPECIFIED {
                bail!("rotated screen");
            }
            let (width, height) = (desc.ModeDesc.Width, desc.ModeDesc.Height);
            let staging_desc = D3D11_TEXTURE2D_DESC {
                Width: width,
                Height: height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                Usage: D3D11_USAGE_STAGING,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                ..Default::default()
            };
            let mut staging = None;
            device.CreateTexture2D(&staging_desc, None, Some(&mut staging))?;
            let Some(staging) = staging else { bail!("no staging texture") };
            Ok(Self { context, dup, staging, width, height, last: Vec::new() })
        }
    }

    /// Update `last` with the newest frame. If nothing changed since the last call, that
    /// stays as it is.
    ///
    /// SAFETY (for the caller): called on the thread that opened the duplication.
    unsafe fn grab(&mut self) -> windows::core::Result<()> {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;
        // SAFETY: out-parameters live through the call; the frame is released below.
        unsafe {
            match self.dup.AcquireNextFrame(100, &mut info, &mut resource) {
                Ok(()) => {}
                Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT && !self.last.is_empty() => return Ok(()),
                Err(e) => return Err(e),
            }
            let copied = self.read(resource, &info);
            let _ = self.dup.ReleaseFrame();
            copied
        }
    }

    /// SAFETY (for the caller): a frame is acquired and not released yet.
    unsafe fn read(&mut self, resource: Option<IDXGIResource>, info: &DXGI_OUTDUPL_FRAME_INFO) -> windows::core::Result<()> {
        if info.LastPresentTime == 0 {
            // only the pointer moved: the texture holds no new desktop picture
            return if self.last.is_empty() { Err(E_FAIL.into()) } else { Ok(()) };
        }
        let Some(resource) = resource else { return Err(E_FAIL.into()) };
        let (w, h) = (self.width as usize, self.height as usize);
        // SAFETY: the mapped memory is read only between Map and Unmap, row by row within
        // RowPitch, and the staging texture is `w` x `h` pixels of 4 bytes.
        unsafe {
            self.context.CopyResource(&self.staging, &resource.cast::<ID3D11Texture2D>()?);
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context.Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
            self.last.resize(w * h * 4, 0);
            for (y, row) in self.last.chunks_exact_mut(w * 4).enumerate() {
                let src = std::slice::from_raw_parts(mapped.pData.cast::<u8>().add(y * mapped.RowPitch as usize), w * 4);
                row.copy_from_slice(src);
            }
            self.context.Unmap(&self.staging, 0);
        }
        Ok(())
    }
}

/// Draw the mouse pointer into a duplicated picture (through a DIB section that GDI can
/// draw on). Without the pointer the picture is still fine, so failures are ignored.
fn draw_pointer_on(screen: &mut Screen) {
    let (w, h) = (screen.width as i32, screen.height as i32);
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            biHeight: -h, // negative: top row first
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: the DIB section's memory is `w` x `h` x 4 bytes, like `screen.bgra`; every GDI
    // object created here is released before returning.
    unsafe {
        let memory = CreateCompatibleDC(None);
        let mut bits = std::ptr::null_mut();
        if let Ok(bitmap) = CreateDIBSection(Some(memory), &info, DIB_RGB_COLORS, &mut bits, None, 0) {
            if !bits.is_null() {
                let previous = SelectObject(memory, bitmap.into());
                let pixels = std::slice::from_raw_parts_mut(bits.cast::<u8>(), screen.bgra.len());
                pixels.copy_from_slice(&screen.bgra);
                draw_pointer(memory);
                let _ = GdiFlush(); // the drawing must be in the memory before it is read back
                screen.bgra.copy_from_slice(pixels);
                SelectObject(memory, previous);
            }
            let _ = DeleteObject(bitmap.into());
        }
        let _ = DeleteDC(memory);
    }
}

/// The fallback: GDI copy of the screen (the compositor's picture).
fn gdi_screen(with_pointer: bool) -> Result<Screen> {
    // SAFETY: every GDI object created here is released before returning.
    unsafe {
        let (w, h) = (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
        if w <= 0 || h <= 0 {
            bail!("no screen");
        }
        let screen = GetDC(None);
        if screen.is_invalid() {
            bail!("no access to the screen");
        }
        let memory = CreateCompatibleDC(Some(screen));
        let bitmap = CreateCompatibleBitmap(screen, w, h);
        let previous = SelectObject(memory, bitmap.into());

        let copied = BitBlt(memory, 0, 0, w, h, Some(screen), 0, 0, SRCCOPY);
        if copied.is_ok() && with_pointer {
            draw_pointer(memory);
        }

        let mut info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h, // negative: top row first
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bgra = vec![0u8; w as usize * h as usize * 4];
        SelectObject(memory, previous); // a bitmap must not be selected while GetDIBits reads it
        let rows = if copied.is_ok() {
            GetDIBits(memory, bitmap, 0, h as u32, Some(bgra.as_mut_ptr().cast()), &mut info, DIB_RGB_COLORS)
        } else {
            0
        };

        let _ = DeleteObject(bitmap.into());
        let _ = DeleteDC(memory);
        ReleaseDC(None, screen);

        if let Err(e) = copied {
            bail!("screen copy failed (locked screen or UAC prompt?): {e}");
        }
        if rows != h {
            bail!("reading the screen failed");
        }
        Ok(Screen { bgra, width: w as u32, height: h as u32 })
    }
}

/// Draw the mouse pointer where it is, as it looks right now (arrow, I-beam, hand...).
///
/// SAFETY (for the caller): `dc` is a valid memory DC with the screen copy selected.
unsafe fn draw_pointer(dc: windows::Win32::Graphics::Gdi::HDC) {
    let mut cursor = CURSORINFO { cbSize: std::mem::size_of::<CURSORINFO>() as u32, ..Default::default() };
    // SAFETY: plain out-parameters; the icon's bitmaps that GetIconInfo makes are
    // deleted below.
    unsafe {
        if GetCursorInfo(&mut cursor).is_err() || cursor.flags != CURSOR_SHOWING {
            return; // hidden (e.g. a touch screen, or a full-screen video)
        }
        let icon = HICON(cursor.hCursor.0);
        let mut info = ICONINFO::default();
        if GetIconInfo(icon, &mut info).is_err() {
            return;
        }
        // The "hot spot" is the pixel that points (the arrow's tip), not the corner.
        let (x, y) = (cursor.ptScreenPos.x - info.xHotspot as i32, cursor.ptScreenPos.y - info.yHotspot as i32);
        let _ = DrawIconEx(dc, x, y, icon, 0, 0, 0, None, DI_NORMAL);
        if !info.hbmMask.is_invalid() {
            let _ = DeleteObject(info.hbmMask.into());
        }
        if !info.hbmColor.is_invalid() {
            let _ = DeleteObject(info.hbmColor.into());
        }
    }
}
