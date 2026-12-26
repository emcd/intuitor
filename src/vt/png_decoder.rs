//! Owned bounded PNG decoder registered with `libghostty-vt`.

use std::cell::Cell;
use std::io::Cursor;
use std::sync::Mutex;

use libghostty_vt::alloc::{Allocator, Bytes};
use libghostty_vt::kitty::graphics::{self, DecodePng, DecodedImage};

/// Maximum decoded Kitty PNG dimension on either axis (pixels).
pub const MAX_KITTY_PNG_DIMENSION: u32 = 4_096;

/// Maximum decoded Kitty PNG RGBA byte size and `png::Limits` scratch budget
/// (16 MiB).
pub const MAX_KITTY_PNG_BYTES: usize = 16 * 1024 * 1024;

static SYS_SET_LOCK: Mutex<()> = Mutex::new(());

thread_local! {
    static DECODER_INSTALLED: Cell<bool> = const { Cell::new(false) };
}

/// Registers Intuitor's bounded [`LocalPngDecoder`] on the current VT worker
/// thread before that terminal consumes any child output.
///
/// `libghostty-vt` stores the Rust `DecodePng` callback in thread-local
/// storage, so every dedicated VT worker thread MUST install the decoder on
/// itself while serializing the underlying C callback pointer registration.
pub fn ensure_png_decoder_installed() {
    DECODER_INSTALLED.with(|installed| {
        if !installed.get() {
            let _guard = SYS_SET_LOCK.lock().ok();
            if graphics::set_png_decoder(Some(Box::new(LocalPngDecoder)))
                .is_ok()
            {
                installed.set(true);
            }
        }
    });
}

/// Owned `png`-based decoder enforcing `png::Limits` (scratch and ancillary
/// chunk metadata) plus pre-allocation checked IHDR dimension and byte caps.
pub struct LocalPngDecoder;

impl LocalPngDecoder {
    /// Decodes a PNG payload into RGBA8 bytes under strict dimension and byte
    /// limits, returning `(width, height, rgba)` or `None` on refusal.
    #[must_use]
    pub fn decode_bounded(data: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
        let limits = png::Limits {
            bytes: MAX_KITTY_PNG_BYTES,
        };
        let mut decoder =
            png::Decoder::new_with_limits(Cursor::new(data), limits);
        decoder.set_transformations(
            png::Transformations::EXPAND
                | png::Transformations::ALPHA
                | png::Transformations::STRIP_16,
        );
        let mut reader = decoder.read_info().ok()?;
        let info = reader.info();
        if info.width == 0
            || info.height == 0
            || info.width > MAX_KITTY_PNG_DIMENSION
            || info.height > MAX_KITTY_PNG_DIMENSION
        {
            return None;
        }
        let expected_rgba = (info.width as usize)
            .checked_mul(info.height as usize)?
            .checked_mul(4)?;
        if expected_rgba > MAX_KITTY_PNG_BYTES {
            return None;
        }
        let buf_size = reader.output_buffer_size()?;
        if buf_size > MAX_KITTY_PNG_BYTES {
            return None;
        }
        let mut buf = vec![0u8; buf_size];
        let frame_info = reader.next_frame(&mut buf).ok()?;
        let out_len = frame_info.buffer_size();
        if frame_info.width > MAX_KITTY_PNG_DIMENSION
            || frame_info.height > MAX_KITTY_PNG_DIMENSION
            || out_len > MAX_KITTY_PNG_BYTES
        {
            return None;
        }
        buf.truncate(out_len);
        Some((frame_info.width, frame_info.height, buf))
    }
}

impl DecodePng for LocalPngDecoder {
    fn decode_png<'alloc>(
        &mut self,
        alloc: &'alloc Allocator<'_>,
        data: &[u8],
    ) -> Option<DecodedImage<'alloc>> {
        let (width, height, rgba) = Self::decode_bounded(data)?;
        let mut out = Bytes::new_with_alloc(alloc, rgba.len()).ok()?;
        out.copy_from_slice(&rgba);
        Some(DecodedImage {
            width,
            height,
            data: out,
        })
    }
}
