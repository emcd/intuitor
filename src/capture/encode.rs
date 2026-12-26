//! Deterministic PNG and lossless WebP encoders plus bounded pre-extraction
//! capture admission control.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use image_webp::{ColorType, WebPEncoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::CaptureError;
use super::diff::hex_encode;
use super::raster::RasterizedImage;

/// Default maximum concurrent capture extractions / rasterizations.
pub const CAPTURE_CONCURRENCY_MAX: usize = 4;

/// Default maximum queued capture requests waiting for an execution permit.
pub const CAPTURE_QUEUE_MAX: usize = 16;

/// Supported encoded screenshot formats.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    /// Deterministic lossless PNG (`image/png`).
    #[default]
    Png,
    /// Deterministic lossless WebP (`image/webp`).
    Webp,
}

impl ImageFormat {
    /// Returns the MIME media type for this format.
    #[must_use]
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Webp => "image/webp",
        }
    }

    /// Returns the lowercase filename extension without leading dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Webp => "webp",
        }
    }
}

/// Encoded image bytes paired with canonical SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedImage {
    /// Output format.
    pub format: ImageFormat,
    /// Encoded image bytes.
    pub bytes: Vec<u8>,
    /// Lowercase 64-char SHA-256 hex digest of `bytes`.
    pub sha256: String,
}

/// Deterministically encodes `image` into PNG or lossless WebP bytes.
///
/// # Errors
///
/// Returns [`CaptureError::Encode`] if the underlying encoder fails.
pub fn encode_image(
    image: &RasterizedImage,
    format: ImageFormat,
) -> Result<EncodedImage, CaptureError> {
    let bytes = match format {
        ImageFormat::Png => encode_png(image)?,
        ImageFormat::Webp => encode_webp(image)?,
    };
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    Ok(EncodedImage {
        format,
        bytes,
        sha256: hex_encode(&digest),
    })
}

fn encode_png(image: &RasterizedImage) -> Result<Vec<u8>, CaptureError> {
    let mut out = Vec::new();
    {
        let mut encoder =
            png::Encoder::new(&mut out, image.width, image.height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Balanced);
        encoder.set_filter(png::Filter::Adaptive);
        let mut writer = encoder.write_header().map_err(|source| {
            CaptureError::Encode(format!("PNG header error: {source}"))
        })?;
        writer.write_image_data(&image.rgba).map_err(|source| {
            CaptureError::Encode(format!("PNG encode error: {source}"))
        })?;
    }
    Ok(out)
}

fn encode_webp(image: &RasterizedImage) -> Result<Vec<u8>, CaptureError> {
    let mut out = Vec::new();
    let encoder = WebPEncoder::new(&mut out);
    encoder
        .encode(&image.rgba, image.width, image.height, ColorType::Rgba8)
        .map_err(|source| {
            CaptureError::Encode(format!("WebP encode error: {source}"))
        })?;
    Ok(out)
}

/// Bounded pre-extraction capture admission controller.
///
/// Acquires an [`OwnedSemaphorePermit`] BEFORE heavy `TerminalFrame`
/// extraction and transfers that permit into `tokio::task::spawn_blocking` so
/// cancelling an async caller cannot release the permit until the blocking
/// raster/encode worker completes and drops its buffers.
#[derive(Debug, Clone)]
pub struct CaptureAdmission {
    semaphore: Arc<Semaphore>,
    queued: Arc<AtomicUsize>,
    max_concurrency: usize,
    max_queue: usize,
}

impl Default for CaptureAdmission {
    fn default() -> Self {
        Self::new(CAPTURE_CONCURRENCY_MAX, CAPTURE_QUEUE_MAX)
    }
}

impl CaptureAdmission {
    /// Creates an admission limiter with explicit concurrency and wait-queue
    /// bounds.
    #[must_use]
    pub fn new(max_concurrency: usize, max_queue: usize) -> Self {
        let concurrency = max_concurrency.max(1);
        Self {
            semaphore: Arc::new(Semaphore::new(concurrency)),
            queued: Arc::new(AtomicUsize::new(0)),
            max_concurrency: concurrency,
            max_queue,
        }
    }

    /// Returns the number of currently available execution permits.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Returns the number of currently queued callers awaiting a permit.
    #[must_use]
    pub fn queued_count(&self) -> usize {
        self.queued.load(Ordering::Acquire)
    }

    /// Acquires an [`OwnedSemaphorePermit`] before heavy extraction, rejecting
    /// wait-queue overflow immediately with
    /// [`CaptureError::ResourceLimitExceeded`].
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::ResourceLimitExceeded`] if the bounded wait
    /// queue is full or the semaphore is closed.
    pub async fn acquire_permit(
        &self,
    ) -> Result<OwnedSemaphorePermit, CaptureError> {
        if let Ok(permit) = Arc::clone(&self.semaphore).try_acquire_owned() {
            return Ok(permit);
        }
        // Reserve a bounded queue slot before awaiting the semaphore.
        let mut current = self.queued.load(Ordering::Acquire);
        loop {
            if current >= self.max_queue {
                return Err(CaptureError::ResourceLimitExceeded {
                    pixel_width: 0,
                    pixel_height: 0,
                    required_bytes: 0,
                    limit_bytes: 0,
                    reason: format!(
                        "capture wait queue full ({}/{}, max concurrency {})",
                        current, self.max_queue, self.max_concurrency
                    ),
                });
            }
            match self.queued.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        struct QueueGuard(Arc<AtomicUsize>);
        impl Drop for QueueGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let _guard = QueueGuard(Arc::clone(&self.queued));
        Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| CaptureError::ResourceLimitExceeded {
                pixel_width: 0,
                pixel_height: 0,
                required_bytes: 0,
                limit_bytes: 0,
                reason: "capture admission semaphore closed".to_string(),
            })
    }

    /// Runs a blocking rasterization/encoding closure on Tokio's blocking
    /// thread pool while holding `permit` inside the worker through
    /// completion, even if the async caller is dropped or cancelled.
    ///
    /// # Errors
    ///
    /// Returns the closure's [`CaptureError`] or an internal failure if the
    /// blocking task panicked.
    pub async fn run_blocking_with_permit<T, F>(
        permit: OwnedSemaphorePermit,
        work: F,
    ) -> Result<T, CaptureError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, CaptureError> + Send + 'static,
    {
        tokio::task::spawn_blocking(move || {
            let _held_permit = permit;
            work()
        })
        .await
        .map_err(|source| {
            CaptureError::Encode(format!(
                "blocking capture worker panicked: {source}"
            ))
        })?
    }
}
