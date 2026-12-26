//! Embedded DejaVu Sans Mono fallback font family, custom font loader, and
//! deterministic cell metric computation.

use std::fs;
use std::path::Path;

use fontdue::{Font, FontSettings, Metrics};

use super::CaptureError;

const DEJAVU_REGULAR: &[u8] =
    include_bytes!("../../data/fonts/DejaVuSansMono.ttf");
const DEJAVU_BOLD: &[u8] =
    include_bytes!("../../data/fonts/DejaVuSansMono-Bold.ttf");
const DEJAVU_OBLIQUE: &[u8] =
    include_bytes!("../../data/fonts/DejaVuSansMono-Oblique.ttf");
const DEJAVU_BOLD_OBLIQUE: &[u8] =
    include_bytes!("../../data/fonts/DejaVuSansMono-BoldOblique.ttf");

/// Deterministic cell pixel geometry derived from a loaded monospace font.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellMetrics {
    /// Width of one single-column cell in pixels.
    pub cell_width: u32,
    /// Height of one cell row in pixels.
    pub cell_height: u32,
    /// Baseline Y offset from the top of the cell in pixels.
    pub baseline: i32,
}

/// Loaded monospace font family ready for deterministic CPU rasterization.
pub struct FontSet {
    regular: Font,
    bold: Option<Font>,
    italic: Option<Font>,
    bold_italic: Option<Font>,
    font_size: f32,
    metrics: CellMetrics,
}

impl FontSet {
    /// Loads the bundled DejaVu Sans Mono fallback family at `font_size` px.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::Font`] if `font_size` is invalid or an embedded
    /// face cannot be parsed.
    pub fn bundled(font_size: f32) -> Result<Self, CaptureError> {
        validate_font_size(font_size)?;
        let settings = FontSettings {
            scale: font_size,
            ..FontSettings::default()
        };
        let regular = parse_font("bundled regular", DEJAVU_REGULAR, settings)?;
        let bold = Some(parse_font("bundled bold", DEJAVU_BOLD, settings)?);
        let italic =
            Some(parse_font("bundled oblique", DEJAVU_OBLIQUE, settings)?);
        let bold_italic = Some(parse_font(
            "bundled bold-oblique",
            DEJAVU_BOLD_OBLIQUE,
            settings,
        )?);
        let metrics = compute_cell_metrics(&regular, font_size);
        Ok(Self {
            regular,
            bold,
            italic,
            bold_italic,
            font_size,
            metrics,
        })
    }

    /// Loads either a custom font file from `font_path` (with bundled regular
    /// fallback for missing styles) or the bundled DejaVu Sans Mono family
    /// when `font_path` is `None`.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::Font`] if the custom font file cannot be read
    /// or parsed, or if `font_size` is invalid.
    pub fn load(
        font_path: Option<&Path>,
        font_size: f32,
    ) -> Result<Self, CaptureError> {
        validate_font_size(font_size)?;
        let Some(path) = font_path else {
            return Self::bundled(font_size);
        };
        let bytes = fs::read(path).map_err(|source| {
            CaptureError::Font(format!(
                "failed to read font '{}': {source}",
                path.display()
            ))
        })?;
        let settings = FontSettings {
            scale: font_size,
            ..FontSettings::default()
        };
        let regular =
            parse_font(&path.display().to_string(), &bytes, settings)?;
        let metrics = compute_cell_metrics(&regular, font_size);
        Ok(Self {
            regular,
            bold: None,
            italic: None,
            bold_italic: None,
            font_size,
            metrics,
        })
    }

    /// Returns the deterministic [`CellMetrics`] for this font set.
    #[must_use]
    pub const fn metrics(&self) -> CellMetrics {
        self.metrics
    }

    /// Returns the configured font pixel size.
    #[must_use]
    pub const fn font_size(&self) -> f32 {
        self.font_size
    }

    /// Rasterizes `ch` using the face matching `(bold, italic)`.
    #[must_use]
    pub fn rasterize(
        &self,
        ch: char,
        bold: bool,
        italic: bool,
    ) -> (Metrics, Vec<u8>) {
        let face = match (bold, italic) {
            (true, true) => self
                .bold_italic
                .as_ref()
                .or(self.bold.as_ref())
                .or(self.italic.as_ref())
                .unwrap_or(&self.regular),
            (true, false) => self.bold.as_ref().unwrap_or(&self.regular),
            (false, true) => self.italic.as_ref().unwrap_or(&self.regular),
            (false, false) => &self.regular,
        };
        face.rasterize(ch, self.font_size)
    }
}

fn validate_font_size(font_size: f32) -> Result<(), CaptureError> {
    if !font_size.is_finite() || !(6.0..=96.0).contains(&font_size) {
        return Err(CaptureError::Font(format!(
            "font size must be finite in [6.0, 96.0], got {font_size}"
        )));
    }
    Ok(())
}

fn parse_font(
    label: &str,
    bytes: &[u8],
    settings: FontSettings,
) -> Result<Font, CaptureError> {
    Font::from_bytes(bytes, settings).map_err(|reason| {
        CaptureError::Font(format!("failed to parse font {label}: {reason}"))
    })
}

fn compute_cell_metrics(regular: &Font, font_size: f32) -> CellMetrics {
    let m_metrics = regular.metrics('M', font_size);
    let cell_width = (m_metrics.advance_width.round() as u32).max(1);
    let (ascent, descent, line_gap) = regular
        .horizontal_line_metrics(font_size)
        .map_or((font_size * 0.8, -font_size * 0.2, 0.0), |lm| {
            (lm.ascent, lm.descent, lm.line_gap)
        });
    let raw_height = (ascent - descent + line_gap).ceil();
    let cell_height = (raw_height as u32).max(1);
    let baseline = ascent.ceil() as i32;
    CellMetrics {
        cell_width,
        cell_height,
        baseline,
    }
}
