//! Built-in and custom TOML terminal color scheme loading with strict
//! lowercase `#rrggbb` validation and OSC override resolution.

use std::fs;
use std::path::Path;

use serde::Deserialize;

use super::CaptureError;
use super::frame::{Rgb, TerminalColors};

/// Names of all built-in terminal color scheme presets.
pub const BUILTIN_SCHEME_NAMES: &[&str] = &[
    "default",
    "tokyo-night",
    "catppuccin-mocha",
    "catppuccin-latte",
    "solarized-dark",
    "solarized-light",
    "gruvbox-dark",
    "gruvbox-light",
    "monokai",
    "contrast",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawColorScheme {
    name: String,
    foreground: String,
    background: String,
    cursor: String,
    selection_foreground: Option<String>,
    selection_background: Option<String>,
    palette: RawPalette,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawPalette {
    black: String,
    red: String,
    green: String,
    yellow: String,
    blue: String,
    magenta: String,
    cyan: String,
    white: String,
    bright_black: String,
    bright_red: String,
    bright_green: String,
    bright_yellow: String,
    bright_blue: String,
    bright_magenta: String,
    bright_cyan: String,
    bright_white: String,
}

/// Validated terminal color scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColorScheme {
    /// Scheme display name.
    pub name: String,
    /// Base resolved terminal colors.
    pub colors: TerminalColors,
}

/// Runtime terminal OSC 4/10/11/12 overrides layered on top of a base
/// [`ColorScheme`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OscColorOverrides {
    /// OSC 10 foreground override.
    pub foreground: Option<Rgb>,
    /// OSC 11 background override.
    pub background: Option<Rgb>,
    /// OSC 12 cursor override.
    pub cursor: Option<Rgb>,
    /// OSC 4 indexed palette overrides for slots `0..16`.
    pub palette: [Option<Rgb>; 16],
}

impl ColorScheme {
    /// Loads a color scheme by built-in preset name or filesystem path.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::ColorScheme`] if the preset is unknown, the
    /// file cannot be read, or TOML/hex validation fails.
    pub fn load(name_or_path: &str) -> Result<Self, CaptureError> {
        if let Some(embedded) = builtin_toml(name_or_path) {
            return Self::from_toml_str(embedded);
        }
        let path = Path::new(name_or_path);
        if path.exists() {
            let content = fs::read_to_string(path).map_err(|source| {
                CaptureError::ColorScheme(format!(
                    "failed to read color scheme '{}': {source}",
                    path.display()
                ))
            })?;
            return Self::from_toml_str(&content);
        }
        Err(CaptureError::ColorScheme(format!(
            "unknown color scheme '{name_or_path}' (available built-ins: {})",
            BUILTIN_SCHEME_NAMES.join(", ")
        )))
    }

    /// Parses and strictly validates a TOML color scheme string.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::ColorScheme`] on unknown fields, missing
    /// palette slots, or malformed hex colors.
    pub fn from_toml_str(content: &str) -> Result<Self, CaptureError> {
        let raw: RawColorScheme =
            toml::from_str(content).map_err(|source| {
                CaptureError::ColorScheme(format!(
                    "invalid color scheme TOML: {source}"
                ))
            })?;
        if raw.name.trim().is_empty() {
            return Err(CaptureError::ColorScheme(
                "color scheme name must not be empty".to_string(),
            ));
        }
        let colors = TerminalColors {
            foreground: parse_strict_hex("foreground", &raw.foreground)?,
            background: parse_strict_hex("background", &raw.background)?,
            cursor: parse_strict_hex("cursor", &raw.cursor)?,
            selection_foreground: raw
                .selection_foreground
                .as_deref()
                .map(|v| parse_strict_hex("selection-foreground", v))
                .transpose()?,
            selection_background: raw
                .selection_background
                .as_deref()
                .map(|v| parse_strict_hex("selection-background", v))
                .transpose()?,
            palette: [
                parse_strict_hex("palette.black", &raw.palette.black)?,
                parse_strict_hex("palette.red", &raw.palette.red)?,
                parse_strict_hex("palette.green", &raw.palette.green)?,
                parse_strict_hex("palette.yellow", &raw.palette.yellow)?,
                parse_strict_hex("palette.blue", &raw.palette.blue)?,
                parse_strict_hex("palette.magenta", &raw.palette.magenta)?,
                parse_strict_hex("palette.cyan", &raw.palette.cyan)?,
                parse_strict_hex("palette.white", &raw.palette.white)?,
                parse_strict_hex(
                    "palette.bright-black",
                    &raw.palette.bright_black,
                )?,
                parse_strict_hex(
                    "palette.bright-red",
                    &raw.palette.bright_red,
                )?,
                parse_strict_hex(
                    "palette.bright-green",
                    &raw.palette.bright_green,
                )?,
                parse_strict_hex(
                    "palette.bright-yellow",
                    &raw.palette.bright_yellow,
                )?,
                parse_strict_hex(
                    "palette.bright-blue",
                    &raw.palette.bright_blue,
                )?,
                parse_strict_hex(
                    "palette.bright-magenta",
                    &raw.palette.bright_magenta,
                )?,
                parse_strict_hex(
                    "palette.bright-cyan",
                    &raw.palette.bright_cyan,
                )?,
                parse_strict_hex(
                    "palette.bright-white",
                    &raw.palette.bright_white,
                )?,
            ],
        };
        Ok(Self {
            name: raw.name,
            colors,
        })
    }

    /// Applies runtime OSC 4/10/11/12 overrides on top of this scheme's
    /// colors, returning the effective [`TerminalColors`].
    #[must_use]
    pub fn apply_osc_overrides(
        &self,
        overrides: &OscColorOverrides,
    ) -> TerminalColors {
        let mut effective = self.colors;
        if let Some(fg) = overrides.foreground {
            effective.foreground = fg;
        }
        if let Some(bg) = overrides.background {
            effective.background = bg;
        }
        if let Some(cursor) = overrides.cursor {
            effective.cursor = cursor;
        }
        for (slot, color) in overrides.palette.iter().enumerate() {
            if let Some(rgb) = color {
                effective.palette[slot] = *rgb;
            }
        }
        effective
    }
}

fn builtin_toml(name: &str) -> Option<&'static str> {
    match name {
        "default" => {
            Some(include_str!("../../data/color-schemes/default.toml"))
        },
        "tokyo-night" => {
            Some(include_str!("../../data/color-schemes/tokyo-night.toml"))
        },
        "catppuccin-mocha" => Some(include_str!(
            "../../data/color-schemes/catppuccin-mocha.toml"
        )),
        "catppuccin-latte" => Some(include_str!(
            "../../data/color-schemes/catppuccin-latte.toml"
        )),
        "solarized-dark" => {
            Some(include_str!("../../data/color-schemes/solarized-dark.toml"))
        },
        "solarized-light" => Some(include_str!(
            "../../data/color-schemes/solarized-light.toml"
        )),
        "gruvbox-dark" => {
            Some(include_str!("../../data/color-schemes/gruvbox-dark.toml"))
        },
        "gruvbox-light" => {
            Some(include_str!("../../data/color-schemes/gruvbox-light.toml"))
        },
        "monokai" => {
            Some(include_str!("../../data/color-schemes/monokai.toml"))
        },
        "contrast" => {
            Some(include_str!("../../data/color-schemes/contrast.toml"))
        },
        _ => None,
    }
}

/// Parses a strict lowercase `#rrggbb` sRGB hex literal.
fn parse_strict_hex(field: &str, value: &str) -> Result<Rgb, CaptureError> {
    let bytes = value.as_bytes();
    if bytes.len() != 7 || bytes[0] != b'#' {
        return Err(CaptureError::ColorScheme(format!(
            "field '{field}' must be lowercase #rrggbb hex, got '{value}'"
        )));
    }
    for &b in &bytes[1..] {
        if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return Err(CaptureError::ColorScheme(format!(
                "field '{field}' must use strict lowercase #rrggbb hex, got \
                 '{value}'"
            )));
        }
    }
    let r = u8::from_str_radix(&value[1..3], 16).expect("validated hex");
    let g = u8::from_str_radix(&value[3..5], 16).expect("validated hex");
    let b = u8::from_str_radix(&value[5..7], 16).expect("validated hex");
    Ok(Rgb::new(r, g, b))
}
