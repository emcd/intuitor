//! Mode-aware keyboard, bracketed paste, focus, and mouse encoding via
//! `libghostty-vt`.

use libghostty_vt::Terminal;
use libghostty_vt::focus::Event as FocusEvent;
use libghostty_vt::key::{
    Action as KeyAction, Encoder as KeyEncoder, Event as KeyEvent, Key,
    KittyKeyFlags, Mods,
};
use libghostty_vt::mouse::{
    Action as MouseAction, Button as MouseButton, Encoder as MouseEncoder,
    EncoderSize, Event as MouseEvent, Position as MousePosition,
};
use libghostty_vt::terminal::Mode;
use serde::{Deserialize, Serialize};

use super::VtError;

/// Focus event direction for DEC mode 1004 reporting.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum FocusDirection {
    /// Terminal gained focus (`ESC [ I`).
    Gained,
    /// Terminal lost focus (`ESC [ O`).
    Lost,
}

/// Mouse action supported by `send_mouse`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MouseActionKind {
    /// Mouse button press.
    Press,
    /// Mouse button release.
    Release,
    /// Press followed immediately by release.
    Click,
    /// Pointer movement / drag.
    Move,
    /// Scroll wheel up (`Button::Four`).
    ScrollUp,
    /// Scroll wheel down (`Button::Five`).
    ScrollDown,
}

/// Mouse button selection.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MouseButtonKind {
    /// Primary left button.
    #[default]
    Left,
    /// Middle button.
    Middle,
    /// Secondary right button.
    Right,
    /// No button (used for hover `move`).
    None,
}

/// Parsed structured key stroke ready for `libghostty-vt::key::Encoder`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedKey {
    /// Physical/logical `libghostty-vt` key code.
    pub key: Key,
    /// Modifier bitmask.
    pub mods: Mods,
    /// Unmodified base character (populated for printable character keys so
    /// legacy `ctrl+c` / `alt+f` modes encode accurately).
    pub unshifted: Option<char>,
}

/// Parses a structured key specification such as `"enter"`, `"shift+tab"`,
/// `"ctrl+enter"`, `"ctrl+shift+c"`, or `"f5"`.
///
/// # Errors
///
/// Returns [`VtError::InvalidInput`] on empty input, unknown modifiers,
/// duplicate modifiers, or unknown key names.
pub fn parse_key_spec(spec: &str) -> Result<ParsedKey, VtError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(VtError::InvalidInput(
            "key specification must not be empty".to_string(),
        ));
    }
    let parts: Vec<&str> = trimmed.split('+').collect();
    if parts.iter().any(|p| p.is_empty()) {
        return Err(VtError::InvalidInput(format!(
            "malformed key specification '{spec}'"
        )));
    }
    let mut mods = Mods::empty();
    for &m in &parts[..parts.len() - 1] {
        let bit = match m.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => Mods::CTRL,
            "alt" | "option" => Mods::ALT,
            "shift" => Mods::SHIFT,
            "super" | "meta" | "cmd" | "command" => Mods::SUPER,
            other => {
                return Err(VtError::InvalidInput(format!(
                    "unknown key modifier '{other}' in '{spec}'"
                )));
            },
        };
        if mods.contains(bit) {
            return Err(VtError::InvalidInput(format!(
                "duplicate modifier '{m}' in '{spec}'"
            )));
        }
        mods |= bit;
    }
    let base = parts[parts.len() - 1];
    let (key, unshifted) = parse_base_key(base).ok_or_else(|| {
        VtError::InvalidInput(format!("unknown key '{base}' in '{spec}'"))
    })?;
    Ok(ParsedKey {
        key,
        mods,
        unshifted,
    })
}

/// Parses a list of modifier names (`"ctrl"`, `"alt"`, `"shift"`, `"super"`)
/// for mouse events.
///
/// # Errors
///
/// Returns [`VtError::InvalidInput`] on unknown modifier names.
pub fn parse_mouse_mods(modifiers: &[String]) -> Result<Mods, VtError> {
    let mut mods = Mods::empty();
    for m in modifiers {
        let bit = match m.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => Mods::CTRL,
            "alt" | "option" => Mods::ALT,
            "shift" => Mods::SHIFT,
            "super" | "meta" | "cmd" | "command" => Mods::SUPER,
            other => {
                return Err(VtError::InvalidInput(format!(
                    "unknown mouse modifier '{other}'"
                )));
            },
        };
        mods |= bit;
    }
    Ok(mods)
}

/// Encodes a parsed structured key against the live terminal state.
///
/// # Errors
///
/// Returns [`VtError::Encode`] if `libghostty-vt` fails to encode the key.
pub fn encode_key(
    term: &Terminal<'static, 'static>,
    encoder: &mut KeyEncoder<'static>,
    parsed: ParsedKey,
    kitty_keyboard_enabled: bool,
) -> Result<Vec<u8>, VtError> {
    encoder.set_options_from_terminal(term);
    if !kitty_keyboard_enabled {
        encoder.set_kitty_flags(KittyKeyFlags::DISABLED);
    }
    let mut event = KeyEvent::new()
        .map_err(|e| VtError::Encode(format!("key event init failed: {e}")))?;
    event.set_action(KeyAction::Press);
    event.set_key(parsed.key);
    event.set_mods(parsed.mods);
    if let Some(ch) = parsed.unshifted {
        event.set_unshifted_codepoint(ch);
        event.set_utf8(Some(ch.to_string()));
    }
    let mut out = Vec::new();
    encoder
        .encode_to_vec(&event, &mut out)
        .map_err(|e| VtError::Encode(format!("key encode failed: {e}")))?;
    Ok(out)
}

/// Encodes literal UTF-8 text or bracketed paste (wrapping with
/// `ESC[200~...ESC[201~` when `paste == true` and DEC mode 2004 is active).
#[must_use]
pub fn encode_text_or_paste(
    term: &Terminal<'static, 'static>,
    text: &str,
    paste: bool,
) -> Vec<u8> {
    if paste && term.mode(Mode::BRACKETED_PASTE).unwrap_or(false) {
        let mut out = Vec::with_capacity(text.len() + 12);
        out.extend_from_slice(b"\x1b[200~");
        out.extend_from_slice(text.as_bytes());
        out.extend_from_slice(b"\x1b[201~");
        out
    } else {
        text.as_bytes().to_vec()
    }
}

/// Encodes a DEC mode 1004 focus event when focus reporting is active on the
/// terminal; returns empty bytes when inactive.
///
/// # Errors
///
/// Returns [`VtError::Encode`] if focus encoding fails unexpectedly.
pub fn encode_focus(
    term: &Terminal<'static, 'static>,
    direction: FocusDirection,
) -> Result<Vec<u8>, VtError> {
    if !term.mode(Mode::FOCUS_EVENT).unwrap_or(false) {
        return Ok(Vec::new());
    }
    let ev = match direction {
        FocusDirection::Gained => FocusEvent::Gained,
        FocusDirection::Lost => FocusEvent::Lost,
    };
    let mut buf = [0u8; 16];
    let len = ev
        .encode(&mut buf)
        .map_err(|e| VtError::Encode(format!("focus encode failed: {e}")))?;
    Ok(buf[..len].to_vec())
}

/// Encodes a mouse event at 0-based cell `(col, row)` against the terminal's
/// active mouse tracking and format modes.
///
/// # Errors
///
/// Returns [`VtError::InvalidInput`] for out-of-bounds cell coordinates or
/// [`VtError::Encode`] on encoder failure.
#[allow(clippy::too_many_arguments)]
pub fn encode_mouse(
    term: &Terminal<'static, 'static>,
    encoder: &mut MouseEncoder<'static>,
    cols: u16,
    rows: u16,
    cell_width: u32,
    cell_height: u32,
    action: MouseActionKind,
    button: MouseButtonKind,
    mods: Mods,
    col: u16,
    row: u16,
) -> Result<Vec<u8>, VtError> {
    if col >= cols || row >= rows {
        return Err(VtError::InvalidInput(format!(
            "mouse cell ({col}, {row}) out of bounds for {cols}x{rows} \
             viewport"
        )));
    }
    let encode_one = |enc: &mut MouseEncoder<'static>,
                      act: MouseAction,
                      btn: Option<MouseButton>,
                      any_pressed: bool|
     -> Result<Vec<u8>, VtError> {
        enc.set_options_from_terminal(term)
            .set_size(EncoderSize {
                screen_width: u32::from(cols) * cell_width,
                screen_height: u32::from(rows) * cell_height,
                cell_width,
                cell_height,
                padding_top: 0,
                padding_bottom: 0,
                padding_right: 0,
                padding_left: 0,
            })
            .set_any_button_pressed(any_pressed);
        let mut ev = MouseEvent::new().map_err(|e| {
            VtError::Encode(format!("mouse event init failed: {e}"))
        })?;
        ev.set_action(act);
        ev.set_button(btn);
        ev.set_mods(mods);
        ev.set_position(MousePosition {
            x: (f32::from(col) + 0.5) * cell_width as f32,
            y: (f32::from(row) + 0.5) * cell_height as f32,
        });
        let mut out = Vec::new();
        enc.encode_to_vec(&ev, &mut out).map_err(|e| {
            VtError::Encode(format!("mouse encode failed: {e}"))
        })?;
        Ok(out)
    };
    let mapped_button = match button {
        MouseButtonKind::Left => Some(MouseButton::Left),
        MouseButtonKind::Middle => Some(MouseButton::Middle),
        MouseButtonKind::Right => Some(MouseButton::Right),
        MouseButtonKind::None => None,
    };
    match action {
        MouseActionKind::Press => {
            encode_one(encoder, MouseAction::Press, mapped_button, false)
        },
        MouseActionKind::Release => {
            encode_one(encoder, MouseAction::Release, mapped_button, true)
        },
        MouseActionKind::Click => {
            let mut bytes =
                encode_one(encoder, MouseAction::Press, mapped_button, false)?;
            bytes.extend(encode_one(
                encoder,
                MouseAction::Release,
                mapped_button,
                true,
            )?);
            Ok(bytes)
        },
        MouseActionKind::Move => encode_one(
            encoder,
            MouseAction::Motion,
            mapped_button,
            mapped_button.is_some(),
        ),
        MouseActionKind::ScrollUp => encode_one(
            encoder,
            MouseAction::Press,
            Some(MouseButton::Four),
            false,
        ),
        MouseActionKind::ScrollDown => encode_one(
            encoder,
            MouseAction::Press,
            Some(MouseButton::Five),
            false,
        ),
    }
}

fn parse_base_key(name: &str) -> Option<(Key, Option<char>)> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "enter" | "return" => Some((Key::Enter, None)),
        "tab" => Some((Key::Tab, None)),
        "escape" | "esc" => Some((Key::Escape, None)),
        "backspace" | "bs" => Some((Key::Backspace, None)),
        "delete" | "del" => Some((Key::Delete, None)),
        "insert" | "ins" => Some((Key::Insert, None)),
        "up" | "arrow_up" => Some((Key::ArrowUp, None)),
        "down" | "arrow_down" => Some((Key::ArrowDown, None)),
        "left" | "arrow_left" => Some((Key::ArrowLeft, None)),
        "right" | "arrow_right" => Some((Key::ArrowRight, None)),
        "home" => Some((Key::Home, None)),
        "end" => Some((Key::End, None)),
        "pageup" | "page_up" | "pgup" => Some((Key::PageUp, None)),
        "pagedown" | "page_down" | "pgdn" => Some((Key::PageDown, None)),
        "space" => Some((Key::Space, Some(' '))),
        "f1" => Some((Key::F1, None)),
        "f2" => Some((Key::F2, None)),
        "f3" => Some((Key::F3, None)),
        "f4" => Some((Key::F4, None)),
        "f5" => Some((Key::F5, None)),
        "f6" => Some((Key::F6, None)),
        "f7" => Some((Key::F7, None)),
        "f8" => Some((Key::F8, None)),
        "f9" => Some((Key::F9, None)),
        "f10" => Some((Key::F10, None)),
        "f11" => Some((Key::F11, None)),
        "f12" => Some((Key::F12, None)),
        _ => {
            let mut chars = lower.chars();
            let ch = chars.next()?;
            if chars.next().is_some() {
                return None;
            }
            let key = match ch {
                'a' => Key::A,
                'b' => Key::B,
                'c' => Key::C,
                'd' => Key::D,
                'e' => Key::E,
                'f' => Key::F,
                'g' => Key::G,
                'h' => Key::H,
                'i' => Key::I,
                'j' => Key::J,
                'k' => Key::K,
                'l' => Key::L,
                'm' => Key::M,
                'n' => Key::N,
                'o' => Key::O,
                'p' => Key::P,
                'q' => Key::Q,
                'r' => Key::R,
                's' => Key::S,
                't' => Key::T,
                'u' => Key::U,
                'v' => Key::V,
                'w' => Key::W,
                'x' => Key::X,
                'y' => Key::Y,
                'z' => Key::Z,
                '0' => Key::Digit0,
                '1' => Key::Digit1,
                '2' => Key::Digit2,
                '3' => Key::Digit3,
                '4' => Key::Digit4,
                '5' => Key::Digit5,
                '6' => Key::Digit6,
                '7' => Key::Digit7,
                '8' => Key::Digit8,
                '9' => Key::Digit9,
                '-' => Key::Minus,
                '=' => Key::Equal,
                '[' => Key::BracketLeft,
                ']' => Key::BracketRight,
                '\\' => Key::Backslash,
                ';' => Key::Semicolon,
                '\'' => Key::Quote,
                '`' => Key::Backquote,
                ',' => Key::Comma,
                '.' => Key::Period,
                '/' => Key::Slash,
                _ => return None,
            };
            Some((key, Some(ch)))
        },
    }
}
