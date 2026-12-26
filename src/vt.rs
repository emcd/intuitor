//! `libghostty-vt` terminal state adapter, owned PNG decoding, Kitty ingress
//! hardening, and `TerminalFrame` extraction.

pub mod engine;
pub mod ingress;
pub mod input;
pub mod png_decoder;

use thiserror::Error;

pub use engine::{
    DEFAULT_MAX_SCROLLBACK, KITTY_IMAGE_STORAGE_LIMIT_DEFAULT, VtCapabilities,
    VtEngine,
};
pub use ingress::{
    KittyIngressFilter, MAX_KITTY_APC_BYTES, MAX_KITTY_CHUNKED_BYTES,
    MAX_KITTY_RAW_BYTES, MAX_KITTY_RAW_DIMENSION,
};
pub use input::{
    FocusDirection, MouseActionKind, MouseButtonKind, ParsedKey,
    parse_key_spec,
};
pub use png_decoder::{
    LocalPngDecoder, MAX_KITTY_PNG_BYTES, MAX_KITTY_PNG_DIMENSION,
    ensure_png_decoder_installed,
};

/// Errors returned by the `vt` adapter subsystem.
#[derive(Debug, Error)]
pub enum VtError {
    /// Failed to initialize `libghostty-vt` terminal or hardening setters.
    #[error("VT initialization failed: {0}")]
    Init(String),
    /// Failed to query or mutate live `libghostty-vt` terminal state.
    #[error("VT state error: {0}")]
    State(String),
    /// Invalid caller key, modifier, or mouse input parameters.
    #[error("invalid terminal input: {0}")]
    InvalidInput(String),
    /// Failed to encode keyboard, focus, or mouse sequence.
    #[error("terminal input encode failed: {0}")]
    Encode(String),
}
