//! Streaming Kitty graphics APC ingress guard enforcing pre-expansion bounds
//! and atomic chunked-transfer buffering before forwarding child bytes to
//! `libghostty-vt::Terminal::vt_write`.

/// Maximum bytes buffered for a single Kitty APC sequence (4 MiB).
pub const MAX_KITTY_APC_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accumulated decoded payload bytes across a multi-APC chunked
/// (`m=1`..`m=0`) Kitty transmission (16 MiB).
pub const MAX_KITTY_CHUNKED_BYTES: usize = 16 * 1024 * 1024;

/// Maximum raw wire bytes buffered for an in-flight chunked (`m=1`..`m=0`)
/// Kitty transmission (base64 expansion of 16 MiB plus framing overhead).
const MAX_KITTY_CHUNKED_WIRE_BYTES: usize = 22 * 1024 * 1024;

/// Maximum raw image dimension (`s` or `v`) accepted for non-PNG Kitty
/// transmissions (pixels).
pub const MAX_KITTY_RAW_DIMENSION: u32 = 4_096;

/// Maximum raw decoded image byte size (`s * v * bpp`) accepted for non-PNG
/// Kitty transmissions (16 MiB).
pub const MAX_KITTY_RAW_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Normal,
    SawEsc,
    SawApcStart,
    InKittyApc,
    InKittyApcSawEsc,
    DropKittyApc,
    DropKittyApcSawEsc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApcDecision {
    ForwardNow,
    BufferChunk,
    FlushChunked,
    Drop,
}

/// Stateful VT byte-stream filter that inspects Kitty graphics APC sequences
/// (`ESC _ G ... ST`) before `vt_write`, dropping oversized raw RGB(A)
/// (`f=24`/`f=32`), oversized chunked (`m=1`), non-direct (`t=f/t/s`), and
/// zlib-compressed (`o=z`) transmissions before expansion.
///
/// Multi-APC chunked (`m=1`..`m=0`) transfers are buffered atomically within
/// [`MAX_KITTY_CHUNKED_WIRE_BYTES`] and forwarded to `libghostty-vt` ONLY once
/// the terminal `m=0` chunk passes validation, ensuring a rejected tail never
/// leaves `libghostty-vt` stuck in a partial chunked transfer state.
#[derive(Debug)]
pub struct KittyIngressFilter {
    state: State,
    apc_buf: Vec<u8>,
    pending_chunked_apcs: Vec<u8>,
    chunked_active: bool,
    chunked_rejected: bool,
    chunked_accumulated: usize,
    dropped_count: u64,
}

impl Default for KittyIngressFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl KittyIngressFilter {
    /// Creates a fresh streaming ingress filter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: State::Normal,
            apc_buf: Vec::new(),
            pending_chunked_apcs: Vec::new(),
            chunked_active: false,
            chunked_rejected: false,
            chunked_accumulated: 0,
            dropped_count: 0,
        }
    }

    /// Returns the count of Kitty APC sequences rejected/dropped before
    /// `vt_write`.
    #[must_use]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    /// Filters `input` bytes and returns sanitized bytes safe to feed into
    /// `Terminal::vt_write`.
    pub fn filter(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            match self.state {
                State::Normal => {
                    if b == 0x1b {
                        self.state = State::SawEsc;
                    } else {
                        out.push(b);
                    }
                },
                State::SawEsc => {
                    if b == b'_' {
                        self.state = State::SawApcStart;
                    } else if b == 0x1b {
                        out.push(0x1b);
                    } else {
                        out.push(0x1b);
                        out.push(b);
                        self.state = State::Normal;
                    }
                },
                State::SawApcStart => {
                    if b == b'G' {
                        self.apc_buf.clear();
                        self.state = State::InKittyApc;
                    } else {
                        out.push(0x1b);
                        out.push(b'_');
                        if b == 0x1b {
                            self.state = State::SawEsc;
                        } else {
                            out.push(b);
                            self.state = State::Normal;
                        }
                    }
                },
                State::InKittyApc => {
                    if b == 0x1b {
                        self.state = State::InKittyApcSawEsc;
                    } else if b == 0x07 {
                        self.finish_kitty_apc(&mut out, false);
                        self.state = State::Normal;
                    } else if self.apc_buf.len() >= MAX_KITTY_APC_BYTES {
                        self.abort_oversized_apc();
                        self.state = State::DropKittyApc;
                    } else {
                        self.apc_buf.push(b);
                    }
                },
                State::InKittyApcSawEsc => {
                    if b == b'\\' {
                        self.finish_kitty_apc(&mut out, true);
                        self.state = State::Normal;
                    } else if self.apc_buf.len() + 2 > MAX_KITTY_APC_BYTES {
                        self.abort_oversized_apc();
                        self.state = State::DropKittyApc;
                    } else {
                        self.apc_buf.push(0x1b);
                        self.apc_buf.push(b);
                        self.state = State::InKittyApc;
                    }
                },
                State::DropKittyApc => {
                    if b == 0x1b {
                        self.state = State::DropKittyApcSawEsc;
                    } else if b == 0x07 {
                        self.state = State::Normal;
                    }
                },
                State::DropKittyApcSawEsc => {
                    if b == b'\\' {
                        self.state = State::Normal;
                    } else if b != 0x1b {
                        self.state = State::DropKittyApc;
                    }
                },
            }
        }
        out
    }

    fn abort_oversized_apc(&mut self) {
        self.apc_buf.clear();
        self.discard_pending_chunks();
        self.dropped_count += 1;
        if self.chunked_active {
            self.chunked_rejected = true;
        }
    }

    fn finish_kitty_apc(&mut self, out: &mut Vec<u8>, st_terminator: bool) {
        let decision = self.classify_kitty_apc(st_terminator);
        match decision {
            ApcDecision::ForwardNow => {
                append_wire_apc(out, &self.apc_buf, st_terminator);
            },
            ApcDecision::BufferChunk => {
                append_wire_apc(
                    &mut self.pending_chunked_apcs,
                    &self.apc_buf,
                    st_terminator,
                );
            },
            ApcDecision::FlushChunked => {
                out.extend_from_slice(&self.pending_chunked_apcs);
                append_wire_apc(out, &self.apc_buf, st_terminator);
                self.reset_chunk_state(false);
            },
            ApcDecision::Drop => {
                self.dropped_count += 1;
            },
        }
        self.apc_buf.clear();
    }

    fn classify_kitty_apc(&mut self, st_terminator: bool) -> ApcDecision {
        let (header, payload) =
            match self.apc_buf.iter().position(|&b| b == b';') {
                Some(pos) => (&self.apc_buf[..pos], &self.apc_buf[pos + 1..]),
                None => (self.apc_buf.as_slice(), &[][..]),
            };
        let header_str = match std::str::from_utf8(header) {
            Ok(s) => s,
            Err(_) => {
                self.reset_chunk_state(false);
                return ApcDecision::Drop;
            },
        };
        let mut has_action = false;
        let mut format: Option<u32> = None;
        let mut width: Option<u32> = None;
        let mut height: Option<u32> = None;
        let mut more_chunks: Option<u32> = None;
        let mut has_compression = false;
        let mut non_direct_medium = false;

        for pair in header_str.split(',') {
            if pair.is_empty() {
                continue;
            }
            let Some((key, val)) = pair.split_once('=') else {
                continue;
            };
            match key {
                "a" => has_action = true,
                "f" => format = val.parse::<u32>().ok(),
                "s" => width = val.parse::<u32>().ok(),
                "v" => height = val.parse::<u32>().ok(),
                "m" => more_chunks = val.parse::<u32>().ok(),
                "o" => has_compression = !val.is_empty(),
                "t" => non_direct_medium = val != "d",
                _ => {},
            }
        }
        let payload_len = payload.len();

        // If a brand-new Kitty action starts while an earlier chunked transfer
        // never sent `m=0`, discard the abandoned buffer cleanly so the fresh
        // command starts synchronized.
        if self.chunked_active && has_action {
            self.reset_chunk_state(false);
        }

        let is_more = more_chunks == Some(1);
        if self.chunked_active && self.chunked_rejected {
            if !is_more {
                self.reset_chunk_state(false);
            }
            return ApcDecision::Drop;
        }

        // Reject zlib compression (`o=z`) before expansion.
        if has_compression {
            self.reject_chunk_or_reset(is_more);
            return ApcDecision::Drop;
        }
        // Reject non-direct transmission media (`t=f`, `t=t`, `t=s`).
        if non_direct_medium {
            self.reject_chunk_or_reset(is_more);
            return ApcDecision::Drop;
        }

        // Enforce raw RGB(A) pre-expansion dimension and byte limits.
        let is_raw = !matches!(format, Some(100));
        if is_raw {
            let bpp: usize = match format {
                Some(24) => 3,
                _ => 4,
            };
            if let Some(w) = width
                && w > MAX_KITTY_RAW_DIMENSION
            {
                self.reject_chunk_or_reset(is_more);
                return ApcDecision::Drop;
            }
            if let Some(h) = height
                && h > MAX_KITTY_RAW_DIMENSION
            {
                self.reject_chunk_or_reset(is_more);
                return ApcDecision::Drop;
            }
            if let (Some(w), Some(h)) = (width, height) {
                let bytes = (w as usize)
                    .checked_mul(h as usize)
                    .and_then(|px| px.checked_mul(bpp));
                if bytes.is_none_or(|b| b > MAX_KITTY_RAW_BYTES) {
                    self.reject_chunk_or_reset(is_more);
                    return ApcDecision::Drop;
                }
            }
        }

        let decoded_est = payload_len.div_ceil(4).saturating_mul(3);
        let wire_len =
            3 + self.apc_buf.len() + if st_terminator { 2 } else { 1 };

        if self.chunked_active || is_more {
            if !self.chunked_active {
                self.chunked_active = true;
                self.chunked_rejected = false;
                self.chunked_accumulated = 0;
            }
            self.chunked_accumulated =
                self.chunked_accumulated.saturating_add(decoded_est);
            let next_wire =
                self.pending_chunked_apcs.len().saturating_add(wire_len);
            if self.chunked_accumulated > MAX_KITTY_CHUNKED_BYTES
                || next_wire > MAX_KITTY_CHUNKED_WIRE_BYTES
            {
                self.reject_chunk_or_reset(is_more);
                return ApcDecision::Drop;
            }
            if is_more {
                ApcDecision::BufferChunk
            } else {
                ApcDecision::FlushChunked
            }
        } else if decoded_est > MAX_KITTY_CHUNKED_BYTES {
            ApcDecision::Drop
        } else {
            ApcDecision::ForwardNow
        }
    }

    fn reject_chunk_or_reset(&mut self, is_more: bool) {
        self.discard_pending_chunks();
        if is_more {
            self.chunked_active = true;
            self.chunked_rejected = true;
            self.chunked_accumulated = 0;
        } else {
            self.reset_chunk_state(false);
        }
    }

    fn discard_pending_chunks(&mut self) {
        self.pending_chunked_apcs.clear();
        self.pending_chunked_apcs.shrink_to(0);
    }

    fn reset_chunk_state(&mut self, rejected: bool) {
        self.discard_pending_chunks();
        self.chunked_active = false;
        self.chunked_rejected = rejected;
        self.chunked_accumulated = 0;
    }
}

fn append_wire_apc(dst: &mut Vec<u8>, body: &[u8], st_terminator: bool) {
    dst.extend_from_slice(b"\x1b_G");
    dst.extend_from_slice(body);
    if st_terminator {
        dst.extend_from_slice(b"\x1b\\");
    } else {
        dst.push(0x07);
    }
}
