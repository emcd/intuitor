//! Conservative allow-side and dual exact-or-folded deny-side full-match
//! regexes for Windows execution confinement.

use regex::{Regex, RegexBuilder};

use super::super::ConfigurationError;
use super::super::confinement_env::compile_full_match_regex;

/// Returns `true` only when `pattern` is pure ASCII and contains no inline
/// flag modifiers (`(?u`, `(?i`, `(?-i`, etc.) or hex/Unicode/property
/// escapes (`\x`, `\u`, `\U`, `\p`, `\P`) that could re-enable Unicode case
/// folding or override explicit inline flags under automatic ASCII folding.
fn pattern_is_safe_for_ascii_folding(pattern: &str) -> bool {
    if !pattern.is_ascii() {
        return false;
    }
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if let Some(&next) = bytes.get(i + 1) {
                    if matches!(next, b'x' | b'u' | b'U' | b'p' | b'P') {
                        return false;
                    }
                    i += 2;
                } else {
                    return false;
                }
            },
            b'(' if bytes.get(i + 1) == Some(&b'?') => {
                if bytes.get(i + 2) != Some(&b':') {
                    return false;
                }
                i += 3;
            },
            _ => i += 1,
        }
    }
    true
}

/// Conservative allow-side command/path regex supporting exact matching by
/// default and ASCII-only folding ONLY on verified case-insensitive Windows
/// ancestry with pure-ASCII subjects and strictly ASCII-safe patterns
/// (preventing Unicode Kelvin-sign `U+212A` vs `K` spoofing in either
/// direction and preserving explicit inline flags).
#[derive(Debug, Clone)]
pub struct AllowRegex {
    /// Original pattern string.
    pub pattern: String,
    /// Exact anchored full-match regex (`\A(?:<PATTERN>)\z`).
    pub exact: Regex,
    /// Optional ASCII-only case-insensitive regex (`unicode(false)` +
    /// `case_insensitive(true)`), compiled ONLY when the pattern is provably
    /// ASCII-only without flag-modifying groups or Unicode escapes, and used
    /// ONLY when Windows ancestry is positively verified case-insensitive AND
    /// the subject is pure ASCII.
    pub ascii_folded: Option<Regex>,
}

impl AllowRegex {
    /// Compiles an allow-side command or command-path full-match regex.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigurationError::InvalidPolicy`] if `pattern` fails to
    /// compile.
    pub fn compile(
        context: &str,
        pattern: &str,
    ) -> Result<Self, ConfigurationError> {
        let exact = compile_full_match_regex(context, pattern)?;
        let ascii_folded = if pattern_is_safe_for_ascii_folding(pattern) {
            let anchored = format!(r"\A(?:{pattern})\z");
            RegexBuilder::new(&anchored)
                .multi_line(false)
                .dot_matches_new_line(false)
                .unicode(false)
                .case_insensitive(true)
                .build()
                .ok()
        } else {
            None
        };
        Ok(Self {
            pattern: pattern.to_string(),
            exact,
            ascii_folded,
        })
    }

    /// Evaluates this allow regex using Unix exact semantics.
    #[must_use]
    pub fn matches_exact(&self, subject: &str) -> bool {
        self.exact.is_match(subject)
    }

    /// Evaluates this allow regex using Windows conservative semantics: exact
    /// match always allowed; automatic ASCII-only folding permitted ONLY when
    /// `verified_case_insensitive` is `true`, `subject.is_ascii()`, and the
    /// pattern has no Unicode/flag constructs that could widen matching.
    #[must_use]
    pub fn matches_windows(
        &self,
        subject: &str,
        verified_case_insensitive: bool,
    ) -> bool {
        if self.exact.is_match(subject) {
            return true;
        }
        if verified_case_insensitive && subject.is_ascii() {
            return self
                .ascii_folded
                .as_ref()
                .is_some_and(|re| re.is_match(subject));
        }
        false
    }
}

/// Dual-branch deny regex evaluating exact OR folded on Windows so negated
/// character classes (e.g., `[^a]` matching `"A"`) never lose exact matches
/// while case variants (`CMD` against `^cmd$`) and local inline flags
/// (`(?-i:...)`) remain respected.
#[derive(Debug, Clone)]
pub struct DualRegex {
    /// Original pattern string.
    pub pattern: String,
    /// Exact anchored full-match regex.
    pub exact: Regex,
    /// Outer `case_insensitive(true)` anchored full-match regex.
    pub folded: Regex,
}

impl DualRegex {
    /// Compiles a deny-side full-match regex with both exact and folded
    /// branches.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigurationError::InvalidPolicy`] if `pattern` fails to
    /// compile.
    pub fn compile(
        context: &str,
        pattern: &str,
    ) -> Result<Self, ConfigurationError> {
        let exact = compile_full_match_regex(context, pattern)?;
        let anchored = format!(r"\A(?:{pattern})\z");
        let folded = RegexBuilder::new(&anchored)
            .multi_line(false)
            .dot_matches_new_line(false)
            .case_insensitive(true)
            .build()
            .map_err(|source| {
                ConfigurationError::InvalidPolicy(format!(
                    "invalid folded regex for {context}: {source}"
                ))
            })?;
        Ok(Self {
            pattern: pattern.to_string(),
            exact,
            folded,
        })
    }

    /// Evaluates exact-only matching (Unix).
    #[must_use]
    pub fn matches_exact(&self, subject: &str) -> bool {
        self.exact.is_match(subject)
    }

    /// Evaluates Windows dual exact-OR-folded matching.
    #[must_use]
    pub fn matches_windows(&self, subject: &str) -> bool {
        self.exact.is_match(subject) || self.folded.is_match(subject)
    }

    /// Evaluates platform-appropriate deny matching.
    #[must_use]
    pub fn matches_platform(&self, subject: &str) -> bool {
        if cfg!(windows) {
            self.matches_windows(subject)
        } else {
            self.matches_exact(subject)
        }
    }
}
