//! Dual exact-or-folded deny-side full-match regexes for Windows execution
//! confinement (`envvar-regex`).

use regex::{Regex, RegexBuilder};

use super::super::ConfigurationError;
use super::super::confinement_env::compile_full_match_regex;

/// Dual-branch deny regex evaluating exact OR folded on Windows so negated
/// character classes (e.g., `[^a]` matching `"A"`) never lose exact matches
/// while case variants and local inline flags (`(?-i:...)`) remain respected.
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
