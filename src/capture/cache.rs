//! Private tool-owned managed disk artifact cache (`<cache_dir>/captures/`).

#[cfg(windows)]
#[path = "cache_win.rs"]
pub mod windows_acl;

use std::fs;
#[cfg(not(windows))]
use std::fs::OpenOptions;
#[cfg(not(windows))]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use uuid::Uuid;

use super::CaptureError;
use super::encode::ImageFormat;

/// Subdirectory under `<cache_dir>` owned exclusively by Intuitor captures.
pub const CAPTURES_SUBDIR: &str = "captures";

/// Metadata for a screenshot published into the managed disk cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedArtifact {
    /// Canonical filesystem path to the published capture file.
    pub path: PathBuf,
    /// Image format.
    pub format: ImageFormat,
    /// MIME media type.
    pub mime_type: &'static str,
    /// Encoded file size in bytes.
    pub byte_length: usize,
    /// Lowercase 64-char SHA-256 hex digest of file bytes.
    pub sha256: String,
}

/// Serialized, fail-closed manager for `<cache_dir>/captures/`.
#[derive(Debug)]
pub struct ArtifactCache {
    cache_root: PathBuf,
    max_files: usize,
    lock: Mutex<()>,
}

impl ArtifactCache {
    /// Constructs a new [`ArtifactCache`] rooted at `cache_root` retaining at
    /// most `max_files` managed capture files.
    #[must_use]
    pub fn new(cache_root: PathBuf, max_files: usize) -> Self {
        Self {
            cache_root,
            max_files: max_files.max(1),
            lock: Mutex::new(()),
        }
    }

    /// Returns the `<cache_dir>/captures` directory path.
    #[must_use]
    pub fn captures_dir(&self) -> PathBuf {
        self.cache_root.join(CAPTURES_SUBDIR)
    }

    /// Builds the canonical managed capture filename for `(session_id, seq,
    /// sha256_hex, format)`.
    #[must_use]
    pub fn managed_filename(
        session_id: Uuid,
        seq: u64,
        sha256_hex: &str,
        format: ImageFormat,
    ) -> String {
        let short_hash: String = sha256_hex.chars().take(16).collect();
        format!(
            "intuitor-{}-{seq}-{short_hash}.{}",
            session_id.simple(),
            format.extension()
        )
    }

    /// Validates `<cache_dir>/captures/`, writes `bytes` via an exclusive
    /// `0600` `O_NOFOLLOW` temp file, publishes it with no-clobber semantics,
    /// and evicts excess managed files beyond `max_files`.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::CacheFailed`] if directory safety checks fail,
    /// writing fails, or the target final filename is already occupied.
    pub fn store(
        &self,
        session_id: Uuid,
        seq: u64,
        format: ImageFormat,
        sha256_hex: &str,
        bytes: &[u8],
    ) -> Result<CachedArtifact, CaptureError> {
        let _guard = self.lock.lock().map_err(|_| {
            CaptureError::CacheFailed("cache mutex poisoned".to_string())
        })?;
        let captures_dir = self.ensure_verified_captures_dir()?;
        let final_name =
            Self::managed_filename(session_id, seq, sha256_hex, format);
        let final_path = captures_dir.join(&final_name);
        let tmp_name =
            format!(".intuitor-tmp-{}.tmp", Uuid::new_v4().simple());
        let tmp_path = captures_dir.join(&tmp_name);

        write_exclusive_temp(&tmp_path, bytes)?;
        if let Err(err) = publish_no_clobber(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        evict_excess_managed(&captures_dir, self.max_files)?;
        let canonical = fs::canonicalize(&final_path).map_err(|source| {
            CaptureError::CacheFailed(format!(
                "failed to canonicalize published capture '{}': {source}",
                final_path.display()
            ))
        })?;
        Ok(CachedArtifact {
            path: canonical,
            format,
            mime_type: format.mime_type(),
            byte_length: bytes.len(),
            sha256: sha256_hex.to_string(),
        })
    }

    fn ensure_verified_captures_dir(&self) -> Result<PathBuf, CaptureError> {
        let dir = self.captures_dir();
        match fs::symlink_metadata(&dir) {
            Ok(meta) => {
                verify_dir_metadata(&dir, &meta)?;
                Ok(dir)
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = dir.parent() {
                    fs::create_dir_all(parent).map_err(|source| {
                        CaptureError::CacheFailed(format!(
                            "failed to create cache root '{}': {source}",
                            parent.display()
                        ))
                    })?;
                }
                create_private_dir(&dir)?;
                let meta = fs::symlink_metadata(&dir).map_err(|source| {
                    CaptureError::CacheFailed(format!(
                        "failed to stat created captures dir '{}': {source}",
                        dir.display()
                    ))
                })?;
                verify_dir_metadata(&dir, &meta)?;
                Ok(dir)
            },
            Err(source) => Err(CaptureError::CacheFailed(format!(
                "failed to stat captures dir '{}': {source}",
                dir.display()
            ))),
        }
    }
}

fn create_private_dir(dir: &Path) -> Result<(), CaptureError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|source| {
                CaptureError::CacheFailed(format!(
                    "failed to create private captures dir '{}': {source}",
                    dir.display()
                ))
            })
    }
    #[cfg(windows)]
    {
        windows_acl::create_private_dir_windows(dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir(dir).map_err(|source| {
            CaptureError::CacheFailed(format!(
                "failed to create captures dir '{}': {source}",
                dir.display()
            ))
        })
    }
}

fn verify_dir_metadata(
    dir: &Path,
    meta: &fs::Metadata,
) -> Result<(), CaptureError> {
    if meta.file_type().is_symlink() {
        return Err(CaptureError::CacheFailed(format!(
            "captures directory '{}' must not be a symlink",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(CaptureError::CacheFailed(format!(
            "captures path '{}' is not a directory",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(CaptureError::CacheFailed(format!(
                "captures directory '{}' owned by uid {}, expected {euid}",
                dir.display(),
                meta.uid()
            )));
        }
        let perms = meta.mode() & 0o777;
        if (perms & 0o077) != 0 {
            return Err(CaptureError::CacheFailed(format!(
                "captures directory '{}' has unsafe mode {:04o} (expected \
                 private 0700)",
                dir.display(),
                perms
            )));
        }
    }
    #[cfg(windows)]
    {
        windows_acl::verify_dir_windows(dir)?;
    }
    Ok(())
}

fn write_exclusive_temp(
    path: &Path,
    bytes: &[u8],
) -> Result<(), CaptureError> {
    #[cfg(windows)]
    {
        windows_acl::write_exclusive_temp_windows(path, bytes)
    }
    #[cfg(not(windows))]
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(path).map_err(|source| {
            CaptureError::CacheFailed(format!(
                "failed to create exclusive temp file '{}': {source}",
                path.display()
            ))
        })?;
        if let Err(source) = file.write_all(bytes).and_then(|()| file.flush())
        {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(CaptureError::CacheFailed(format!(
                "failed to write temp capture '{}': {source}",
                path.display()
            )));
        }
        Ok(())
    }
}

fn publish_no_clobber(
    tmp_path: &Path,
    final_path: &Path,
) -> Result<(), CaptureError> {
    // POSIX `link(2)` fails atomically with `EEXIST` if `final_path` already
    // exists (including symlinks) and never clobbers an occupied target.
    fs::hard_link(tmp_path, final_path).map_err(|source| {
        CaptureError::CacheFailed(format!(
            "no-clobber publication to '{}' failed: {source}",
            final_path.display()
        ))
    })?;
    if let Err(source) = fs::remove_file(tmp_path) {
        return Err(CaptureError::CacheFailed(format!(
            "failed to remove published temp link '{}': {source}",
            tmp_path.display()
        )));
    }
    Ok(())
}

fn evict_excess_managed(
    captures_dir: &Path,
    max_files: usize,
) -> Result<(), CaptureError> {
    let entries = fs::read_dir(captures_dir).map_err(|source| {
        CaptureError::CacheFailed(format!(
            "failed to scan captures dir '{}': {source}",
            captures_dir.display()
        ))
    })?;
    let mut managed: Vec<(SystemTime, String, PathBuf)> = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|source| {
            CaptureError::CacheFailed(format!(
                "failed reading captures dir entry in '{}': {source}",
                captures_dir.display()
            ))
        })?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(CaptureError::CacheFailed(format!(
                    "failed to stat cache entry '{}': {source}",
                    path.display()
                )));
            },
        };
        // `symlink_metadata().file_type().is_file()` is false for symlinks and
        // directories; additionally reject Windows reparse points explicitly.
        if !meta.file_type().is_file() {
            continue;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                continue;
            }
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !is_managed_capture_filename(&name) {
            continue;
        }
        let mtime = meta.modified().map_err(|source| {
            CaptureError::CacheFailed(format!(
                "failed reading mtime for '{}': {source}",
                path.display()
            ))
        })?;
        managed.push((mtime, name, path));
    }
    if managed.len() <= max_files {
        return Ok(());
    }
    managed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let excess = managed.len() - max_files;
    for (_, _, path) in managed.into_iter().take(excess) {
        if let Err(source) = fs::remove_file(&path)
            && source.kind() != std::io::ErrorKind::NotFound
        {
            return Err(CaptureError::CacheFailed(format!(
                "failed to evict capture '{}': {source}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Validates whether `name` belongs strictly to Intuitor's managed final
/// capture filename namespace:
/// `intuitor-<32 lowercase hex>-<digits>-<16 lowercase hex>.(png|webp)`.
#[must_use]
pub fn is_managed_capture_filename(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("intuitor-") else {
        return false;
    };
    let Some(body) = rest
        .strip_suffix(".png")
        .or_else(|| rest.strip_suffix(".webp"))
    else {
        return false;
    };
    let mut parts = body.split('-');
    let (Some(uuid_hex), Some(seq), Some(hash_hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    uuid_hex.len() == 32
        && uuid_hex.bytes().all(is_lower_hex)
        && !seq.is_empty()
        && seq.bytes().all(|b| b.is_ascii_digit())
        && hash_hex.len() == 16
        && hash_hex.bytes().all(is_lower_hex)
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}
