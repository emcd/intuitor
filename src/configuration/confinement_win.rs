//! Windows-specific path normalization, native PE validation, NTFS
//! per-directory case-sensitivity probing, OS object equivalence, and
//! conservative allow / dual exact-or-folded deny regex helpers.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[path = "confinement_win_regex.rs"]
mod regex_match;

pub use regex_match::{AllowRegex, DualRegex};

/// Reports whether `value` begins with a Windows drive prefix (`[A-Za-z]:`).
#[must_use]
pub fn has_windows_drive_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Reports whether `value` is a Windows drive-relative path lacking a root
/// separator (`<Drive>:<non-separator>`, e.g., `C:foo` or `C:`).
#[must_use]
pub fn is_windows_drive_relative(value: &str) -> bool {
    has_windows_drive_prefix(value)
        && !matches!(value.as_bytes().get(2), Some(b'\\' | b'/'))
}

/// Reports whether `value` is an absolute Windows directory path suitable for
/// trusted baseline `PATH` lookup (drive-rooted `C:\...` or UNC `\\s\sh`).
#[must_use]
pub fn is_windows_absolute_path(value: &str) -> bool {
    if is_windows_drive_relative(value) {
        return false;
    }
    let bytes = value.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return true;
    }
    (value.starts_with(r"\\") || value.starts_with("//"))
        && !is_windows_device_or_reserved_path(value)
}

/// Reports whether `raw` targets a Win32 device namespace (`\\.\...`,
/// `\\?\GLOBALROOT\...`, `\\?\Volume{...}`, `\\?\Pipe\...`) or contains a
/// reserved DOS device name component (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`9`,
/// `LPT1`-`9`, `CONIN$`, `CONOUT$`).
#[must_use]
pub fn is_windows_device_or_reserved_path(raw: &str) -> bool {
    let norm = raw.replace('/', "\\");
    if norm.starts_with(r"\\.\") {
        return true;
    }
    if let Some(after_verbatim) = norm.strip_prefix(r"\\?\") {
        let upper = after_verbatim.to_ascii_uppercase();
        if upper.starts_with("GLOBALROOT\\")
            || upper == "GLOBALROOT"
            || upper.starts_with("VOLUME{")
            || upper.starts_with("PIPE\\")
            || upper == "PIPE"
        {
            return true;
        }
        // Verbatim prefix MUST be either `<Drive>:\...` or `UNC\...`.
        let valid_drive = after_verbatim.len() >= 3
            && after_verbatim.as_bytes()[0].is_ascii_alphabetic()
            && after_verbatim.as_bytes()[1] == b':'
            && after_verbatim.as_bytes()[2] == b'\\';
        let valid_unc = upper.starts_with("UNC\\");
        if !valid_drive && !valid_unc {
            return true;
        }
    }
    for segment in norm.split('\\') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment == "?"
            || (segment.len() == 2
                && segment.as_bytes()[0].is_ascii_alphabetic()
                && segment.as_bytes()[1] == b':')
        {
            continue;
        }
        if is_reserved_dos_device_name(segment) {
            return true;
        }
    }
    false
}

fn is_reserved_dos_device_name(component: &str) -> bool {
    // Strip alternate data stream suffix `:` and extension `.` and trailing
    // spaces/dots per Win32 DOS-device resolution rules.
    let before_stream = component.split(':').next().unwrap_or(component);
    let trimmed = before_stream.trim_end_matches([' ', '.']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Strips `\\?\<Drive>:\...` -> `<DRIVE>:\...` (uppercase drive letter) and
/// `\\?\UNC\<server>\<share>...` -> `\\<server>\<share>...` strictly as the
/// policy comparison representation. Returns `None` for non-representable
/// verbatim device paths or reserved DOS device names.
#[must_use]
pub fn strip_windows_verbatim_for_comparison(
    canonical_str: &str,
) -> Option<String> {
    if is_windows_device_or_reserved_path(canonical_str) {
        return None;
    }
    let norm = canonical_str.replace('/', "\\");
    if let Some(after) = norm.strip_prefix(r"\\?\") {
        let bytes = after.as_bytes();
        if bytes
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(br"UNC\"))
        {
            let unc_tail = &after[4..];
            if unc_tail.is_empty() {
                return None;
            }
            return Some(format!(r"\\{unc_tail}"));
        }
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            let drive = (bytes[0] as char).to_ascii_uppercase();
            return Some(format!("{drive}:\\{}", &after[3..]));
        }
        return None;
    }
    let bytes = norm.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
    {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        return Some(format!("{drive}:\\{}", &norm[3..]));
    }
    if norm.starts_with(r"\\") {
        return Some(norm);
    }
    None
}

/// Reports whether `path` has a case-insensitive `.exe` or `.com` filename
/// extension (refusing `.bat`, `.cmd`, `.ps1`, and other non-PE scripts).
#[must_use]
pub fn has_native_pe_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("com")
        })
}

/// Validates that `path` contains a genuine Windows PE binary header (`MZ` DOS
/// signature at offset 0 and `PE\0\0` NT signature at `e_lfanew`).
#[must_use]
pub fn has_valid_pe_header(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut dos = [0u8; 64];
    if file.read_exact(&mut dos).is_err() {
        return false;
    }
    if &dos[0..2] != b"MZ" {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]);
    if !(64..=16 * 1024 * 1024).contains(&e_lfanew) {
        return false;
    }
    if file.seek(SeekFrom::Start(u64::from(e_lfanew))).is_err() {
        return false;
    }
    let mut pe_sig = [0u8; 4];
    if file.read_exact(&mut pe_sig).is_err() {
        return false;
    }
    &pe_sig == b"PE\0\0"
}

/// Validates that `path` is an existing native Windows PE executable
/// (`.exe`/`.com` extension AND `MZ` + `PE\0\0` header).
#[must_use]
pub fn is_native_pe_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    meta.is_file()
        && has_native_pe_extension(path)
        && has_valid_pe_header(path)
}

/// Strips a trailing case-insensitive `.exe` or `.com` suffix from a Windows
/// command/basename token for exact bare-deny matching.
#[must_use]
pub fn strip_pe_extension(name: &str) -> &str {
    let bytes = name.as_bytes();
    if bytes.len() > 4 {
        let tail = &bytes[bytes.len() - 4..];
        if tail.eq_ignore_ascii_case(b".exe")
            || tail.eq_ignore_ascii_case(b".com")
        {
            return &name[..name.len() - 4];
        }
    }
    name
}

/// Windows bare-deny literal comparison matching `candidate` against `literal`
/// case-insensitively with optional `.exe`/`.com` suffix stripping.
#[must_use]
pub fn windows_bare_deny_eq(candidate: &str, literal: &str) -> bool {
    let c_stem = strip_pe_extension(candidate);
    let l_stem = strip_pe_extension(literal);
    #[cfg(windows)]
    {
        compare_ordinal_ignore_case(candidate, literal)
            || compare_ordinal_ignore_case(c_stem, l_stem)
    }
    #[cfg(not(windows))]
    {
        candidate.eq_ignore_ascii_case(literal)
            || c_stem.eq_ignore_ascii_case(l_stem)
    }
}

/// Verifies on Windows that `comparison_path` round-trips via
/// `fs::canonicalize` to the identical `verified_canonical` path and kernel
/// object (`FileIdInfo`).
#[cfg(windows)]
pub fn verify_windows_round_trip(
    comparison_path: &Path,
    verified_canonical: &Path,
) -> Result<(), String> {
    let round_tripped =
        std::fs::canonicalize(comparison_path).map_err(|e| {
            format!(
                "Windows path '{}' failed round-trip canonicalization: {e}",
                comparison_path.display()
            )
        })?;
    if round_tripped != verified_canonical
        && !windows_same_file_id(&round_tripped, verified_canonical)
    {
        return Err(format!(
            "Windows path '{}' round-tripped to '{}' instead of verified '{}'",
            comparison_path.display(),
            round_tripped.display(),
            verified_canonical.display()
        ));
    }
    Ok(())
}

/// Queries NTFS `FileCaseSensitiveInformation` on `dir` via
/// `NtQueryInformationFile`, returning `true` ONLY when `STATUS_SUCCESS`
/// positively confirms `FILE_CS_FLAG_CASE_SENSITIVE_DIR == 0`.
#[cfg(windows)]
#[must_use]
pub fn is_dir_verified_case_insensitive(dir: &Path) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Wdk::Storage::FileSystem::{
        FileCaseSensitiveInformation, NtQueryInformationFile,
    };
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    use windows_sys::Win32::System::SystemServices::FILE_CS_FLAG_CASE_SENSITIVE_DIR;

    #[repr(C)]
    struct FileCaseSensitiveInfo {
        flags: u32,
    }

    let wide: Vec<u16> = OsStr::new(dir.as_os_str())
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return false;
    }
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut info = FileCaseSensitiveInfo { flags: 0 };
    let status = unsafe {
        NtQueryInformationFile(
            handle,
            &raw mut iosb,
            (&raw mut info).cast(),
            std::mem::size_of::<FileCaseSensitiveInfo>() as u32,
            FileCaseSensitiveInformation,
        )
    };
    unsafe {
        CloseHandle(handle);
    }
    status == 0 && (info.flags & FILE_CS_FLAG_CASE_SENSITIVE_DIR) == 0
}

/// Positively verifies that EVERY directory in `path`'s ancestry (excluding
/// the drive root prefix) has `FILE_CS_FLAG_CASE_SENSITIVE_DIR == 0`.
#[cfg(windows)]
#[must_use]
pub fn is_ancestry_verified_case_insensitive(path: &Path) -> bool {
    let start_dir = if path.is_dir() {
        path
    } else {
        match path.parent() {
            Some(p) => p,
            None => return false,
        }
    };
    let mut checked_any = false;
    let mut cur: Option<&Path> = Some(start_dir);
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        if !is_dir_verified_case_insensitive(dir) {
            return false;
        }
        checked_any = true;
        let next = dir.parent();
        if next == cur {
            break;
        }
        cur = next;
    }
    checked_any
}

/// Compares two strings via Win32 `CompareStringOrdinal(..., bIgnoreCase=TRUE)`
/// (native Windows filesystem ordinal folding; does NOT fold Kelvin sign
/// `U+212A` to ASCII `K`).
#[cfg(windows)]
#[must_use]
pub fn compare_ordinal_ignore_case(a: &str, b: &str) -> bool {
    use windows_sys::Win32::Globalization::{
        CSTR_EQUAL, CompareStringOrdinal,
    };

    let wa: Vec<u16> = a.encode_utf16().collect();
    let wb: Vec<u16> = b.encode_utf16().collect();
    let Ok(len_a) = i32::try_from(wa.len()) else {
        return false;
    };
    let Ok(len_b) = i32::try_from(wb.len()) else {
        return false;
    };
    let rc = unsafe {
        CompareStringOrdinal(wa.as_ptr(), len_a, wb.as_ptr(), len_b, 1)
    };
    rc == CSTR_EQUAL
}

/// Checks native OS object identity equality via
/// `GetFileInformationByHandleEx(FileIdInfo)` (`VolumeSerialNumber` +
/// `FileId`).
#[cfg(windows)]
#[must_use]
pub fn windows_same_file_id(a: &Path, b: &Path) -> bool {
    let (Some(id_a), Some(id_b)) =
        (query_windows_file_id(a), query_windows_file_id(b))
    else {
        return false;
    };
    id_a == id_b
}

#[cfg(windows)]
fn query_windows_file_id(path: &Path) -> Option<(u64, [u8; 16])> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandleEx,
        OPEN_EXISTING,
    };

    let wide: Vec<u16> = OsStr::new(path.as_os_str())
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return None;
    }
    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&raw mut info).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return None;
    }
    Some((info.VolumeSerialNumber, info.FileId.Identifier))
}

/// Checks exact allow-side path equality on Windows using strict
/// component-by-component correspondence plus native OS object identity
/// (`FileIdInfo`):
/// - Exact normalized comparison equality always succeeds.
/// - Non-exact equality requires identical component depth where every
///   differing component is natively case-equivalent
///   (`CompareStringOrdinal(..., bIgnoreCase=TRUE)`, never Unicode simple
///   folding) AND that differing component's containing directory is
///   positively proven case-insensitive (`FileCaseSensitiveInformation`).
/// - `FileIdInfo` equality is checked as an additional confirmation only and
///   NEVER authorizes a hard link in a different directory or under a
///   different filename.
#[cfg(windows)]
#[must_use]
pub fn windows_allow_path_eq(candidate: &Path, granted: &Path) -> bool {
    use std::path::Component;

    if candidate == granted {
        return true;
    }
    let (Some(c_str), Some(g_str)) = (candidate.to_str(), granted.to_str())
    else {
        return false;
    };
    let (Some(cn), Some(gn)) = (
        strip_windows_verbatim_for_comparison(c_str),
        strip_windows_verbatim_for_comparison(g_str),
    ) else {
        return false;
    };
    if cn == gn {
        return true;
    }

    let c_path = Path::new(&cn);
    let g_path = Path::new(&gn);
    let c_comps: Vec<Component<'_>> = c_path.components().collect();
    let g_comps: Vec<Component<'_>> = g_path.components().collect();
    if c_comps.len() != g_comps.len() {
        return false;
    }

    let mut cur_dir = PathBuf::new();
    for (cc, gc) in c_comps.into_iter().zip(g_comps) {
        match (cc, gc) {
            (Component::Prefix(cp), Component::Prefix(gp)) => {
                let (Some(cs), Some(gs)) =
                    (cp.as_os_str().to_str(), gp.as_os_str().to_str())
                else {
                    return false;
                };
                if !compare_ordinal_ignore_case(cs, gs) {
                    return false;
                }
                cur_dir.push(cp.as_os_str());
            },
            (Component::RootDir, Component::RootDir) => {
                cur_dir.push(Component::RootDir.as_os_str());
            },
            (Component::Normal(c_name), Component::Normal(g_name)) => {
                if c_name != g_name {
                    let (Some(cs), Some(gs)) =
                        (c_name.to_str(), g_name.to_str())
                    else {
                        return false;
                    };
                    if !compare_ordinal_ignore_case(cs, gs)
                        || !is_dir_verified_case_insensitive(&cur_dir)
                    {
                        return false;
                    }
                }
                cur_dir.push(c_name);
            },
            _ => return false,
        }
    }

    windows_same_file_id(candidate, granted)
}

/// Checks allow-side `cd-constraints` ancestry on Windows (`effective_cwd` at
/// or below `root`) using exact UTF-16 equality or verified case-insensitive
/// native OS identity (`FileIdInfo`).
#[cfg(windows)]
#[must_use]
pub fn windows_allow_path_at_or_below(
    effective_cwd: &Path,
    root: &Path,
) -> bool {
    let mut cur: Option<&Path> = Some(effective_cwd);
    while let Some(anc) = cur {
        if windows_allow_path_eq(anc, root) {
            return true;
        }
        let next = anc.parent();
        if next == cur {
            break;
        }
        cur = next;
    }
    false
}

/// Checks fail-safe deny-side path equality on Windows (exact OR native
/// ordinal case-insensitive OR native `FileIdInfo`).
#[cfg(windows)]
#[must_use]
pub fn windows_deny_path_eq(candidate: &Path, target: &Path) -> bool {
    if candidate == target || windows_same_file_id(candidate, target) {
        return true;
    }
    if let (Some(cs), Some(ts)) = (candidate.to_str(), target.to_str()) {
        return compare_ordinal_ignore_case(cs, ts);
    }
    false
}

/// Checks fail-safe deny-side `cd-constraints` ancestry on Windows (exact OR
/// native ordinal case-insensitive OR native `FileIdInfo`).
#[cfg(windows)]
#[must_use]
pub fn windows_deny_path_at_or_below(
    effective_cwd: &Path,
    root: &Path,
) -> bool {
    let mut cur: Option<&Path> = Some(effective_cwd);
    while let Some(anc) = cur {
        if windows_deny_path_eq(anc, root) {
            return true;
        }
        let next = anc.parent();
        if next == cur {
            break;
        }
        cur = next;
    }
    false
}

/// Returns the matching key in `env` for `needle` (case-insensitive on
/// Windows, exact on Unix).
#[must_use]
pub fn find_env_key<'a>(
    env: &'a std::collections::BTreeMap<String, String>,
    needle: &str,
) -> Option<&'a str> {
    if cfg!(windows) {
        env.keys()
            .find(|k| k.eq_ignore_ascii_case(needle))
            .map(String::as_str)
    } else {
        env.get_key_value(needle).map(|(k, _)| k.as_str())
    }
}

/// Returns the value in `env` for `needle` (case-insensitive on Windows, exact
/// on Unix).
#[must_use]
pub fn get_env_value<'a>(
    env: &'a std::collections::BTreeMap<String, String>,
    needle: &str,
) -> Option<&'a str> {
    let key = find_env_key(env, needle)?;
    env.get(key).map(String::as_str)
}

/// Inserts or updates `(key, value)` in `env`, removing any case-variant key
/// first on Windows so the map never contains case-colliding duplicates.
pub fn upsert_env_var(
    env: &mut std::collections::BTreeMap<String, String>,
    key: String,
    value: String,
) {
    if cfg!(windows) {
        remove_env_var(env, &key);
    }
    env.insert(key, value);
}

/// Removes `key` from `env` (matching case-insensitively on Windows).
pub fn remove_env_var(
    env: &mut std::collections::BTreeMap<String, String>,
    key: &str,
) {
    if cfg!(windows) {
        let matching: Vec<String> = env
            .keys()
            .filter(|k| k.eq_ignore_ascii_case(key))
            .cloned()
            .collect();
        for existing in matching {
            env.remove(&existing);
        }
    } else {
        env.remove(key);
    }
}

/// Normalizes a raw canonical `PathBuf` on Windows to its verified
/// round-tripping comparison representation (`C:\...` or `\\server\share\...`).
/// On Unix, returns the canonical path unchanged after UTF-8 verification.
pub fn normalize_canonical_path(
    canonical: PathBuf,
) -> Result<PathBuf, String> {
    let Some(canonical_str) = canonical.to_str() else {
        return Err("canonical path is not valid UTF-8".to_string());
    };
    #[cfg(windows)]
    {
        let comparison_str = strip_windows_verbatim_for_comparison(
            canonical_str,
        )
        .ok_or_else(|| {
            format!(
                "Windows canonical path '{}' is a disallowed device \
                         or non-representable path",
                canonical.display()
            )
        })?;
        let comparison = PathBuf::from(&comparison_str);
        verify_windows_round_trip(&comparison, &canonical)?;
        Ok(comparison)
    }
    #[cfg(not(windows))]
    {
        let _ = canonical_str;
        Ok(canonical)
    }
}
